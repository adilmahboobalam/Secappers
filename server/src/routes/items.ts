// /v1/items — encrypted files and folders, trash, versions and downloads (FR-FIL, FR-SYNC-06/07).
// Names and file keys are ciphertext made on the device; the server only stores them.
import { Router } from 'express';
import { z } from 'zod';
import { requireDevice } from '../auth.js';
import type { Database, ItemDoc, VersionDoc } from '../db.js';
import { AppError } from '../errors.js';
import {
  TRASH_RETENTION_MS,
  checkParent,
  collectSubtree,
  getOwnItem,
  itemToApi,
  itemsToApi,
  recordChange,
  versionToApi,
} from '../feed.js';
import { CHUNK_SIZE, encryptedName, envelope60, uuid } from '../schemas.js';
import { chunkPath, type BlobStorage } from '../storage.js';
import type { Notifier } from './devices.js';

const listQuery = z.object({
  parentId: uuid.optional(),
  trashed: z.enum(['true', 'false']).default('false'),
  cursor: uuid.optional(),
  limit: z.coerce.number().int().min(1).max(500).default(100),
});

export function itemRoutes(db: Database, storage: BlobStorage, notify: Notifier): Router {
  const r = Router();
  // Every vault route needs an active device: a device signed out remotely loses access at once (FR-DEV-02).
  r.use(requireDevice(db));
  const changed = (uid: string, latestSeq: number) => notify(uid, { type: 'changes', latestSeq });

  r.get('/', async (req, res) => {
    const uid = res.locals.user.uid;
    const q = listQuery.parse(req.query);
    const filter: Record<string, unknown> = { userId: uid };
    if (q.trashed === 'true') {
      filter.deletedAt = { $ne: null };
    } else {
      if (q.parentId) {
        const parent = await getOwnItem(db, uid, q.parentId);
        if (parent.type !== 'folder') throw new AppError(404, 'not_found', 'Folder not found.');
      }
      filter.parentId = q.parentId ?? null;
      filter.deletedAt = null;
    }
    if (q.cursor) filter._id = { $gt: q.cursor };
    const page = await db.col.items.find(filter).sort({ _id: 1 }).limit(q.limit + 1).toArray();
    const more = page.length > q.limit;
    const items = page.slice(0, q.limit);
    res.json({ data: await itemsToApi(db, items), nextCursor: more ? items.at(-1)!._id : null });
  });

  r.post('/folders', async (req, res) => {
    const uid = res.locals.user.uid;
    const body = z
      .object({ itemId: uuid, parentId: uuid.nullable().optional(), encName: encryptedName })
      .strict()
      .parse(req.body);
    const parentId = body.parentId ?? null;

    const item = await db.transaction(async (session) => {
      await checkParent(db, uid, parentId, session);
      if (await db.col.items.countDocuments({ _id: body.itemId }, { session, limit: 1 })) {
        throw new AppError(409, 'item_exists', 'An item with this ID already exists.');
      }
      const seq = await recordChange(db, session, uid, body.itemId, 'create', res.locals.device._id);
      const now = new Date();
      const doc: ItemDoc = {
        _id: body.itemId, userId: uid, parentId, type: 'folder', encName: body.encName, lockId: null,
        currentVersionId: null, size: 0, seq, deletedAt: null, purgeAfter: null, createdAt: now, updatedAt: now,
      };
      await db.col.items.insertOne(doc, { session });
      return doc;
    });
    changed(uid, item.seq);
    res.status(201).json(itemToApi(item));
  });

  r.get('/:itemId', async (req, res) => {
    const item = await getOwnItem(db, res.locals.user.uid, uuid.parse(req.params.itemId));
    res.json((await itemsToApi(db, [item]))[0]);
  });

  r.patch('/:itemId', async (req, res) => {
    const uid = res.locals.user.uid;
    const itemId = uuid.parse(req.params.itemId);
    const body = z
      .object({
        encName: encryptedName.optional(),
        parentId: uuid.nullable().optional(),
        expectedSeq: z.number().int().min(0).optional(),
      })
      .strict()
      .refine((b) => b.encName !== undefined || b.parentId !== undefined, 'Send encName, parentId or both.')
      .parse(req.body);

    const item = await db.transaction(async (session) => {
      const current = await getOwnItem(db, uid, itemId, session);
      if (current.deletedAt) throw new AppError(409, 'conflict', 'Restore the item from the trash first.');
      if (body.expectedSeq !== undefined && body.expectedSeq !== current.seq) {
        throw new AppError(409, 'conflict', 'The item was changed on another device.', { seq: current.seq });
      }
      const set: Partial<ItemDoc> = { updatedAt: new Date() };
      const moving = body.parentId !== undefined && body.parentId !== current.parentId;
      if (body.encName !== undefined) set.encName = body.encName;
      if (moving) {
        const target = body.parentId ?? null;
        await checkParent(db, uid, target, session);
        // A folder cannot be moved into itself or a folder inside it.
        for (let at = target; at; ) {
          if (at === itemId) throw new AppError(409, 'conflict', 'A folder cannot be moved into itself.');
          at = (await db.col.items.findOne({ _id: at, userId: uid }, { session, projection: { parentId: 1 } }))?.parentId ?? null;
        }
        set.parentId = target;
      }
      set.seq = await recordChange(db, session, uid, itemId, moving ? 'move' : 'rename', res.locals.device._id);
      return (await db.col.items.findOneAndUpdate({ _id: itemId }, { $set: set }, { session, returnDocument: 'after' }))!;
    });
    changed(uid, item.seq);
    res.json((await itemsToApi(db, [item]))[0]);
  });

  r.delete('/:itemId', async (req, res) => {
    const uid = res.locals.user.uid;
    const itemId = uuid.parse(req.params.itemId);
    const permanent = z.enum(['true', 'false']).default('false').parse(req.query.permanent) === 'true';
    const deviceId = res.locals.device._id;

    if (!permanent) {
      const seq = await db.transaction(async (session) => {
        const item = await getOwnItem(db, uid, itemId, session);
        if (item.deletedAt) throw new AppError(409, 'conflict', 'The item is already in the trash.');
        const s = await recordChange(db, session, uid, itemId, 'trash', deviceId);
        const now = new Date();
        // Only the item itself is marked; what is inside a trashed folder goes with it.
        await db.col.items.updateOne(
          { _id: itemId },
          { $set: { deletedAt: now, purgeAfter: new Date(now.getTime() + TRASH_RETENTION_MS), seq: s, updatedAt: now } },
          { session },
        );
        return s;
      });
      changed(uid, seq);
      return void res.status(204).end();
    }

    // Delete forever (FR-FIL-05): only from the trash.
    const { seq, blobVersionIds } = await db.transaction(async (session) => {
      const item = await getOwnItem(db, uid, itemId, session);
      if (!item.deletedAt) throw new AppError(409, 'conflict', 'Move the item to the trash first.');
      const subtree = await collectSubtree(db, uid, itemId, session);
      const ids = subtree.map((i) => i._id);
      const versions = await db.col.versions.find({ itemId: { $in: ids } }, { session }).toArray();
      // Only versions that own their stored chunks free storage (restored versions share chunks).
      const owned = versions.filter((v) => v.blobVersionId === v._id && v.state === 'complete');
      const freed = owned.reduce((n, v) => n + v.size, 0);
      let s = 0;
      for (const id of ids) s = await recordChange(db, session, uid, id, 'purge', deviceId);
      await db.col.items.deleteMany({ _id: { $in: ids } }, { session });
      await db.col.versions.deleteMany({ itemId: { $in: ids } }, { session });
      await db.col.users.updateOne({ _id: uid }, { $inc: { usedBytes: -freed } }, { session });
      return { seq: s, blobVersionIds: owned.map((v) => v._id) };
    });
    // Chunks are removed after the records; a failure here only leaves unreachable ciphertext.
    await Promise.all(blobVersionIds.map((v) => storage.deletePrefix(`${uid}/${v}/`).catch(() => {})));
    changed(uid, seq);
    res.status(204).end();
  });

  r.post('/:itemId/restore', async (req, res) => {
    const uid = res.locals.user.uid;
    const itemId = uuid.parse(req.params.itemId);
    const item = await db.transaction(async (session) => {
      const current = await getOwnItem(db, uid, itemId, session);
      if (!current.deletedAt) throw new AppError(409, 'conflict', 'The item is not in the trash.');
      let parentId = current.parentId;
      if (parentId) {
        const parent = await db.col.items.findOne({ _id: parentId, userId: uid }, { session });
        if (!parent || parent.deletedAt) parentId = null; // original folder gone: restore to the root
      }
      const seq = await recordChange(db, session, uid, itemId, 'restore', res.locals.device._id);
      return (await db.col.items.findOneAndUpdate(
        { _id: itemId },
        { $set: { deletedAt: null, purgeAfter: null, parentId, seq, updatedAt: new Date() } },
        { session, returnDocument: 'after' },
      ))!;
    });
    changed(uid, item.seq);
    res.json((await itemsToApi(db, [item]))[0]);
  });

  // ---- Versions ------------------------------------------------------------

  const loadFile = async (uid: string, itemId: string) => {
    const item = await getOwnItem(db, uid, uuid.parse(itemId));
    if (item.type !== 'file') throw new AppError(404, 'not_found', 'File not found.');
    return item;
  };

  r.get('/:itemId/versions', async (req, res) => {
    const item = await loadFile(res.locals.user.uid, req.params.itemId!);
    const before = z.string().datetime({ offset: true }).optional().parse(req.query.before);
    const filter: Record<string, unknown> = { itemId: item._id, state: 'complete' };
    if (before) filter.createdAt = { $lt: new Date(before) };
    const versions = await db.col.versions.find(filter).sort({ createdAt: -1 }).limit(200).toArray();
    res.json({ data: versions.map(versionToApi) });
  });

  r.post('/:itemId/versions/:versionId/restore', async (req, res) => {
    const uid = res.locals.user.uid;
    const body = z.object({ newVersionId: uuid, wrappedFileKey: envelope60 }).strict().parse(req.body);
    const versionId = uuid.parse(req.params.versionId);

    const { version, seq } = await db.transaction(async (session) => {
      const item = await getOwnItem(db, uid, uuid.parse(req.params.itemId), session);
      if (item.type !== 'file') throw new AppError(404, 'not_found', 'File not found.');
      if (item.deletedAt) throw new AppError(409, 'conflict', 'Restore the file from the trash first.');
      const old = await db.col.versions.findOne({ _id: versionId, itemId: item._id, state: 'complete' }, { session });
      if (!old) throw new AppError(404, 'not_found', 'Version not found.');
      if (await db.col.versions.countDocuments({ _id: body.newVersionId }, { session, limit: 1 })) {
        throw new AppError(409, 'conflict', 'newVersionId is already used.');
      }
      // A new version that reads the old version's chunks: nothing is uploaded again.
      const v: VersionDoc = {
        ...old,
        _id: body.newVersionId,
        wrappedFileKey: body.wrappedFileKey,
        createdByDeviceId: res.locals.device._id,
        createdAt: new Date(),
      };
      await db.col.versions.insertOne(v, { session });
      const s = await recordChange(db, session, uid, item._id, 'update', res.locals.device._id);
      await db.col.items.updateOne(
        { _id: item._id },
        { $set: { currentVersionId: v._id, size: v.size, seq: s, updatedAt: new Date() } },
        { session },
      );
      return { version: v, seq: s };
    });
    changed(uid, seq);
    res.json(versionToApi(version));
  });

  r.get('/:itemId/versions/:versionId/download', async (req, res) => {
    const uid = res.locals.user.uid;
    const item = await loadFile(uid, req.params.itemId!);
    const q = z
      .object({
        from: z.coerce.number().int().min(0).default(0),
        count: z.coerce.number().int().min(1).max(100).default(100),
      })
      .parse(req.query);
    const v = await db.col.versions.findOne({ _id: uuid.parse(req.params.versionId), itemId: item._id, state: 'complete' });
    if (!v) throw new AppError(404, 'not_found', 'Version not found.');
    const end = Math.min(v.chunkCount, q.from + q.count);
    const chunks = [];
    for (let i = q.from; i < end; i++) chunks.push(storage.readLink(chunkPath(uid, v.blobVersionId, i), i));
    res.json({
      versionId: v._id,
      // Version ID used in the chunk AAD: differs from versionId after a version restore.
      chunksVersionId: v.blobVersionId,
      wrappedFileKey: v.wrappedFileKey,
      chunkCount: v.chunkCount,
      chunkSize: CHUNK_SIZE,
      size: v.size,
      chunks,
    });
  });

  return r;
}
