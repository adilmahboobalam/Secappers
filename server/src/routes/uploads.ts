// /v1/uploads — chunked, resumable uploads of new files and new versions (FR-FIL-06, FR-SYNC-05).
// Chunks go straight to storage with write links; the server checks them all on completion.
import crypto from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import { requireDevice } from '../auth.js';
import type { Database, ItemDoc, UploadDoc, VersionDoc } from '../db.js';
import { AppError } from '../errors.js';
import type { ActivityLog } from '../activity.js';
import { checkParent, lockContext, recordChange, versionToApi } from '../feed.js';
import { pruneVersions } from '../retention.js';
import {
  CHUNK_SIZE,
  MAX_FILE_SIZE,
  dedupHash,
  encryptedName,
  envelope60,
  expectedChunkCount,
  storedChunkSize,
  uuid,
} from '../schemas.js';
import { chunkPath, type BlobStorage } from '../storage.js';
import type { Notifier } from './devices.js';

const UPLOAD_LIFETIME_MS = 24 * 60 * 60 * 1000;
const LINKS_PER_RESPONSE = 100;

const startUpload = z
  .object({
    itemId: uuid,
    versionId: uuid,
    parentId: uuid.nullable().optional(),
    encName: encryptedName.optional(),
    baseVersionId: uuid.optional(),
    size: z.number().int().min(0),
    chunkCount: z.number().int().min(1),
    wrappedFileKey: envelope60,
    dedupHash: dedupHash.optional(),
  })
  .strict();

export function uploadRoutes(db: Database, storage: BlobStorage, notify: Notifier, activity: ActivityLog): Router {
  const r = Router();
  r.use(requireDevice(db));

  const prefix = (u: UploadDoc) => `${u.userId}/${u.versionId}/`;

  /** Chunk indexes already stored with the right size. */
  const receivedChunks = async (u: UploadDoc) => {
    const stored = await storage.list(prefix(u));
    const ok: number[] = [];
    for (let i = 0; i < u.chunkCount; i++) {
      if (stored.get(chunkPath(u.userId, u.versionId, i)) === storedChunkSize(u.size, i)) ok.push(i);
    }
    return ok;
  };

  const session = async (u: UploadDoc) => {
    const received = await receivedChunks(u);
    const have = new Set(received);
    const links = [];
    for (let i = 0; i < u.chunkCount && links.length < LINKS_PER_RESPONSE; i++) {
      if (!have.has(i)) links.push(storage.writeLink(chunkPath(u.userId, u.versionId, i), i));
    }
    return {
      uploadId: u._id,
      itemId: u.itemId,
      versionId: u.versionId,
      chunkCount: u.chunkCount,
      receivedChunks: received,
      links,
      expiresAt: u.expiresAt.toISOString(),
    };
  };

  const loadUpload = async (uid: string, id: string) => {
    const u = await db.col.uploads.findOne({ _id: uuid.parse(id), userId: uid });
    if (!u || u.expiresAt < new Date()) throw new AppError(404, 'not_found', 'Upload not found or expired. Start again.');
    return u;
  };

  r.post('/', async (req, res) => {
    const uid = res.locals.user.uid;
    const b = startUpload.parse(req.body);
    const isNewItem = b.baseVersionId === undefined;

    if (b.size > MAX_FILE_SIZE) throw new AppError(413, 'file_too_large', 'Files can be up to 2 GB.');
    if (b.chunkCount !== expectedChunkCount(b.size)) {
      throw new AppError(422, 'validation_failed', `chunkCount must be ${expectedChunkCount(b.size)} for this size.`);
    }
    if (isNewItem && b.encName === undefined) throw new AppError(422, 'validation_failed', 'A new file needs encName.');
    if (!isNewItem && (b.encName !== undefined || b.parentId !== undefined)) {
      throw new AppError(422, 'validation_failed', 'A new version cannot change the name or folder; use PATCH /v1/items.');
    }

    const user = await db.col.users.findOne({ _id: uid });
    if (!user) throw new AppError(404, 'not_found', 'Account not found. Create it first.');
    if (!user.keyBundle) throw new AppError(409, 'vault_not_set_up', 'Set up the vault first.');
    if (user.usedBytes + b.size > user.quotaBytes) {
      throw new AppError(413, 'quota_exceeded', 'Not enough storage left.', { quotaBytes: user.quotaBytes, usedBytes: user.usedBytes });
    }
    if (await db.col.versions.countDocuments({ _id: b.versionId }, { limit: 1 })) {
      throw new AppError(409, 'conflict', 'versionId is already used.');
    }

    if (isNewItem) {
      await checkParent(db, uid, b.parentId ?? null);
      if (await db.col.items.countDocuments({ _id: b.itemId }, { limit: 1 })) {
        throw new AppError(409, 'item_exists', 'An item with this ID already exists.');
      }
    } else {
      const item = await db.col.items.findOne({ _id: b.itemId, userId: uid });
      if (!item || item.type !== 'file') throw new AppError(404, 'not_found', 'File not found.');
      if (item.deletedAt) throw new AppError(409, 'conflict', 'Restore the file from the trash first.');
      if (item.currentVersionId !== b.baseVersionId) {
        throw new AppError(409, 'version_conflict', 'The file was changed on another device.', {
          currentVersionId: item.currentVersionId,
        });
      }
    }

    const now = new Date();
    const upload: UploadDoc = {
      _id: crypto.randomUUID(),
      userId: uid,
      itemId: b.itemId,
      versionId: b.versionId,
      deviceId: res.locals.device._id,
      isNewItem,
      parentId: b.parentId ?? null,
      ...(b.encName ? { encName: b.encName } : {}),
      ...(b.baseVersionId ? { baseVersionId: b.baseVersionId } : {}),
      size: b.size,
      chunkCount: b.chunkCount,
      wrappedFileKey: b.wrappedFileKey,
      ...(b.dedupHash ? { dedupHash: b.dedupHash } : {}),
      expiresAt: new Date(now.getTime() + UPLOAD_LIFETIME_MS),
      createdAt: now,
    };
    await db.col.uploads.insertOne(upload);
    res.status(201).json(await session(upload));
  });

  r.get('/:uploadId', async (req, res) => {
    res.json(await session(await loadUpload(res.locals.user.uid, req.params.uploadId!)));
  });

  r.delete('/:uploadId', async (req, res) => {
    const u = await loadUpload(res.locals.user.uid, req.params.uploadId!);
    await db.col.uploads.deleteOne({ _id: u._id });
    await storage.deletePrefix(prefix(u));
    res.status(204).end();
  });

  r.post('/:uploadId/complete', async (req, res) => {
    const uid = res.locals.user.uid;
    const u = await loadUpload(uid, req.params.uploadId!);

    const have = new Set(await receivedChunks(u));
    const missing = [...Array(u.chunkCount).keys()].filter((i) => !have.has(i));
    if (missing.length) {
      throw new AppError(409, 'chunks_missing', `${missing.length} chunk(s) are missing or the wrong size.`, {
        missing: missing.slice(0, 1000),
      });
    }

    const deviceId = res.locals.device._id;
    const { version, seq } = await db.transaction(async (session) => {
      // Re-checked inside the transaction: another device may have finished first.
      const user = await db.col.users.findOneAndUpdate(
        { _id: uid, $expr: { $lte: [{ $add: ['$usedBytes', u.size] }, '$quotaBytes'] } },
        { $inc: { usedBytes: u.size } },
        { session },
      );
      if (!user) throw new AppError(413, 'quota_exceeded', 'Not enough storage left.');

      const now = new Date();
      let seq: number;
      if (u.isNewItem) {
        if (await db.col.items.countDocuments({ _id: u.itemId }, { session, limit: 1 })) {
          throw new AppError(409, 'item_exists', 'An item with this ID already exists.');
        }
        await checkParent(db, uid, u.parentId, session);
        seq = await recordChange(db, session, uid, u.itemId, 'create', deviceId);
        const item: ItemDoc = {
          _id: u.itemId, userId: uid, parentId: u.parentId, type: 'file', encName: u.encName!, lockId: await lockContext(db, uid, u.parentId, session),
          currentVersionId: u.versionId, size: u.size, seq, deletedAt: null, purgeAfter: null, createdAt: now, updatedAt: now,
        };
        await db.col.items.insertOne(item, { session });
      } else {
        seq = await recordChange(db, session, uid, u.itemId, 'update', deviceId);
        const updated = await db.col.items.updateOne(
          { _id: u.itemId, userId: uid, currentVersionId: u.baseVersionId, deletedAt: null },
          { $set: { currentVersionId: u.versionId, size: u.size, seq, updatedAt: now } },
          { session },
        );
        if (!updated.matchedCount) {
          throw new AppError(409, 'version_conflict', 'The file was changed on another device. Keep this copy as a conflicted copy.');
        }
      }
      const v: VersionDoc = {
        _id: u.versionId,
        itemId: u.itemId,
        userId: uid,
        size: u.size,
        chunkCount: u.chunkCount,
        chunkSize: CHUNK_SIZE,
        wrappedFileKey: u.wrappedFileKey,
        ...(u.dedupHash ? { dedupHash: u.dedupHash } : {}),
        blobVersionId: u.versionId,
        createdByDeviceId: deviceId,
        state: 'complete',
        createdAt: now,
      };
      await db.col.versions.insertOne(v, { session });
      await db.col.uploads.deleteOne({ _id: u._id }, { session });
      return { version: v, seq };
    });

    notify(uid, { type: 'changes', latestSeq: seq });
    await activity.fromRequest(res, 'upload', { itemId: u.itemId, bytes: u.size });
    if (!u.isNewItem) {
      await pruneVersions(db, storage, uid, u.itemId).catch((err) => console.error('Version pruning failed', err));
    }
    res.json(versionToApi(version));
  });

  return r;
}
