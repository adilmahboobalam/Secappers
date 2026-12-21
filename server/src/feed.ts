// Change feed and API shapes shared by the routes.
import type { ClientSession } from 'mongodb';
import type { ChangeOp, Database, ItemDoc, VersionDoc } from './db.js';
import { AppError } from './errors.js';

/** Changes older than this are dropped; a client further behind lists the vault again. */
export const FEED_RETENTION_MS = 90 * 24 * 60 * 60 * 1000;
export const TRASH_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

/** Takes the user's next change number, records the change and returns the number. */
export async function recordChange(
  db: Database,
  session: ClientSession,
  userId: string,
  itemId: string,
  op: ChangeOp,
  deviceId: string | null,
): Promise<number> {
  const user = await db.col.users.findOneAndUpdate(
    { _id: userId },
    { $inc: { changeSeq: 1 } },
    { session, returnDocument: 'after', projection: { changeSeq: 1 } },
  );
  if (!user) throw new AppError(404, 'not_found', 'Account not found. Create it first.');
  await db.col.changes.insertOne({ userId, seq: user.changeSeq, itemId, op, deviceId, at: new Date() }, { session });
  return user.changeSeq;
}

export function versionToApi(v: VersionDoc) {
  return {
    versionId: v._id,
    itemId: v.itemId,
    size: v.size,
    chunkCount: v.chunkCount,
    chunkSize: v.chunkSize,
    wrappedFileKey: v.wrappedFileKey,
    ...(v.dedupHash ? { dedupHash: v.dedupHash } : {}),
    state: v.state,
    createdByDeviceId: v.createdByDeviceId,
    createdAt: v.createdAt.toISOString(),
  };
}

export function itemToApi(item: ItemDoc, current?: VersionDoc | null) {
  return {
    itemId: item._id,
    parentId: item.parentId,
    type: item.type,
    encName: item.encName,
    lockId: item.lockId,
    ...(item.lock ? { lock: item.lock } : {}),
    ...(current ? { currentVersion: versionToApi(current) } : {}),
    seq: item.seq,
    deletedAt: item.deletedAt?.toISOString() ?? null,
    purgeAfter: item.purgeAfter?.toISOString() ?? null,
    createdAt: item.createdAt.toISOString(),
    updatedAt: item.updatedAt.toISOString(),
  };
}

/** Adds each item's current version in one query. */
export async function itemsToApi(db: Database, items: ItemDoc[], session?: ClientSession) {
  const ids = items.map((i) => i.currentVersionId).filter((v): v is string => !!v);
  const versions = ids.length ? await db.col.versions.find({ _id: { $in: ids } }, { session }).toArray() : [];
  const byId = new Map(versions.map((v) => [v._id, v]));
  return items.map((i) => itemToApi(i, i.currentVersionId ? byId.get(i.currentVersionId) : null));
}

/** Loads an item of this user or throws 404 (never 403, NFR-SEC-02). */
export async function getOwnItem(db: Database, userId: string, itemId: string, session?: ClientSession) {
  const item = await db.col.items.findOne({ _id: itemId, userId }, { session });
  if (!item) throw new AppError(404, 'not_found', 'Item not found.');
  return item;
}

/** A folder of this user that is not in the trash (or the root when `parentId` is null). */
export async function checkParent(db: Database, userId: string, parentId: string | null, session?: ClientSession) {
  if (parentId === null) return;
  const parent = await db.col.items.findOne({ _id: parentId, userId }, { session });
  if (!parent || parent.type !== 'folder') throw new AppError(404, 'not_found', 'Folder not found.');
  if (parent.deletedAt) throw new AppError(409, 'conflict', 'That folder is in the trash.');
}

/** The item and everything under it. */
export async function collectSubtree(db: Database, userId: string, rootId: string, session?: ClientSession) {
  const all: ItemDoc[] = [];
  let frontier = [rootId];
  const root = await db.col.items.findOne({ _id: rootId, userId }, { session });
  if (!root) return all;
  all.push(root);
  while (frontier.length) {
    const children = await db.col.items.find({ userId, parentId: { $in: frontier } }, { session }).toArray();
    all.push(...children);
    frontier = children.filter((c) => c.type === 'folder').map((c) => c._id);
  }
  return all;
}

/**
 * The locked folder whose key encrypts items placed in `parentId` (spec 6.1), or null for the
 * vault keys. A locked folder's own name uses its parent's keys; everything inside uses its key.
 */
export async function lockContext(db: Database, userId: string, parentId: string | null, session?: ClientSession) {
  if (parentId === null) return null;
  const parent = await db.col.items.findOne({ _id: parentId, userId }, { session, projection: { lock: 1, lockId: 1 } });
  if (!parent) return null;
  return parent.lock ? parent._id : parent.lockId;
}
