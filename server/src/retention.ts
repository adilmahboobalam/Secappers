// Version history and trash retention (FR-SYNC-06, FR-FIL-05).
//
// Storage is counted per stored copy of a file, not per version: a restored version reads the
// chunks of the version it was restored from (`blobVersionId`). So chunks, and the bytes they
// count against the quota, are freed only when no version is left that reads them.
import type { Database, VersionDoc } from './db.js';
import { collectSubtree, recordChange } from './feed.js';
import type { BlobStorage } from './storage.js';

/** Keep at least this many versions of a file… */
export const KEEP_VERSIONS = 10;
/** …and every version from this many days. */
export const KEEP_VERSION_MS = 30 * 24 * 60 * 60 * 1000;

/** Stored copies read by these versions, with the bytes each counts against the quota. */
export function storedCopies(versions: VersionDoc[]): Map<string, number> {
  const copies = new Map<string, number>();
  for (const v of versions) if (v.state === 'complete') copies.set(v.blobVersionId, v.size);
  return copies;
}

/** Which versions to keep: the newest 10, everything from the last 30 days, and the current one. */
export function versionsToKeep(versions: VersionDoc[], currentVersionId: string | null, now = new Date()): Set<string> {
  const newestFirst = [...versions].sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
  const keep = new Set<string>();
  newestFirst.forEach((v, i) => {
    if (i < KEEP_VERSIONS || now.getTime() - v.createdAt.getTime() <= KEEP_VERSION_MS || v._id === currentVersionId) {
      keep.add(v._id);
    }
  });
  return keep;
}

/** Drops old versions of one file. Returns the number of versions removed. */
export async function pruneVersions(db: Database, storage: BlobStorage, userId: string, itemId: string): Promise<number> {
  const freedCopies = await db.transaction(async (session) => {
    const item = await db.col.items.findOne({ _id: itemId, userId }, { session });
    if (!item || item.type !== 'file') return [];
    const versions = await db.col.versions.find({ itemId, userId, state: 'complete' }, { session }).toArray();
    const keep = versionsToKeep(versions, item.currentVersionId);
    const dropped = versions.filter((v) => !keep.has(v._id));
    if (!dropped.length) return [];

    const kept = storedCopies(versions.filter((v) => keep.has(v._id)));
    const freed = [...storedCopies(dropped)].filter(([copy]) => !kept.has(copy));
    await db.col.versions.deleteMany({ _id: { $in: dropped.map((v) => v._id) } }, { session });
    const bytes = freed.reduce((n, [, size]) => n + size, 0);
    if (bytes) await db.col.users.updateOne({ _id: userId }, { $inc: { usedBytes: -bytes } }, { session });
    return freed.map(([copy]) => copy);
  });
  // Chunks go after the records; a failure here only leaves unreachable ciphertext.
  await Promise.all(freedCopies.map((copy) => storage.deletePrefix(`${userId}/${copy}/`).catch(() => {})));
  return freedCopies.length;
}

/**
 * Deletes an item and everything inside it for good, with all their versions and chunks.
 * Returns the last change number, or null if the item no longer exists.
 */
export async function purgeItem(
  db: Database,
  storage: BlobStorage,
  userId: string,
  itemId: string,
  deviceId: string | null,
): Promise<number | null> {
  const result = await db.transaction(async (session) => {
    const subtree = await collectSubtree(db, userId, itemId, session);
    if (!subtree.length) return null;
    const ids = subtree.map((i) => i._id);
    const versions = await db.col.versions.find({ itemId: { $in: ids }, userId }, { session }).toArray();
    const copies = storedCopies(versions);
    const bytes = [...copies.values()].reduce((n, size) => n + size, 0);
    let seq = 0;
    for (const id of ids) seq = await recordChange(db, session, userId, id, 'purge', deviceId);
    await db.col.items.deleteMany({ _id: { $in: ids } }, { session });
    await db.col.versions.deleteMany({ itemId: { $in: ids } }, { session });
    if (bytes) await db.col.users.updateOne({ _id: userId }, { $inc: { usedBytes: -bytes } }, { session });
    return { seq, copies: [...copies.keys()] };
  });
  if (!result) return null;
  await Promise.all(result.copies.map((copy) => storage.deletePrefix(`${userId}/${copy}/`).catch(() => {})));
  return result.seq;
}

/** Empties trash items whose 30 days are up. Returns the number of items purged. */
export async function sweepTrash(
  db: Database,
  storage: BlobStorage,
  onPurged: (userId: string, latestSeq: number) => void,
  now = new Date(),
): Promise<number> {
  const due = await db.col.items
    .find({ purgeAfter: { $ne: null, $lte: now } }, { projection: { _id: 1, userId: 1 } })
    .limit(500)
    .toArray();
  let purged = 0;
  for (const item of due) {
    // The item may already be gone with a folder purged earlier in this sweep.
    const seq = await purgeItem(db, storage, item.userId, item._id, null);
    if (seq !== null) {
      purged++;
      onPurged(item.userId, seq);
    }
  }
  return purged;
}

/**
 * Removes everything of accounts whose deletion was asked for (FR-ACC-06): stored files, items,
 * versions, devices, history and the account itself. Runs with the hourly sweep, well within the
 * 30 days the user is promised. Returns the number of accounts removed.
 */
export async function sweepDeletedAccounts(db: Database, storage: BlobStorage, now = new Date()): Promise<number> {
  const users = await db.col.users.find({ deleteRequestedAt: { $type: 'date', $lte: now } }, { projection: { _id: 1 } }).toArray();
  for (const { _id: userId } of users) {
    await storage.deletePrefix(`${userId}/`);
    await Promise.all([
      db.col.items.deleteMany({ userId }),
      db.col.versions.deleteMany({ userId }),
      db.col.uploads.deleteMany({ userId }),
      db.col.changes.deleteMany({ userId }),
      db.col.commands.deleteMany({ userId }),
      db.col.activity.deleteMany({ userId }),
      db.col.alerts.deleteMany({ userId }),
      db.col.devices.deleteMany({ userId }),
    ]);
    await db.col.users.deleteOne({ _id: userId });
  }
  return users.length;
}

/** Runs the trash sweep now and then every hour. Returns a function that stops it. */
export function startTrashSweeper(
  db: Database,
  storage: BlobStorage,
  onPurged: (userId: string, latestSeq: number) => void,
  everyMs = 60 * 60 * 1000,
): () => void {
  const run = () => {
    void sweepTrash(db, storage, onPurged).catch((err) => console.error('Trash sweep failed', err));
    void sweepDeletedAccounts(db, storage).catch((err) => console.error('Account clean-up failed', err));
  };
  run();
  const timer = setInterval(run, everyMs);
  timer.unref();
  return () => clearInterval(timer);
}
