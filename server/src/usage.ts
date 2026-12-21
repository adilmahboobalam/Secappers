// Storage use of one account (GET /v1/account/usage and the storage report).
import type { Database, UserDoc } from './db.js';

export async function computeUsage(db: Database, user: UserDoc) {
  // usedBytes counts every stored version (current, old and trashed).
  const totals = await db.col.items
    .aggregate<{ _id: boolean; total: number; count: number }>([
      { $match: { userId: user._id, type: 'file' } },
      { $group: { _id: { $ne: ['$deletedAt', null] }, total: { $sum: '$size' }, count: { $sum: 1 } } },
    ])
    .toArray();
  const live = totals.find((t) => t._id === false);
  const trashed = totals.find((t) => t._id === true);
  const currentBytes = (live?.total ?? 0) + (trashed?.total ?? 0);
  return {
    quotaBytes: user.quotaBytes,
    usedBytes: user.usedBytes,
    fileCount: live?.count ?? 0,
    versionBytes: Math.max(0, user.usedBytes - currentBytes),
    trashBytes: trashed?.total ?? 0,
  };
}
