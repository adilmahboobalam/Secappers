// /v1/changes — the change feed every device syncs from (FR-SYNC-01..03).
import { Router } from 'express';
import { z } from 'zod';
import { requireDevice } from '../auth.js';
import type { Database } from '../db.js';
import { AppError } from '../errors.js';
import { itemsToApi } from '../feed.js';

export function changeRoutes(db: Database): Router {
  const r = Router();

  r.get('/', requireDevice(db), async (req, res) => {
    const uid = res.locals.user.uid;
    const q = z
      .object({
        since: z.coerce.number().int().min(0),
        limit: z.coerce.number().int().min(1).max(1000).default(500),
      })
      .parse(req.query);

    const user = await db.col.users.findOne({ _id: uid }, { projection: { changeSeq: 1 } });
    if (!user) throw new AppError(404, 'not_found', 'Account not found. Create it first.');
    if (q.since > user.changeSeq) throw new AppError(422, 'validation_failed', 'since is ahead of the feed.');

    // Old changes are dropped after 90 days; a client that missed some must list the vault again.
    if (q.since < user.changeSeq) {
      const oldest = await db.col.changes.find({ userId: uid }).sort({ seq: 1 }).limit(1).next();
      if (!oldest || oldest.seq > q.since + 1) {
        throw new AppError(410, 'feed_expired', 'Too far behind. List the whole vault again.', { latestSeq: user.changeSeq });
      }
    }

    const page = await db.col.changes
      .find({ userId: uid, seq: { $gt: q.since } })
      .sort({ seq: 1 })
      .limit(q.limit + 1)
      .toArray();
    const hasMore = page.length > q.limit;
    const changes = page.slice(0, q.limit);

    const ids = [...new Set(changes.map((c) => c.itemId))];
    const items = await db.col.items.find({ _id: { $in: ids }, userId: uid }).toArray();
    const byId = new Map((await itemsToApi(db, items)).map((i) => [i.itemId, i]));

    res.json({
      changes: changes.map((c) => {
        const item = c.op === 'purge' ? undefined : byId.get(c.itemId);
        return {
          seq: c.seq,
          itemId: c.itemId,
          op: c.op,
          at: c.at.toISOString(),
          ...(c.deviceId ? { deviceId: c.deviceId } : {}),
          ...(item ? { item } : {}),
        };
      }),
      latestSeq: hasMore ? changes.at(-1)!.seq : user.changeSeq,
      hasMore,
    });
  });

  return r;
}
