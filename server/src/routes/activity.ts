// /v1/activity and /v1/alerts (FR-ACT-01/02, FR-RAN-02, FR-AI-01/02).
import crypto from 'node:crypto';
import { Router } from 'express';
import { ObjectId } from 'mongodb';
import { z } from 'zod';
import { DEVICE_REPORTED, type ActivityLog } from '../activity.js';
import { alertToApi, raiseAlert } from '../anomaly.js';
import { requireDevice } from '../auth.js';
import { ACTIVITY_TYPES, type ActivityDoc, type Database } from '../db.js';
import { AppError } from '../errors.js';
import { uuid } from '../schemas.js';
import type { Notifier } from './devices.js';

const DAY = 24 * 3600_000;
const activityType = z.enum(ACTIVITY_TYPES);
const isoDate = z.string().datetime({ offset: true });

async function deviceNames(db: Database, userId: string) {
  const list = await db.col.devices.find({ userId }, { projection: { name: 1 } }).toArray();
  return new Map(list.map((d) => [d._id, d.name]));
}

function activityToApi(a: ActivityDoc, names: Map<string, string>) {
  return {
    activityId: a._id!.toHexString(),
    type: a.type,
    at: a.at.toISOString(),
    ...(a.deviceId ? { deviceId: a.deviceId, deviceName: names.get(a.deviceId) ?? 'Removed device' } : {}),
    ...(a.itemId ? { itemId: a.itemId } : {}),
    ...(a.country ? { country: a.country } : {}),
    ...(a.count && a.count > 1 ? { count: a.count } : {}),
    ...(a.bytes ? { bytes: a.bytes } : {}),
  };
}

const csvCell = (v: unknown) => {
  const s = v === undefined || v === null ? '' : String(v);
  // Quote everything; neutralise spreadsheet formulas (CSV injection).
  return `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`;
};

export function activityRoutes(db: Database, activity: ActivityLog): Router {
  const r = Router();

  const filterFrom = (uid: string, q: { type?: string; deviceId?: string; from?: string; to?: string }) => {
    const f: Record<string, unknown> = { userId: uid };
    if (q.type) f.type = q.type;
    if (q.deviceId) f.deviceId = q.deviceId;
    if (q.from || q.to) f.at = { ...(q.from ? { $gte: new Date(q.from) } : {}), ...(q.to ? { $lte: new Date(q.to) } : {}) };
    return f;
  };

  r.get('/', async (req, res) => {
    const uid = res.locals.user.uid;
    const q = z
      .object({
        type: activityType.optional(),
        deviceId: uuid.optional(),
        from: isoDate.optional(),
        to: isoDate.optional(),
        cursor: z.string().regex(/^[0-9a-f]{24}$/).optional(),
        limit: z.coerce.number().int().min(1).max(500).default(100),
      })
      .parse(req.query);
    const filter = filterFrom(uid, q);
    if (q.cursor) filter._id = { $lt: new ObjectId(q.cursor) };
    const page = await db.col.activity.find(filter).sort({ _id: -1 }).limit(q.limit + 1).toArray();
    const more = page.length > q.limit;
    const list = page.slice(0, q.limit);
    const names = await deviceNames(db, uid);
    res.json({ data: list.map((a) => activityToApi(a, names)), nextCursor: more ? list.at(-1)!._id!.toHexString() : null });
  });

  r.post('/', requireDevice(db), async (req, res) => {
    const body = z
      .object({
        events: z
          .array(
            z
              .object({
                type: z.enum(DEVICE_REPORTED as [string, ...string[]]),
                at: isoDate,
                itemId: uuid.optional(),
                count: z.number().int().min(1).max(100_000).optional(),
              })
              .strict(),
          )
          .min(1)
          .max(100),
      })
      .strict()
      .parse(req.body);
    const now = Date.now();
    for (const e of body.events) {
      const at = new Date(e.at).getTime();
      // Queued offline events are accepted for a week; the clock may be a little ahead.
      if (at > now + 5 * 60_000 || at < now - 7 * DAY) throw new AppError(400, 'validation_failed', 'Event time is out of range.');
    }
    for (const e of body.events) {
      await activity.record({
        userId: res.locals.user.uid,
        deviceId: res.locals.device._id,
        type: e.type as ActivityDoc['type'],
        at: new Date(e.at),
        ...(e.itemId ? { itemId: e.itemId } : {}),
        ...(e.count ? { count: e.count } : {}),
        ...(res.locals.country ? { country: res.locals.country } : {}),
      });
    }
    res.status(202).end();
  });

  r.get('/export', async (req, res) => {
    const uid = res.locals.user.uid;
    const q = z.object({ from: isoDate.optional(), to: isoDate.optional() }).parse(req.query);
    const names = await deviceNames(db, uid);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="secapper-activity.csv"');
    res.write('time,event,device,item,count,bytes,country\r\n');
    const cursor = db.col.activity.find(filterFrom(uid, q)).sort({ at: -1 }).limit(100_000);
    for await (const a of cursor) {
      res.write(
        [a.at.toISOString(), a.type, a.deviceId ? names.get(a.deviceId) ?? 'Removed device' : '', a.itemId, a.count ?? 1, a.bytes, a.country]
          .map(csvCell)
          .join(',') + '\r\n',
      );
    }
    res.end();
  });

  return r;
}

export function alertRoutes(db: Database, notify: Notifier, activity: ActivityLog): Router {
  const r = Router();

  r.get('/', async (req, res) => {
    const uid = res.locals.user.uid;
    const q = z
      .object({
        status: z.enum(['open', 'confirmed', 'dismissed']).optional(),
        cursor: z.string().datetime({ offset: true }).optional(),
        limit: z.coerce.number().int().min(1).max(200).default(50),
      })
      .parse(req.query);
    const filter: Record<string, unknown> = { userId: uid };
    if (q.status) filter.status = q.status;
    if (q.cursor) filter.createdAt = { $lt: new Date(q.cursor) };
    const page = await db.col.alerts.find(filter).sort({ createdAt: -1 }).limit(q.limit + 1).toArray();
    const more = page.length > q.limit;
    const list = page.slice(0, q.limit);
    res.json({ data: list.map(alertToApi), nextCursor: more ? list.at(-1)!.createdAt.toISOString() : null });
  });

  // A PC reports ransomware it stopped; the user's other devices hear about it at once (FR-RAN-02).
  r.post('/', requireDevice(db), async (req, res) => {
    const body = z
      .object({
        kind: z.literal('ransomware'),
        severity: z.enum(['low', 'medium', 'high', 'critical']),
        score: z.number().min(0).max(1).optional(),
        startedAt: isoDate,
        reasons: z.array(z.string().max(200)).min(1).max(20),
        affectedItemIds: z.array(uuid).max(10_000).optional(),
        actionsTaken: z.array(z.enum(['local_folders_locked', 'sync_paused'])).max(5).optional(),
      })
      .strict()
      .parse(req.body);
    const alert = await raiseAlert(db, notify, {
      userId: res.locals.user.uid,
      kind: 'ransomware',
      severity: body.severity,
      ...(body.score !== undefined ? { score: body.score } : {}),
      reasons: body.reasons,
      deviceId: res.locals.device._id,
      startedAt: new Date(body.startedAt),
      ...(body.affectedItemIds?.length ? { affectedItemIds: body.affectedItemIds } : {}),
      actionsTaken: body.actionsTaken ?? [],
    });
    await activity.fromRequest(res, 'threat_detected');
    res.status(201).json(alertToApi(alert));
  });

  r.patch('/:alertId', async (req, res) => {
    const uid = res.locals.user.uid;
    const alertId = uuid.parse(req.params.alertId);
    const body = z.object({ status: z.enum(['confirmed', 'dismissed']) }).strict().parse(req.body);
    const alert = await db.col.alerts.findOneAndUpdate(
      { _id: alertId, userId: uid },
      { $set: { status: body.status, resolvedAt: new Date() } },
      { returnDocument: 'after' },
    );
    if (!alert) throw new AppError(404, 'not_found', 'Alert not found.');

    // "This wasn't me" on a sign-in or unusual-activity alert signs that device out.
    const caller = req.get('x-device-id');
    if (body.status === 'confirmed' && alert.kind !== 'ransomware' && alert.deviceId && alert.deviceId !== caller) {
      const revoked = await db.col.devices.findOneAndUpdate(
        { _id: alert.deviceId, userId: uid, revokedAt: null },
        { $set: { revokedAt: new Date() }, $unset: { pushToken: '' } },
      );
      if (revoked) {
        await db.col.commands.insertOne({
          _id: crypto.randomUUID(), userId: uid, deviceId: alert.deviceId, type: 'sign_out', createdAt: new Date(), deliveredAt: null, result: null,
        });
        await db.col.alerts.updateOne({ _id: alert._id }, { $addToSet: { actionsTaken: 'device_signed_out' } });
        alert.actionsTaken = [...(alert.actionsTaken ?? []), 'device_signed_out'];
        notify(uid, { type: 'device_revoked', deviceId: alert.deviceId });
        await activity.record({ userId: uid, deviceId: caller ?? null, type: 'device_revoked' });
      }
    }
    res.json(alertToApi(alert));
  });

  return r;
}
