// /v1/devices — signed-in devices and remote commands (FR-DEV, FR-RAN-05).
import crypto from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import type { ActivityLog } from '../activity.js';
import { raiseAlert } from '../anomaly.js';
import { requireDevice } from '../auth.js';
import type { CommandDoc, Database, DeviceDoc } from '../db.js';
import { AppError } from '../errors.js';
import { platform, uuid } from '../schemas.js';

/** Realtime/push hook: Phase 4 sends these over WebSocket and FCM. */
export type Notifier = (userId: string, event: { type: string; [k: string]: unknown }) => void;

function deviceToApi(d: DeviceDoc, currentId?: string) {
  return {
    deviceId: d._id,
    name: d.name,
    platform: d.platform,
    appVersion: d.appVersion,
    current: d._id === currentId,
    lastSyncSeq: d.lastSyncSeq,
    syncPaused: d.syncPaused,
    lastSeenAt: d.lastSeenAt.toISOString(),
    ...(d.ransomwareProtection !== undefined ? { ransomwareProtection: d.ransomwareProtection } : {}),
    ...(d.lastCountry ? { lastCountry: d.lastCountry } : {}),
    createdAt: d.createdAt.toISOString(),
  };
}

function commandToApi(c: CommandDoc) {
  return {
    commandId: c._id,
    type: c.type,
    createdAt: c.createdAt.toISOString(),
    deliveredAt: c.deliveredAt?.toISOString() ?? null,
    result: c.result,
  };
}

export function deviceRoutes(db: Database, notify: Notifier, activity: ActivityLog): Router {
  const r = Router();
  const device = requireDevice(db);
  const name = z.string().trim().min(1).max(80);

  const ensureAccount = async (uid: string) => {
    if (!(await db.col.users.countDocuments({ _id: uid }, { limit: 1 }))) {
      throw new AppError(404, 'not_found', 'Account not found. Create it first.');
    }
  };

  r.get('/', async (req, res) => {
    const list = await db.col.devices
      .find({ userId: res.locals.user.uid, revokedAt: null })
      .sort({ lastSeenAt: -1 })
      .toArray();
    const current = req.get('x-device-id');
    res.json({ data: list.map((d) => deviceToApi(d, current)) });
  });

  r.post('/', async (req, res) => {
    const uid = res.locals.user.uid;
    const body = z
      .object({ name, platform, appVersion: z.string().min(1).max(40), pushToken: z.string().max(4096).optional() })
      .strict()
      .parse(req.body);
    await ensureAccount(uid);
    const now = new Date();
    const doc: DeviceDoc = {
      _id: crypto.randomUUID(),
      userId: uid,
      name: body.name,
      platform: body.platform,
      appVersion: body.appVersion,
      ...(body.pushToken ? { pushToken: body.pushToken } : {}),
      lastSyncSeq: 0,
      syncPaused: false,
      lastSeenAt: now,
      revokedAt: null,
      createdAt: now,
    };
    const others = await db.col.devices.countDocuments({ userId: uid, revokedAt: null });
    await db.col.devices.insertOne(doc);
    notify(uid, { type: 'device_added', deviceId: doc._id, name: doc.name, platform: doc.platform }); // FR-DEV-03
    res.locals.device = doc;
    await activity.fromRequest(res, 'sign_in');
    if (others > 0) {
      // A new sign-in while other devices are signed in: the user can say "this wasn't me" (FR-DEV-03).
      const country = res.locals.country as string | undefined;
      await raiseAlert(db, notify, {
        userId: uid,
        kind: 'new_device',
        severity: 'low',
        reasons: [`New sign-in on ${doc.platform === 'android' ? 'an Android phone' : 'a Windows PC'} named "${doc.name}"${country ? ` (${country})` : ''}`],
        deviceId: doc._id,
        startedAt: now,
        actionsTaken: [],
      });
    }
    res.status(201).json(deviceToApi(doc, doc._id));
  });

  // ---- This device ---------------------------------------------------------

  r.patch('/me', device, async (req, res) => {
    const body = z
      .object({
        lastSyncSeq: z.number().int().min(0).optional(),
        pushToken: z.string().max(4096).optional(),
        appVersion: z.string().min(1).max(40).optional(),
        syncPaused: z.boolean().optional(),
        ransomwareProtection: z.boolean().optional(),
        sensitiveUnlocked: z.number().int().min(0).max(1_000_000).optional(),
      })
      .strict()
      .parse(req.body);
    const updated = await db.col.devices.findOneAndUpdate(
      { _id: res.locals.device._id },
      { $set: body },
      { returnDocument: 'after' },
    );
    res.json(deviceToApi(updated!, updated!._id));
  });

  r.get('/me/commands', device, async (_req, res) => {
    const d = res.locals.device;
    const pending = await db.col.commands.find({ deviceId: d._id, result: null }).sort({ createdAt: 1 }).toArray();
    if (pending.length) {
      await db.col.commands.updateMany(
        { _id: { $in: pending.map((c) => c._id) }, deliveredAt: null },
        { $set: { deliveredAt: new Date() } },
      );
    }
    res.json({ data: pending.map(commandToApi) });
  });

  r.post('/me/commands/:commandId/ack', device, async (req, res) => {
    const commandId = uuid.parse(req.params.commandId);
    const body = z
      .object({ result: z.enum(['done', 'failed']), detail: z.string().max(500).optional() })
      .strict()
      .parse(req.body);
    const result = await db.col.commands.updateOne(
      { _id: commandId, deviceId: res.locals.device._id },
      { $set: { result: body.result, ...(body.detail ? { detail: body.detail } : {}), deliveredAt: new Date() } },
    );
    if (!result.matchedCount) throw new AppError(404, 'not_found', 'Command not found.');
    res.status(204).end();
  });

  // ---- Other devices -------------------------------------------------------

  const loadDevice = async (uid: string, deviceId: string) => {
    const d = await db.col.devices.findOne({ _id: uuid.parse(deviceId), userId: uid, revokedAt: null });
    if (!d) throw new AppError(404, 'not_found', 'Device not found.');
    return d;
  };

  r.patch('/:deviceId', async (req, res) => {
    const uid = res.locals.user.uid;
    const d = await loadDevice(uid, req.params.deviceId!);
    const body = z.object({ name }).strict().parse(req.body);
    await db.col.devices.updateOne({ _id: d._id }, { $set: { name: body.name } });
    res.json(deviceToApi({ ...d, name: body.name }, req.get('x-device-id')));
  });

  r.delete('/:deviceId', async (req, res) => {
    const uid = res.locals.user.uid;
    const d = await loadDevice(uid, req.params.deviceId!);
    const now = new Date();
    await db.col.devices.updateOne({ _id: d._id }, { $set: { revokedAt: now }, $unset: { pushToken: '' } });
    // The device learns it was signed out from its next request (401 device_revoked),
    // or from this command if it is online, and then deletes its stored keys (FR-DEV-02).
    await db.col.commands.insertOne({
      _id: crypto.randomUUID(), userId: uid, deviceId: d._id, type: 'sign_out', createdAt: now, deliveredAt: null, result: null,
    });
    notify(uid, { type: 'device_revoked', deviceId: d._id });
    await activity.record({ userId: uid, deviceId: req.get('x-device-id') ?? null, type: 'device_revoked' });
    res.status(204).end();
  });

  r.post('/:deviceId/commands', async (req, res) => {
    const uid = res.locals.user.uid;
    const d = await loadDevice(uid, req.params.deviceId!);
    const body = z.object({ type: z.literal('panic_lock') }).strict().parse(req.body);
    const cmd: CommandDoc = {
      _id: crypto.randomUUID(), userId: uid, deviceId: d._id, type: body.type, createdAt: new Date(), deliveredAt: null, result: null,
    };
    await db.col.commands.insertOne(cmd);
    notify(uid, { type: 'command', deviceId: d._id, commandId: cmd._id, command: cmd.type });
    res.status(202).json(commandToApi(cmd));
  });

  return r;
}
