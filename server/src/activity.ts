// Activity log (FR-ACT-01): what happened, when, on which device. Never names or contents.
import type { Response } from 'express';
import type { ActivityDoc, ActivityType, Database } from './db.js';

export interface ActivityLog {
  /** Records an event; never throws (a failed log write must not fail the user's request). */
  record(entry: Omit<ActivityDoc, '_id' | 'at'> & { at?: Date }): Promise<void>;
  /** Shorthand inside a route: user, device and country come from the request. */
  fromRequest(res: Response, type: ActivityType, extra?: Partial<Pick<ActivityDoc, 'itemId' | 'count' | 'bytes'>>): Promise<void>;
}

export type ActivityListener = (doc: ActivityDoc) => void;

export function createActivityLog(db: Database, listener: ActivityListener = () => {}): ActivityLog {
  const log: ActivityLog = {
    async record(entry) {
      const doc: ActivityDoc = { ...entry, at: entry.at ?? new Date() };
      try {
        await db.col.activity.insertOne(doc);
        listener(doc);
      } catch (err) {
        console.error('Activity log write failed', err);
      }
    },
    fromRequest(res, type, extra = {}) {
      const country = res.locals.country as string | undefined;
      return log.record({
        userId: res.locals.user.uid,
        deviceId: res.locals.device?._id ?? null,
        type,
        ...extra,
        ...(country ? { country } : {}),
      });
    },
  };
  return log;
}

/** Event types a device may report itself (POST /v1/activity); the rest the server records. */
export const DEVICE_REPORTED: readonly ActivityType[] = [
  'vault_open',
  'vault_open_failed',
  'folder_lock',
  'folder_unlock',
  'folder_unlock_failed',
  'local_lock',
  'local_unlock',
  'local_unlock_failed',
  'threat_detected',
  'recovery_used',
];
