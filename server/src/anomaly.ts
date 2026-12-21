// Unusual activity (FR-AI-01, FR-AI-02): turns the activity log into hourly windows of numbers,
// has them scored, and raises alerts. Scoring is done by the AI service (ai/, Isolation Forest per
// user) when AI_SERVICE_URL is set, and by the same rules built in here otherwise or when the
// service cannot be reached. Only counts, sizes, hours and flags are sent (FR-AI-07).
import crypto from 'node:crypto';
import type { ActivityDoc, AlertDoc, Database, Severity } from './db.js';
import type { Notifier } from './routes/devices.js';

export interface ActivityWindow {
  hour: number;
  weekday: number;
  newDevice: boolean;
  newCountry: boolean;
  country?: string;
  failedUnlocks: number;
  downloads: number;
  downloadBytes: number;
  deletes: number;
  uploads: number;
  deviceActiveDays: number;
}

export interface ScoreRequest {
  userKey: string;
  current: ActivityWindow;
  history: ActivityWindow[];
  historyDays: number;
}

export interface ScoreResult {
  score: number;
  severity: Severity | null;
  reasons: string[];
  method: string;
  requirePassphrase: boolean;
}

export type Scorer = (req: ScoreRequest) => Promise<ScoreResult>;

export const ALERT = 0.6;
export const HIGH = 0.7;
export const PASSPHRASE = 0.8;
const HOUR = 3600_000;
const DAY = 24 * HOUR;
const HISTORY_DAYS = 60;
const MAX_HISTORY = 5000;

const FAILED = new Set(['vault_open_failed', 'folder_unlock_failed', 'local_unlock_failed']);
const DELETES = new Set(['trash', 'purge']);
/** Events that are scored at once instead of after the burst settles. */
const URGENT = new Set(['sign_in', 'vault_open', 'vault_open_failed', 'folder_unlock_failed']);
/** Events worth scoring at all. */
const SCORED = new Set([...URGENT, 'download', 'trash', 'purge', 'local_unlock_failed', 'upload']);

export function severityOf(score: number): Severity | null {
  if (score >= PASSPHRASE) return 'critical';
  if (score >= HIGH) return 'high';
  if (score >= ALERT) return 'medium';
  return null;
}

/** The AI service's rules (ai/secapper_ai/anomaly.py, rules()); used without the service. */
export function ruleScore(w: ActivityWindow): ScoreResult {
  const signals: Array<[number, string]> = [];
  const failed = `${w.failedUnlocks} failed unlock attempts in an hour`;
  if (w.failedUnlocks >= 10) signals.push([0.9, failed]);
  else if (w.failedUnlocks >= 5) signals.push([0.75, failed]);
  else if (w.failedUnlocks >= 3) signals.push([0.45, failed]);
  if (w.deletes >= 100) signals.push([0.8, `${w.deletes} files deleted in an hour`]);
  else if (w.deletes >= 40) signals.push([0.62, `${w.deletes} files deleted in an hour`]);
  const mb = w.downloadBytes / 1_000_000;
  const dl = `${w.downloads} files (${Math.round(mb).toLocaleString('en')} MB) downloaded in an hour`;
  if (w.downloads >= 300 || mb >= 2000) signals.push([0.75, dl]);
  else if (w.downloads >= 100 || mb >= 500) signals.push([0.6, dl]);
  if (w.newCountry) signals.push([0.6, w.country ? `Country never seen before (${w.country})` : 'Country never seen before']);
  if (w.newDevice) signals.push([0.3, 'Activity from a newly signed-in device']);
  if (!signals.length) return { score: 0, severity: null, reasons: [], method: 'rules', requirePassphrase: false };
  signals.sort((a, b) => b[0] - a[0]);
  const score = Math.round(Math.min(1, signals[0]![0] + 0.1 * signals.slice(1).filter(([s]) => s >= 0.3).length) * 1000) / 1000;
  return { score, severity: severityOf(score), reasons: signals.map(([, r]) => r), method: 'rules', requirePassphrase: score >= PASSPHRASE };
}

export const localScorer: Scorer = async (req) => ruleScore(req.current);

/** Calls the AI service; falls back to the rules if it is down or slow. */
export function remoteScorer(url: string, token?: string, timeoutMs = 4000): Scorer {
  return async (req) => {
    try {
      const res = await fetch(new URL('/v1/anomaly/score', url), {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(token ? { 'x-ai-token': token } : {}) },
        body: JSON.stringify(req),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) throw new Error(`AI service answered ${res.status}`);
      const body = (await res.json()) as ScoreResult;
      return { ...body, severity: severityOf(body.score) };
    } catch (err) {
      console.warn('AI service unavailable, using rules:', (err as Error).message);
      return { ...ruleScore(req.current), method: 'rules (AI service unavailable)' };
    }
  };
}

// ---------------------------------------------------------------- windows

interface Counts {
  failedUnlocks: number;
  downloads: number;
  downloadBytes: number;
  deletes: number;
  uploads: number;
  country?: string;
}

function add(c: Counts, a: Pick<ActivityDoc, 'type' | 'count' | 'bytes' | 'country'>) {
  const n = a.count ?? 1;
  if (FAILED.has(a.type)) c.failedUnlocks += n;
  else if (a.type === 'download') {
    c.downloads += n;
    c.downloadBytes += a.bytes ?? 0;
  } else if (DELETES.has(a.type)) c.deletes += n;
  else if (a.type === 'upload') c.uploads += n;
  if (a.country) c.country = a.country;
}

const empty = (): Counts => ({ failedUnlocks: 0, downloads: 0, downloadBytes: 0, deletes: 0, uploads: 0 });

/** Builds the current window of one device and the user's history of hourly windows. */
export async function buildWindows(db: Database, userId: string, deviceId: string, now = new Date()) {
  const since = new Date(now.getTime() - HISTORY_DAYS * DAY);
  const hourAgo = new Date(now.getTime() - HOUR);
  const [user, devices, recent, older, confirmed] = await Promise.all([
    db.col.users.findOne({ _id: userId }, { projection: { createdAt: 1 } }),
    db.col.devices.find({ userId }, { projection: { _id: 1, createdAt: 1 } }).toArray(),
    db.col.activity.find({ userId, deviceId, at: { $gt: hourAgo, $lte: now } }).toArray(),
    db.col.activity
      .find({ userId, at: { $gt: since, $lte: hourAgo } }, { projection: { deviceId: 1, type: 1, count: 1, bytes: 1, country: 1, at: 1 } })
      .sort({ at: 1 })
      .toArray(),
    // Windows the user said were not them stay out of what the model learns as normal.
    db.col.alerts.find({ userId, kind: 'anomaly', status: 'confirmed' }, { projection: { deviceId: 1, startedAt: 1 } }).toArray(),
  ]);

  const created = new Map(devices.map((d) => [d._id, d.createdAt.getTime()]));
  const firstDevice = Math.min(...devices.map((d) => d.createdAt.getTime()));
  const isNew = (dev: string | null, at: number) => {
    const c = dev ? created.get(dev) : undefined;
    return c !== undefined && c > firstDevice && at - c < DAY;
  };
  const excluded = new Set(confirmed.map((a) => `${a.deviceId}:${Math.floor(a.startedAt.getTime() / HOUR)}`));

  // History: one window per device and hour that had activity.
  const buckets = new Map<string, Counts & { dev: string | null; hour: number }>();
  const activeDays = new Map<string, Set<number>>();
  const countries = new Set<string>();
  for (const a of older) {
    const hour = Math.floor(a.at.getTime() / HOUR);
    const key = `${a.deviceId}:${hour}`;
    let b = buckets.get(key);
    if (!b) buckets.set(key, (b = { ...empty(), dev: a.deviceId, hour }));
    add(b, a);
    if (a.country) countries.add(a.country);
  }
  const history: ActivityWindow[] = [];
  for (const [key, b] of buckets) {
    if (excluded.has(key)) continue;
    const dayIndex = Math.floor(b.hour / 24);
    const seen = activeDays.get(b.dev ?? '-') ?? new Set<number>();
    activeDays.set(b.dev ?? '-', seen);
    const at = new Date(b.hour * HOUR);
    history.push({
      hour: at.getUTCHours(),
      weekday: (at.getUTCDay() + 6) % 7,
      newDevice: isNew(b.dev, b.hour * HOUR),
      newCountry: false,
      failedUnlocks: b.failedUnlocks,
      downloads: b.downloads,
      downloadBytes: b.downloadBytes,
      deletes: b.deletes,
      uploads: b.uploads,
      deviceActiveDays: [...seen].filter((d) => d < dayIndex).length,
    });
    seen.add(dayIndex);
  }

  const cur = empty();
  for (const a of recent) add(cur, a);
  const today = Math.floor(now.getTime() / DAY);
  const current: ActivityWindow = {
    hour: now.getUTCHours(),
    weekday: (now.getUTCDay() + 6) % 7,
    newDevice: isNew(deviceId, now.getTime()),
    newCountry: !!cur.country && countries.size > 0 && !countries.has(cur.country),
    ...(cur.country ? { country: cur.country } : {}),
    failedUnlocks: cur.failedUnlocks,
    downloads: cur.downloads,
    downloadBytes: cur.downloadBytes,
    deletes: cur.deletes,
    uploads: cur.uploads,
    deviceActiveDays: [...(activeDays.get(deviceId) ?? [])].filter((d) => d < today).length,
  };
  const historyDays = Math.floor((now.getTime() - (user?.createdAt.getTime() ?? now.getTime())) / DAY);
  return { current, history: history.slice(-MAX_HISTORY), historyDays: Math.min(historyDays, HISTORY_DAYS) };
}

// ---------------------------------------------------------------- monitor

export function alertToApi(a: AlertDoc) {
  return {
    alertId: a._id,
    kind: a.kind,
    severity: a.severity,
    ...(a.score !== undefined ? { score: a.score } : {}),
    status: a.status,
    reasons: a.reasons,
    ...(a.deviceId ? { deviceId: a.deviceId } : {}),
    startedAt: a.startedAt.toISOString(),
    ...(a.affectedItemIds?.length ? { affectedItemIds: a.affectedItemIds } : {}),
    actionsTaken: a.actionsTaken ?? [],
    ...(a.method ? { method: a.method } : {}),
    createdAt: a.createdAt.toISOString(),
  };
}

/** Saves an alert and tells the user's devices about it (realtime `alert`). */
export async function raiseAlert(db: Database, notify: Notifier, alert: Omit<AlertDoc, '_id' | 'createdAt' | 'status'>) {
  const doc: AlertDoc = { ...alert, _id: crypto.randomUUID(), status: 'open', createdAt: new Date() };
  await db.col.alerts.insertOne(doc);
  notify(doc.userId, { type: 'alert', alertId: doc._id, kind: doc.kind, severity: doc.severity, summary: doc.reasons[0] ?? '' });
  return doc;
}

export interface AnomalyMonitor {
  /** Called for every recorded activity. */
  onActivity(doc: ActivityDoc): void;
  /** Scores one device now (tests, and urgent events). */
  scoreNow(userId: string, deviceId: string): Promise<ScoreResult | null>;
  /** Resolves when no scoring is pending (tests). */
  idle(): Promise<void>;
  close(): void;
}

export function createAnomalyMonitor(opts: { db: Database; scorer: Scorer; notify: Notifier; debounceMs: number }): AnomalyMonitor {
  const { db, scorer, notify, debounceMs } = opts;
  const timers = new Map<string, NodeJS.Timeout>();
  const running = new Set<Promise<unknown>>();

  const scoreNow = async (userId: string, deviceId: string): Promise<ScoreResult | null> => {
    const user = await db.col.users.findOne({ _id: userId }, { projection: { aiFeatures: 1 } });
    if (!user || user.aiFeatures?.anomalyDetection === false) return null; // FR-AI-08
    const { current, history, historyDays } = await buildWindows(db, userId, deviceId);
    const userKey = crypto.createHash('sha256').update(`secapper-ai:${userId}`).digest('hex').slice(0, 32);
    const result = await scorer({ userKey, current, history, historyDays });
    if (result.score < ALERT) return result;

    const severity = severityOf(result.score)!;
    const since = new Date(Date.now() - 6 * HOUR);
    const open = await db.col.alerts.findOne({ userId, deviceId, kind: 'anomaly', status: 'open', createdAt: { $gt: since } });
    let alert: AlertDoc;
    if (open) {
      if ((open.score ?? 0) >= result.score) return result;
      await db.col.alerts.updateOne(
        { _id: open._id },
        { $set: { score: result.score, severity, reasons: result.reasons, window: { ...current }, method: result.method } },
      );
      alert = { ...open, score: result.score, severity, reasons: result.reasons };
      notify(userId, { type: 'alert', alertId: open._id, kind: 'anomaly', severity, summary: result.reasons[0] ?? '' });
    } else {
      alert = await raiseAlert(db, notify, {
        userId, kind: 'anomaly', severity, score: result.score, reasons: result.reasons, deviceId,
        startedAt: new Date(Math.floor(Date.now() / HOUR) * HOUR), window: { ...current }, method: result.method, actionsTaken: [],
      });
    }
    // FR-AI-02: above the second threshold the device must prove it knows the passphrase again.
    if (result.requirePassphrase && !(alert.actionsTaken ?? []).includes('passphrase_required')) {
      const cmd = { _id: crypto.randomUUID(), userId, deviceId, type: 'require_passphrase' as const, createdAt: new Date(), deliveredAt: null, result: null };
      await db.col.commands.insertOne(cmd);
      await db.col.alerts.updateOne({ _id: alert._id }, { $addToSet: { actionsTaken: 'passphrase_required' } });
      notify(userId, { type: 'command', deviceId, commandId: cmd._id, command: cmd.type });
    }
    return result;
  };

  const run = (userId: string, deviceId: string) => {
    const p = scoreNow(userId, deviceId)
      .catch((err) => console.error('Anomaly scoring failed', err))
      .finally(() => running.delete(p));
    running.add(p);
  };

  return {
    onActivity(doc) {
      if (!doc.deviceId || !SCORED.has(doc.type)) return;
      const key = `${doc.userId}:${doc.deviceId}`;
      if (timers.has(key)) return; // already waiting: this event joins that window
      const delay = URGENT.has(doc.type) ? Math.min(250, debounceMs) : debounceMs;
      timers.set(
        key,
        setTimeout(() => {
          timers.delete(key);
          run(doc.userId, doc.deviceId!);
        }, delay).unref(),
      );
    },
    scoreNow,
    async idle() {
      for (let i = 0; i < 50 && (timers.size || running.size); i++) {
        await Promise.all([...running]);
        if (timers.size) await new Promise((r) => setTimeout(r, 20));
      }
    },
    close() {
      for (const t of timers.values()) clearTimeout(t);
      timers.clear();
    },
  };
}
