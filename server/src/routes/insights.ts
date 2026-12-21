// /v1/insights — security score with recommendations (FR-AI-04) and storage report (FR-AI-06).
// Architecture 9.3: start at 100 and subtract weighted gaps; each gap is one recommendation.
import { Router } from 'express';
import { z } from 'zod';
import type { Config } from '../config.js';
import type { Database, UserDoc } from '../db.js';
import { AppError } from '../errors.js';
import { computeUsage } from '../usage.js';

const DAY = 24 * 3600_000;
const HIDE_FOR = 30 * DAY;

export interface Recommendation {
  id: string;
  title: string;
  reason: string;
  impact: number;
  action: string;
}

/** Compares dotted version numbers: negative when a < b. */
export function compareVersions(a: string, b: string): number {
  const pa = a.split(/[.+-]/).map((x) => parseInt(x, 10) || 0);
  const pb = b.split(/[.+-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d;
  }
  return 0;
}

export async function securityInsights(db: Database, config: Config, user: UserDoc) {
  const uid = user._id;
  const now = Date.now();
  const [devices, openAlerts] = await Promise.all([
    db.col.devices.find({ userId: uid, revokedAt: null }).toArray(),
    db.col.alerts.find({ userId: uid, status: 'open' }).toArray(),
  ]);
  const recs: Recommendation[] = [];
  const posture = user.posture ?? {};

  if (config.AUTH_MODE === 'firebase' && !user.mfaEnabled) {
    recs.push({ id: 'enable_mfa', title: 'Turn on two-step sign-in', reason: 'Anyone who learns your password can sign in from anywhere.', impact: 20, action: 'account/mfa' });
  }
  if (user.keyBundle && !posture.recoveryKeyConfirmed) {
    recs.push({ id: 'save_recovery_key', title: 'Confirm your recovery key is saved', reason: 'If you forget your passphrase, the recovery key is the only way back into your vault. Nobody, including Secapper, can reset it.', impact: 20, action: 'settings/recovery-key' });
  }
  if (posture.passphraseStrength === 'weak') {
    recs.push({ id: 'strengthen_passphrase', title: 'Use a stronger vault passphrase', reason: 'Your passphrase is short or common, so it could be guessed. Four or more random words are strong and easy to remember.', impact: 15, action: 'settings/passphrase' });
  }
  const highAlerts = openAlerts.filter((a) => a.severity === 'high' || a.severity === 'critical');
  if (highAlerts.length) {
    recs.push({ id: 'review_alerts', title: `Review ${highAlerts.length} security alert${highAlerts.length > 1 ? 's' : ''}`, reason: 'Unanswered alerts may mean someone else is using your account. Tell us if it was you.', impact: Math.min(20, 10 * highAlerts.length), action: 'alerts' });
  }
  const protectionOff = devices.filter((d) => d.platform === 'windows' && d.ransomwareProtection === false);
  if (protectionOff.length) {
    recs.push({ id: 'enable_ransomware_protection', title: 'Turn on ransomware protection', reason: `Ransomware protection is off on ${protectionOff.map((d) => d.name).join(', ')}. With it on, an attack is stopped and your folders are locked within seconds.`, impact: 15, action: 'protection' });
  }
  const idle = devices.filter((d) => now - d.lastSeenAt.getTime() > 30 * DAY);
  if (idle.length) {
    recs.push({ id: 'review_devices', title: `Sign out ${idle.length} unused device${idle.length > 1 ? 's' : ''}`, reason: `${idle.map((d) => d.name).join(', ')} ${idle.length > 1 ? 'have' : 'has'} not been used for over 30 days but can still open your vault.`, impact: Math.min(15, 5 * idle.length), action: 'settings/devices' });
  }
  const sensitive = devices.reduce((n, d) => n + (d.sensitiveUnlocked ?? 0), 0);
  if (sensitive > 0) {
    recs.push({ id: 'lock_sensitive_files', title: 'Lock your ID and finance files', reason: `${sensitive} file${sensitive > 1 ? 's' : ''} that look like IDs or financial records ${sensitive > 1 ? 'are' : 'is'} in folders without a lock. A locked folder needs its own password even when the vault is open.`, impact: 10, action: 'organiser' });
  }
  if (config.LATEST_APP_VERSION) {
    const old = devices.filter((d) => compareVersions(d.appVersion, config.LATEST_APP_VERSION!) < 0);
    if (old.length) {
      recs.push({ id: 'update_app', title: 'Update the Secapper app', reason: `${old.map((d) => d.name).join(', ')} ${old.length > 1 ? 'run' : 'runs'} an older version without the latest security fixes.`, impact: 5, action: 'update' });
    }
  }

  recs.sort((a, b) => b.impact - a.impact);
  const score = Math.max(0, 100 - recs.reduce((n, r) => n + r.impact, 0));
  const hidden = user.hiddenRecommendations ?? {};
  const visible = recs.filter((r) => !(hidden[r.id] && hidden[r.id]!.getTime() > now));
  return {
    score,
    recommendations: visible,
    hiddenCount: recs.length - visible.length,
    openAlerts: openAlerts.length,
    computedAt: new Date().toISOString(),
  };
}

export function insightRoutes(db: Database, config: Config): Router {
  const r = Router();

  const loadUser = async (uid: string) => {
    const user = await db.col.users.findOne({ _id: uid });
    if (!user) throw new AppError(404, 'not_found', 'Account not found. Create it first.');
    return user;
  };

  r.get('/security', async (_req, res) => {
    const user = await loadUser(res.locals.user.uid);
    if (user.aiFeatures?.recommendations === false) {
      throw new AppError(403, 'feature_disabled', 'Security recommendations are turned off in your settings.');
    }
    res.json(await securityInsights(db, config, user));
  });

  r.post('/recommendations/:recommendationId/dismiss', async (req, res) => {
    const id = z.string().regex(/^[a-z_]{2,40}$/).parse(req.params.recommendationId);
    const result = await db.col.users.updateOne(
      { _id: res.locals.user.uid },
      { $set: { [`hiddenRecommendations.${id}`]: new Date(Date.now() + HIDE_FOR) } },
    );
    if (!result.matchedCount) throw new AppError(404, 'not_found', 'Account not found.');
    res.status(204).end();
  });

  r.get('/storage', async (_req, res) => {
    const uid = res.locals.user.uid;
    const user = await loadUser(uid);
    if (user.aiFeatures?.storageReport === false) {
      throw new AppError(403, 'feature_disabled', 'The storage report is turned off in your settings.');
    }
    const now = Date.now();
    const usage = await computeUsage(db, user);
    const files = await db.col.items
      .find({ userId: uid, type: 'file', deletedAt: null }, { projection: { currentVersionId: 1, size: 1, createdAt: 1, updatedAt: 1, lastAccessedAt: 1 } })
      .toArray();

    // Duplicates: same keyed content hash (the server matches hashes without learning content).
    const hashOf = new Map<string, string>();
    const ids = files.map((f) => f.currentVersionId).filter((v): v is string => !!v);
    for (let i = 0; i < ids.length; i += 1000) {
      const vs = await db.col.versions.find({ _id: { $in: ids.slice(i, i + 1000) }, dedupHash: { $exists: true } }, { projection: { dedupHash: 1 } }).toArray();
      for (const v of vs) hashOf.set(v._id, v.dedupHash!);
    }
    const groups = new Map<string, typeof files>();
    for (const f of files) {
      const h = f.currentVersionId ? hashOf.get(f.currentVersionId) : undefined;
      if (!h || f.size === 0) continue;
      groups.set(h, [...(groups.get(h) ?? []), f]);
    }
    const duplicates = [...groups.values()]
      .filter((g) => g.length > 1)
      .map((g) => ({ itemIds: g.map((f) => f._id), size: g[0]!.size, reclaimableBytes: g[0]!.size * (g.length - 1) }))
      .sort((a, b) => b.reclaimableBytes - a.reclaimableBytes)
      .slice(0, 100);

    const largest = [...files].sort((a, b) => b.size - a.size).slice(0, 10).map((f) => ({ itemId: f._id, size: f.size }));

    const staleBefore = now - 182 * DAY;
    const stale = files
      .map((f) => ({ f, used: Math.max(f.updatedAt.getTime(), f.lastAccessedAt?.getTime() ?? 0) }))
      .filter(({ used }) => used < staleBefore)
      .sort((a, b) => b.f.size - a.f.size)
      .slice(0, 50)
      .map(({ f, used }) => ({ itemId: f._id, size: f.size, lastUsedAt: new Date(used).toISOString() }));

    // Forecast from the last 30 days of uploads.
    const since = new Date(now - 30 * DAY);
    const [growth] = await db.col.activity
      .aggregate<{ bytes: number; first: Date }>([
        { $match: { userId: uid, type: 'upload', at: { $gte: since } } },
        { $group: { _id: null, bytes: { $sum: { $ifNull: ['$bytes', 0] } }, first: { $min: '$at' } } },
      ])
      .toArray();
    const days = growth ? Math.max(7, (now - growth.first.getTime()) / DAY) : 30;
    const dailyGrowthBytes = Math.round((growth?.bytes ?? 0) / days);
    const left = Math.max(0, usage.quotaBytes - usage.usedBytes);
    const daysLeft = dailyGrowthBytes > 0 ? left / dailyGrowthBytes : Infinity;

    res.json({
      usage,
      duplicates,
      largest,
      stale,
      oldVersionBytes: usage.versionBytes,
      forecast: { fullAt: daysLeft <= 365 ? new Date(now + daysLeft * DAY).toISOString() : null, dailyGrowthBytes },
      computedAt: new Date().toISOString(),
    });
  });

  return r;
}
