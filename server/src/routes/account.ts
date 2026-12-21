// /v1/account — profile, key bundle and usage (FR-ACC, FR-VLT).
import { Router } from 'express';
import type { ActivityLog } from '../activity.js';
import { z } from 'zod';
import type { Config } from '../config.js';
import type { Database, UserDoc } from '../db.js';
import { AppError } from '../errors.js';
import { computeUsage } from '../usage.js';
import { aiFeatures, envelope60, kdfParams, keyBundle, p256PublicKey, sealedKey, uuid } from '../schemas.js';

const DEFAULT_AI = { anomalyDetection: true, recommendations: true, storageReport: true, organiser: true };
/** Deleting the account needs a sign-in in the last 5 minutes. */
const RECENT_SIGN_IN_SECONDS = 5 * 60;

function accountToApi(u: UserDoc) {
  return {
    userId: u._id,
    email: u.email,
    ...(u.displayName ? { displayName: u.displayName } : {}),
    vaultSetUp: !!u.keyBundle,
    mfaEnabled: u.mfaEnabled,
    quotaBytes: u.quotaBytes,
    usedBytes: u.usedBytes,
    /** Latest change number: a new device lists the vault, then follows the feed from here. */
    latestSeq: u.changeSeq,
    aiFeatures: u.aiFeatures,
    posture: u.posture ?? {},
    createdAt: u.createdAt.toISOString(),
    deleteRequestedAt: u.deleteRequestedAt?.toISOString() ?? null,
  };
}

export function accountRoutes(
  db: Database,
  config: Config,
  activity: ActivityLog,
  mfaEnrolled?: (uid: string) => Promise<boolean>,
): Router {
  const r = Router();

  const loadUser = async (uid: string) => {
    const user = await db.col.users.findOne({ _id: uid });
    if (!user) throw new AppError(404, 'not_found', 'Account not found. Create it first.');
    return user;
  };

  r.post('/', async (req, res) => {
    const { uid, email, emailVerified } = res.locals.user;
    if (!emailVerified) throw new AppError(403, 'email_not_verified', 'Verify your email address first.');
    const body = z.object({ displayName: z.string().trim().min(1).max(80).optional() }).strict().parse(req.body ?? {});

    const now = new Date();
    const result = await db.col.users.updateOne(
      { _id: uid },
      {
        $setOnInsert: {
          email,
          ...(body.displayName ? { displayName: body.displayName } : {}),
          quotaBytes: config.DEFAULT_QUOTA_BYTES,
          usedBytes: 0,
          changeSeq: 0,
          mfaEnabled: false,
          aiFeatures: DEFAULT_AI,
          createdAt: now,
          updatedAt: now,
          deleteRequestedAt: null,
        },
      },
      { upsert: true },
    );
    res.status(result.upsertedCount ? 201 : 200).json(accountToApi(await loadUser(uid)));
  });

  r.get('/', async (_req, res) => {
    let user = await loadUser(res.locals.user.uid);
    // Two-step sign-in is turned on and off with the sign-in provider; keep our copy in step.
    if (mfaEnrolled) {
      const on = await mfaEnrolled(user._id).catch(() => user.mfaEnabled);
      if (on !== user.mfaEnabled) {
        user = (await db.col.users.findOneAndUpdate(
          { _id: user._id },
          { $set: { mfaEnabled: on, updatedAt: new Date() } },
          { returnDocument: 'after' },
        ))!;
        await activity.fromRequest(res, 'mfa_changed');
      }
    }
    res.json(accountToApi(user));
  });

  r.patch('/', async (req, res) => {
    const body = z
      .object({
        displayName: z.string().trim().min(1).max(80).optional(),
        aiFeatures: aiFeatures.optional(),
        // Reported by the apps for the security score (FR-AI-04).
        posture: z
          .object({ recoveryKeyConfirmed: z.boolean(), passphraseStrength: z.enum(['weak', 'fair', 'strong']) })
          .partial()
          .strict()
          .optional(),
      })
      .strict()
      .parse(req.body);
    const set: Record<string, unknown> = { updatedAt: new Date() };
    if (body.displayName) set.displayName = body.displayName;
    for (const [k, v] of Object.entries(body.aiFeatures ?? {})) set[`aiFeatures.${k}`] = v;
    for (const [k, v] of Object.entries(body.posture ?? {})) set[`posture.${k}`] = v;
    const user = await db.col.users.findOneAndUpdate({ _id: res.locals.user.uid }, { $set: set }, { returnDocument: 'after' });
    if (!user) throw new AppError(404, 'not_found', 'Account not found. Create it first.');
    res.json(accountToApi(user));
  });

  r.delete('/', async (_req, res) => {
    const { uid, authTime } = res.locals.user;
    if (Date.now() / 1000 - authTime > RECENT_SIGN_IN_SECONDS) {
      throw new AppError(401, 'recent_sign_in_required', 'Sign in again to delete your account.');
    }
    const result = await db.col.users.updateOne({ _id: uid }, { $set: { deleteRequestedAt: new Date() } });
    if (!result.matchedCount) throw new AppError(404, 'not_found', 'Account not found.');
    // Devices are signed out now; data is purged by the clean-up job within 30 days (FR-ACC-06).
    await db.col.devices.updateMany({ userId: uid, revokedAt: null }, { $set: { revokedAt: new Date() } });
    res.status(202).end();
  });

  // ---- Key bundle ----------------------------------------------------------

  r.get('/keys', async (_req, res) => {
    const user = await loadUser(res.locals.user.uid);
    if (!user.keyBundle) throw new AppError(404, 'vault_not_set_up', 'The vault has not been set up yet.');
    res.json(user.keyBundle);
  });

  r.put('/keys', async (req, res) => {
    const bundle = keyBundle.parse(req.body);
    const result = await db.col.users.updateOne(
      { _id: res.locals.user.uid, keyBundle: { $exists: false } },
      { $set: { keyBundle: bundle, updatedAt: new Date() } },
    );
    if (!result.matchedCount) {
      await loadUser(res.locals.user.uid);
      throw new AppError(409, 'conflict', 'The vault is already set up.');
    }
    res.status(201).end();
  });

  r.put('/keys/passphrase', async (req, res) => {
    const body = z
      .object({ kdf: kdfParams, wrappedMasterKey: envelope60, expectedWrappedMasterKey: envelope60 })
      .strict()
      .parse(req.body);
    const result = await db.col.users.updateOne(
      { _id: res.locals.user.uid, 'keyBundle.wrappedMasterKey': body.expectedWrappedMasterKey },
      { $set: { 'keyBundle.kdf': body.kdf, 'keyBundle.wrappedMasterKey': body.wrappedMasterKey, updatedAt: new Date() } },
    );
    if (!result.matchedCount) {
      const user = await loadUser(res.locals.user.uid);
      if (!user.keyBundle) throw new AppError(404, 'vault_not_set_up', 'The vault has not been set up yet.');
      throw new AppError(409, 'conflict', 'The passphrase was changed on another device. Open the vault again.');
    }
    await activity.fromRequest(res, 'passphrase_changed');
    res.status(204).end();
  });

  r.put('/keys/recovery', async (req, res) => {
    const uid = res.locals.user.uid;
    const body = z
      .object({
        wrappedMasterKeyRecovery: envelope60,
        recoveryPublicKey: p256PublicKey,
        wrappedRecoveryPrivateKey: envelope60,
        sealedFolderKeys: z.array(z.object({ itemId: uuid, sealedFolderKey: sealedKey }).strict()).max(10000),
      })
      .strict()
      .parse(req.body);

    await db.transaction(async (session) => {
      const user = await db.col.users.findOne({ _id: uid }, { session });
      if (!user) throw new AppError(404, 'not_found', 'Account not found.');
      if (!user.keyBundle) throw new AppError(404, 'vault_not_set_up', 'The vault has not been set up yet.');

      // Every locked folder must get a key sealed to the new recovery key, or it could not be recovered.
      const locked = await db.col.items
        .find({ userId: uid, lock: { $exists: true } }, { session, projection: { _id: 1 } })
        .toArray();
      const given = new Set(body.sealedFolderKeys.map((s) => s.itemId));
      if (given.size !== locked.length || locked.some((l) => !given.has(l._id))) {
        throw new AppError(409, 'conflict', 'The list of locked folders has changed. Try again.', {
          lockedFolderIds: locked.map((l) => l._id),
        });
      }
      for (const s of body.sealedFolderKeys) {
        await db.col.items.updateOne({ _id: s.itemId, userId: uid }, { $set: { 'lock.sealedFolderKey': s.sealedFolderKey } }, { session });
      }
      await db.col.users.updateOne(
        { _id: uid },
        {
          $set: {
            'keyBundle.wrappedMasterKeyRecovery': body.wrappedMasterKeyRecovery,
            'keyBundle.recoveryPublicKey': body.recoveryPublicKey,
            'keyBundle.wrappedRecoveryPrivateKey': body.wrappedRecoveryPrivateKey,
            updatedAt: new Date(),
          },
        },
        { session },
      );
    });
    res.status(204).end();
  });

  // ---- Usage ---------------------------------------------------------------

  r.get('/usage', async (_req, res) => {
    res.json(await computeUsage(db, await loadUser(res.locals.user.uid)));
  });

  return r;
}
