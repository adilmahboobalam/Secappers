// /v1/dev — sign-in for development and tests (AUTH_MODE=dev only; refused in production).
// Mirrors the Firebase Identity Toolkit flow the apps use in production, including TOTP two-step
// sign-in (FR-ACC-04), so the apps' screens can be tested end to end without a Firebase project.
// Passwords are not checked here: any email signs in.
import crypto from 'node:crypto';
import { Router, type Request } from 'express';
import { z } from 'zod';
import { signDevToken, type TokenVerifier } from '../auth.js';
import type { Database } from '../db.js';
import { AppError } from '../errors.js';
import { newSecret, verifyTotp } from '../totp.js';

const ID_TOKEN_SECONDS = 3600;
const REFRESH_DAYS = 30;
const PENDING_SECONDS = 5 * 60;
const ENROLL_SECONDS = 10 * 60;
const MAX_CODE_ATTEMPTS = 5;
/** Turning two-step sign-in off needs a sign-in (with the code) in the last 5 minutes. */
const RECENT_SIGN_IN_SECONDS = 5 * 60;
export const DEV_MFA_ENROLLMENT_ID = 'totp';

export interface DevMfaDoc {
  _id: string;
  secret: string;
  enrolledAt: Date;
}

type Signed = { typ: string; exp: number; [k: string]: unknown };

function seal(secret: string, body: Signed): string {
  const payload = Buffer.from(JSON.stringify(body)).toString('base64url');
  const sig = crypto.createHmac('sha256', `${secret}:blob`).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function open(secret: string, token: string, typ: string): Signed {
  const [payload, sig] = token.split('.');
  if (!payload || !sig) throw new AppError(400, 'invalid_token', 'This sign-in step expired. Start again.');
  const expected = crypto.createHmac('sha256', `${secret}:blob`).update(payload).digest();
  const given = Buffer.from(sig, 'base64url');
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    throw new AppError(400, 'invalid_token', 'This sign-in step expired. Start again.');
  }
  const body = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Signed;
  if (body.typ !== typ || body.exp < Date.now() / 1000) throw new AppError(400, 'invalid_token', 'This sign-in step expired. Start again.');
  return body;
}

const uidFor = (email: string) => `dev${crypto.createHash('sha256').update(email).digest('hex').slice(0, 24)}`;
const now = () => Math.floor(Date.now() / 1000);

export function devAuthRoutes(db: Database, secret: string, verifier: TokenVerifier): Router {
  const r = Router();
  const mfa = db.db.collection<DevMfaDoc>('devMfa');
  /** Wrong codes per pending sign-in or enrolment, so a code cannot be guessed. */
  const attempts = new Map<string, number>();

  const tokens = (uid: string, email: string, authTime = now()) => ({
    idToken: signDevToken(secret, { uid, email, authTime }, ID_TOKEN_SECONDS),
    refreshToken: seal(secret, { typ: 'refresh', uid, email, authTime, exp: now() + REFRESH_DAYS * 86400 }),
    uid,
    email,
    expiresIn: ID_TOKEN_SECONDS,
  });

  const checkCode = (key: string, code: string, totpSecret: string) => {
    const n = attempts.get(key) ?? 0;
    if (n >= MAX_CODE_ATTEMPTS) throw new AppError(429, 'too_many_attempts', 'Too many wrong codes. Sign in again.');
    if (!verifyTotp(totpSecret, code)) {
      attempts.set(key, n + 1);
      throw new AppError(400, 'invalid_code', 'That code is not right. Enter the current 6-digit code from your authenticator app.');
    }
    attempts.delete(key);
  };

  const bearer = async (req: Request) => {
    const m = /^Bearer\s+(.+)$/i.exec(req.get('authorization') ?? '');
    if (!m?.[1]) throw new AppError(401, 'unauthenticated', 'Sign in to continue.');
    return verifier.verify(m[1]);
  };

  r.post('/sign-in', async (req, res) => {
    const { email } = z.object({ email: z.string().trim().toLowerCase().email().max(254) }).strict().parse(req.body);
    const uid = uidFor(email);
    if (await mfa.findOne({ _id: uid })) {
      res.json({
        mfaPendingCredential: seal(secret, { typ: 'pending', uid, email, nonce: crypto.randomUUID(), exp: now() + PENDING_SECONDS }),
        mfaInfo: [{ mfaEnrollmentId: DEV_MFA_ENROLLMENT_ID, displayName: 'Authenticator app', totpInfo: {} }],
      });
      return;
    }
    res.json(tokens(uid, email));
  });

  r.post('/refresh', async (req, res) => {
    const { refreshToken } = z.object({ refreshToken: z.string().max(4096) }).strict().parse(req.body);
    let t: Signed;
    try {
      t = open(secret, refreshToken, 'refresh');
    } catch {
      throw new AppError(401, 'unauthenticated', 'Sign in again.');
    }
    res.json({ ...tokens(String(t.uid), String(t.email), Number(t.authTime)), refreshToken });
  });

  r.post('/mfa/sign-in', async (req, res) => {
    const body = z
      .object({ mfaPendingCredential: z.string().max(4096), mfaEnrollmentId: z.string().max(64), verificationCode: z.string().max(10) })
      .strict()
      .parse(req.body);
    const p = open(secret, body.mfaPendingCredential, 'pending');
    const uid = String(p.uid);
    const doc = await mfa.findOne({ _id: uid });
    if (!doc || body.mfaEnrollmentId !== DEV_MFA_ENROLLMENT_ID) throw new AppError(400, 'invalid_token', 'This sign-in step expired. Start again.');
    checkCode(`pending:${String(p.nonce)}`, body.verificationCode, doc.secret);
    res.json(tokens(uid, String(p.email)));
  });

  r.post('/mfa/enroll/start', async (req, res) => {
    const user = await bearer(req);
    z.object({}).strict().parse(req.body ?? {});
    if (await mfa.findOne({ _id: user.uid })) throw new AppError(409, 'conflict', 'Two-step sign-in is already on.');
    const sharedSecretKey = newSecret();
    res.json({
      totpSessionInfo: {
        sharedSecretKey,
        verificationCodeLength: 6,
        hashingAlgorithm: 'SHA1',
        periodSec: 30,
        sessionInfo: seal(secret, { typ: 'enroll', uid: user.uid, key: sharedSecretKey, nonce: crypto.randomUUID(), exp: now() + ENROLL_SECONDS }),
        finalizeEnrollmentTime: new Date((now() + ENROLL_SECONDS) * 1000).toISOString(),
      },
    });
  });

  r.post('/mfa/enroll/finalize', async (req, res) => {
    const user = await bearer(req);
    const body = z.object({ sessionInfo: z.string().max(4096), verificationCode: z.string().max(10) }).strict().parse(req.body);
    const s = open(secret, body.sessionInfo, 'enroll');
    if (s.uid !== user.uid) throw new AppError(400, 'invalid_token', 'This set-up step expired. Start again.');
    checkCode(`enroll:${String(s.nonce)}`, body.verificationCode, String(s.key));
    await mfa.updateOne({ _id: user.uid }, { $setOnInsert: { secret: String(s.key), enrolledAt: new Date() } }, { upsert: true });
    res.json(tokens(user.uid, user.email, user.authTime));
  });

  r.post('/mfa/withdraw', async (req, res) => {
    const user = await bearer(req);
    z.object({ mfaEnrollmentId: z.string().max(64) }).strict().parse(req.body);
    if (now() - user.authTime > RECENT_SIGN_IN_SECONDS) {
      throw new AppError(401, 'recent_sign_in_required', 'Sign in again with your password and code to turn two-step sign-in off.');
    }
    await mfa.deleteOne({ _id: user.uid });
    res.json(tokens(user.uid, user.email, user.authTime));
  });

  return r;
}

/** Whether a development account has two-step sign-in on. */
export const devMfaEnrolled = (db: Database) => async (uid: string) =>
  !!(await db.db.collection<DevMfaDoc>('devMfa').findOne({ _id: uid }, { projection: { _id: 1 } }));
