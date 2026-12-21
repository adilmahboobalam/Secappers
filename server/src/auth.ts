// Sign-in check for every request (NFR-SEC-02).
// Production verifies Firebase ID tokens. Development and tests can use locally signed tokens
// (AUTH_MODE=dev), which the config refuses in production.
import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { Config } from './config.js';
import type { Database, DeviceDoc } from './db.js';
import { AppError } from './errors.js';

export interface AuthUser {
  uid: string;
  email: string;
  emailVerified: boolean;
  /** When the user last entered their password (seconds since epoch). */
  authTime: number;
}

export interface TokenVerifier {
  verify(token: string): Promise<AuthUser>;
  /** Whether the user has a second sign-in factor (FR-ACC-04). Absent: unknown. */
  mfaEnrolled?(uid: string): Promise<boolean>;
}

// ---- Firebase ---------------------------------------------------------------

export async function createFirebaseVerifier(config: Config): Promise<TokenVerifier> {
  const { initializeApp, cert, applicationDefault, getApps } = await import('firebase-admin/app');
  const { getAuth } = await import('firebase-admin/auth');

  const app =
    getApps()[0] ??
    initializeApp({
      projectId: config.FIREBASE_PROJECT_ID,
      credential: config.FIREBASE_SERVICE_ACCOUNT_JSON
        ? cert(JSON.parse(config.FIREBASE_SERVICE_ACCOUNT_JSON))
        : applicationDefault(),
    });
  const auth = getAuth(app);

  return {
    async verify(token) {
      try {
        const t = await auth.verifyIdToken(token, true);
        return { uid: t.uid, email: t.email ?? '', emailVerified: t.email_verified === true, authTime: t.auth_time };
      } catch {
        throw new AppError(401, 'unauthenticated', 'Sign in again.');
      }
    },
    async mfaEnrolled(uid) {
      const u = await auth.getUser(uid);
      return (u.multiFactor?.enrolledFactors.length ?? 0) > 0;
    },
  };
}

// ---- Development tokens (HS256 JWT) -----------------------------------------

const b64url = (b: Buffer | string) => Buffer.from(b).toString('base64url');

export function signDevToken(secret: string, user: Partial<AuthUser> & { uid: string }, ttlSeconds = 3600): string {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = b64url(
    JSON.stringify({
      sub: user.uid,
      email: user.email ?? `${user.uid}@example.test`,
      email_verified: user.emailVerified ?? true,
      auth_time: user.authTime ?? now,
      iat: now,
      exp: now + ttlSeconds,
    }),
  );
  const sig = crypto.createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${sig}`;
}

export function createDevVerifier(secret: string): TokenVerifier {
  return {
    async verify(token) {
      const parts = token.split('.');
      if (parts.length !== 3) throw new AppError(401, 'unauthenticated', 'Sign in again.');
      const [header, payload, sig] = parts as [string, string, string];
      const expected = crypto.createHmac('sha256', secret).update(`${header}.${payload}`).digest();
      const given = Buffer.from(sig, 'base64url');
      if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
        throw new AppError(401, 'unauthenticated', 'Sign in again.');
      }
      const p = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      if (typeof p.exp !== 'number' || p.exp < Date.now() / 1000) {
        throw new AppError(401, 'unauthenticated', 'Sign in again.');
      }
      return { uid: p.sub, email: p.email, emailVerified: p.email_verified === true, authTime: p.auth_time };
    },
  };
}

// ---- Middleware -------------------------------------------------------------

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Locals {
      requestId: string;
      user: AuthUser;
      device: DeviceDoc;
    }
  }
}

export function authenticate(verifier: TokenVerifier) {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const header = req.get('authorization') ?? '';
      const match = /^Bearer\s+(.+)$/i.exec(header);
      if (!match?.[1]) throw new AppError(401, 'unauthenticated', 'Sign in to continue.');
      res.locals.user = await verifier.verify(match[1]);
      next();
    } catch (err) {
      next(err);
    }
  };
}

/** Requires `X-Device-Id` for a device of this user that has not been signed out. */
export function requireDevice(db: Database) {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const deviceId = req.get('x-device-id');
      if (!deviceId) throw new AppError(400, 'device_required', 'Register this device first (X-Device-Id header).');
      const device = await db.col.devices.findOneAndUpdate(
        { _id: deviceId, userId: res.locals.user.uid },
        { $set: { lastSeenAt: new Date() } },
        { returnDocument: 'after' },
      );
      if (!device) throw new AppError(401, 'device_revoked', 'This device is not registered. Sign in again.');
      if (device.revokedAt) throw new AppError(401, 'device_revoked', 'This device was signed out. Sign in again.');
      res.locals.device = device;
      next();
    } catch (err) {
      next(err);
    }
  };
}
