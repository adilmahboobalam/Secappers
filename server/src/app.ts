// Builds the Express app. Kept separate from server.ts so tests can run it in-process.
import crypto from 'node:crypto';
import cors from 'cors';
import express from 'express';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import { createActivityLog } from './activity.js';
import { createAnomalyMonitor, localScorer, remoteScorer, type AnomalyMonitor } from './anomaly.js';
import { authenticate, type TokenVerifier } from './auth.js';
import type { Config } from './config.js';
import type { Database } from './db.js';
import { AppError, errorHandler, unknownRoute } from './errors.js';
import { accountRoutes } from './routes/account.js';
import { devAuthRoutes, devMfaEnrolled } from './routes/devAuth.js';
import { activityRoutes, alertRoutes } from './routes/activity.js';
import { insightRoutes } from './routes/insights.js';
import { changeRoutes } from './routes/changes.js';
import { deviceRoutes, type Notifier } from './routes/devices.js';
import { itemRoutes } from './routes/items.js';
import { uploadRoutes } from './routes/uploads.js';
import type { BlobStorage } from './storage.js';

export const API_VERSION = '0.1.0';

export interface AppDeps {
  config: Config;
  db: Database;
  verifier: TokenVerifier;
  storage: BlobStorage;
  notify?: Notifier;
  /** Receives the anomaly monitor the app creates (tests wait on it). */
  onMonitor?: (monitor: AnomalyMonitor) => void;
}

export function createApp({ config, db, verifier, storage, notify = () => {}, onMonitor }: AppDeps) {
  const monitor = createAnomalyMonitor({
    db,
    notify,
    scorer: config.AI_SERVICE_URL ? remoteScorer(config.AI_SERVICE_URL, config.AI_SERVICE_TOKEN) : localScorer,
    debounceMs: config.ANOMALY_DEBOUNCE_MS,
  });
  onMonitor?.(monitor);
  const activity = createActivityLog(db, (doc) => monitor.onActivity(doc));
  const app = express();
  app.disable('x-powered-by');
  if (config.TRUST_PROXY) app.set('trust proxy', 1);

  app.use((_req, res, next) => {
    res.locals.requestId = crypto.randomUUID();
    res.setHeader('X-Request-Id', res.locals.requestId);
    next();
  });
  app.use(helmet());
  const origins = config.CORS_ORIGINS.split(',').map((o) => o.trim()).filter(Boolean);
  app.use(cors({ origin: origins.length ? origins : false, exposedHeaders: ['X-Request-Id', 'Retry-After'] }));

  // Local chunk storage serves its own signed links (development only).
  if (storage.router) app.use('/local-blobs', storage.router);

  app.use(express.json({ limit: '2mb' }));
  // Country of the caller, only from a trusted proxy header (FR-AI-01 "unusual country").
  app.use((req, res, next) => {
    const c = config.COUNTRY_HEADER ? req.get(config.COUNTRY_HEADER) : undefined;
    if (c && /^[A-Za-z]{2}$/.test(c)) res.locals.country = c.toUpperCase();
    next();
  });

  app.get('/v1/health', (_req, res) => {
    res.json({ status: 'ok', version: API_VERSION, authMode: config.AUTH_MODE });
  });

  // Development sign-in: lets the apps run locally without a Firebase project.
  // Only exists when AUTH_MODE=dev, which the configuration refuses in production.
  if (config.AUTH_MODE === 'dev') {
    app.use(
      '/v1/dev',
      rateLimit({
        windowMs: 60_000,
        limit: config.AUTH_RATE_LIMIT_PER_MINUTE,
        standardHeaders: 'draft-7',
        legacyHeaders: false,
        handler: (_req, _res, next) => next(new AppError(429, 'rate_limited', 'Too many sign-in attempts. Wait a minute and try again.')),
      }),
      devAuthRoutes(db, config.DEV_AUTH_SECRET!, verifier),
    );
  }
  const mfaEnrolled = config.AUTH_MODE === 'dev' ? devMfaEnrolled(db) : verifier.mfaEnrolled?.bind(verifier);

  const v1 = express.Router();
  // Refuses an address after repeated failed sign-ins, before any token work (NFR-SEC-04).
  v1.use(
    rateLimit({
      windowMs: 60_000,
      limit: config.FAILED_AUTH_PER_MINUTE,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      requestWasSuccessful: (_req, res) => res.statusCode !== 401,
      skipSuccessfulRequests: true,
      handler: (_req, _res, next) => next(new AppError(429, 'rate_limited', 'Too many failed sign-ins from this network. Wait a minute and try again.')),
    }),
  );
  v1.use(authenticate(verifier));
  // An account waiting to be deleted (FR-ACC-06) cannot be used, from any device.
  v1.use(async (_req, res, next) => {
    try {
      const gone = await db.col.users.findOne(
        { _id: res.locals.user.uid, deleteRequestedAt: { $type: 'date' } },
        { projection: { _id: 1 } },
      );
      if (gone) throw new AppError(403, 'account_deleted', 'This account was deleted. Its data is removed within 30 days.');
      next();
    } catch (err) {
      next(err);
    }
  });
  v1.use(
    rateLimit({
      windowMs: 60_000,
      limit: config.RATE_LIMIT_PER_MINUTE,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      // One budget per device; requests before registration share the user's budget (NFR-SEC-04).
      keyGenerator: (req, res) => `${res.locals.user.uid}:${req.get('x-device-id') ?? '-'}`,
      handler: (_req, _res, next) => next(new AppError(429, 'rate_limited', 'Too many requests. Wait a moment and try again.')),
    }),
  );
  // Key bundle reads and passphrase changes: the vault's unlock material gets a small budget.
  v1.use(
    '/account/keys',
    rateLimit({
      windowMs: 60_000,
      limit: config.AUTH_RATE_LIMIT_PER_MINUTE,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      keyGenerator: (_req, res) => `keys:${res.locals.user.uid}`,
      handler: (_req, _res, next) => next(new AppError(429, 'rate_limited', 'Too many vault unlock attempts. Wait a minute and try again.')),
    }),
  );
  v1.use('/account', accountRoutes(db, config, activity, mfaEnrolled));
  v1.use('/devices', deviceRoutes(db, notify, activity));
  v1.use('/items', itemRoutes(db, storage, notify, activity));
  v1.use('/uploads', uploadRoutes(db, storage, notify, activity));
  v1.use('/activity', activityRoutes(db, activity));
  v1.use('/alerts', alertRoutes(db, notify, activity));
  v1.use('/insights', insightRoutes(db, config));
  v1.use('/changes', changeRoutes(db));
  app.use('/v1', v1);

  app.use(unknownRoute);
  app.use(errorHandler);
  return app;
}
