// Runs the API on this PC with no cloud accounts: an in-memory MongoDB, chunks on disk and
// development sign-in. Data is lost when it stops. For development, demos and the desktop
// end-to-end tests only.
//
//   npm run dev:local            (port 8080)
//   PORT=8090 npm run dev:local
//
// For the Android app on a phone or emulator, give the address the phone can reach, so file
// links point there and not at the phone itself:
//   PUBLIC_URL=http://192.168.1.20:8080 npm run dev:local     (phone on the same Wi-Fi)
//   PUBLIC_URL=http://10.0.2.2:8080 npm run dev:local         (Android emulator)
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import http from 'node:http';
import { MongoMemoryReplSet } from 'mongodb-memory-server';
import { createApp } from '../src/app.js';
import { createDevVerifier } from '../src/auth.js';
import { loadConfig } from '../src/config.js';
import { connectDatabase } from '../src/db.js';
import { createRealtimeHub } from '../src/realtime.js';
import { startTrashSweeper } from '../src/retention.js';
import { createLocalStorage } from '../src/storage.js';

const port = Number(process.env.PORT ?? 8080);
const publicUrl = process.env.PUBLIC_URL ?? `http://localhost:${port}`;
// The desktop and mobile dev servers, and the Android app's WebView (https://localhost).
const corsOrigins =
  process.env.CORS_ORIGINS ?? 'http://localhost:5173,http://localhost:5174,https://localhost,http://localhost,capacitor://localhost';
const secret = crypto.randomBytes(32).toString('hex');
const mongo = await MongoMemoryReplSet.create({ replSet: { count: 1, storageEngine: 'wiredTiger' } });
const blobDir = await fs.mkdtemp(path.join(os.tmpdir(), 'secapper-local-'));

const config = loadConfig({
  NODE_ENV: 'development',
  PORT: String(port),
  PUBLIC_URL: publicUrl,
  CORS_ORIGINS: corsOrigins,
  MONGODB_URI: mongo.getUri(),
  MONGODB_DB: 'secapper',
  AUTH_MODE: 'dev',
  DEV_AUTH_SECRET: secret,
  STORAGE_MODE: 'local',
  LOCAL_STORAGE_DIR: blobDir,
  LOCAL_STORAGE_SECRET: secret,
  RATE_LIMIT_PER_MINUTE: process.env.RATE_LIMIT_PER_MINUTE ?? '600',
  // Test suites sign in many times from one address; production keeps the default of 10.
  AUTH_RATE_LIMIT_PER_MINUTE: process.env.AUTH_RATE_LIMIT_PER_MINUTE ?? '300',
  FAILED_AUTH_PER_MINUTE: process.env.FAILED_AUTH_PER_MINUTE ?? '300',
});
const db = await connectDatabase(config.MONGODB_URI, config.MONGODB_DB);
const verifier = createDevVerifier(secret);
const storage = createLocalStorage(config);
const hub = createRealtimeHub({ db, verifier });
const app = createApp({ config, db, verifier, storage, notify: hub.notify });

const server = http.createServer(app).listen(port, () => {
  console.log(`Secapper API (local, in-memory) listening on http://localhost:${port} (links use ${publicUrl})`);
});

hub.attach(server);
const stopSweeper = startTrashSweeper(db, storage, (uid, latestSeq) => hub.notify(uid, { type: 'changes', latestSeq }));

const stop = async () => {
  stopSweeper();
  hub.close();
  server.close();
  await db.close();
  await mongo.stop();
  await fs.rm(blobDir, { recursive: true, force: true });
  process.exit(0);
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
