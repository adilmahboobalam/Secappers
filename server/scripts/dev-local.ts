// Runs the API on this PC with no cloud accounts: an in-memory MongoDB, chunks on disk and
// development sign-in. Data is lost when it stops. For development, demos and the desktop
// end-to-end tests only.
//
//   npm run dev:local            (port 8080)
//   PORT=8090 npm run dev:local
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
import { createLocalStorage } from '../src/storage.js';

const port = Number(process.env.PORT ?? 8080);
const secret = crypto.randomBytes(32).toString('hex');
const mongo = await MongoMemoryReplSet.create({ replSet: { count: 1, storageEngine: 'wiredTiger' } });
const blobDir = await fs.mkdtemp(path.join(os.tmpdir(), 'secapper-local-'));

const config = loadConfig({
  NODE_ENV: 'development',
  PORT: String(port),
  PUBLIC_URL: `http://localhost:${port}`,
  MONGODB_URI: mongo.getUri(),
  MONGODB_DB: 'secapper',
  AUTH_MODE: 'dev',
  DEV_AUTH_SECRET: secret,
  STORAGE_MODE: 'local',
  LOCAL_STORAGE_DIR: blobDir,
  LOCAL_STORAGE_SECRET: secret,
  RATE_LIMIT_PER_MINUTE: '600',
});
const db = await connectDatabase(config.MONGODB_URI, config.MONGODB_DB);
const app = createApp({ config, db, verifier: createDevVerifier(secret), storage: createLocalStorage(config) });

const server = http.createServer(app).listen(port, () => {
  console.log(`Secapper API (local, in-memory) listening on http://localhost:${port}`);
});

const stop = async () => {
  server.close();
  await db.close();
  await mongo.stop();
  await fs.rm(blobDir, { recursive: true, force: true });
  process.exit(0);
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
