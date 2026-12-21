// Runs the real app against an in-memory MongoDB replica set and local chunk storage.
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import http, { type Server } from 'node:http';
import { MongoMemoryReplSet } from 'mongodb-memory-server';
import { createApp } from '../src/app.js';
import { createDevVerifier, signDevToken } from '../src/auth.js';
import { loadConfig } from '../src/config.js';
import { connectDatabase, type Database } from '../src/db.js';
import { createRealtimeHub, type RealtimeHub } from '../src/realtime.js';
import { createLocalStorage, type BlobStorage } from '../src/storage.js';

export const SECRET = 'test-secret-test-secret-test-secret-123';

export interface TestServer {
  url: string;
  db: Database;
  storage: BlobStorage;
  hub: RealtimeHub;
  events: Array<{ userId: string; event: { type: string; [k: string]: unknown } }>;
  stop(): Promise<void>;
}

export async function startServer(env: Record<string, string> = {}): Promise<TestServer> {
  const mongo = await MongoMemoryReplSet.create({ replSet: { count: 1, storageEngine: 'wiredTiger' } });
  const blobDir = await fs.mkdtemp(path.join(os.tmpdir(), 'secapper-blobs-'));
  const base = {
    NODE_ENV: 'test',
    AUTH_MODE: 'dev',
    DEV_AUTH_SECRET: SECRET,
    STORAGE_MODE: 'local',
    LOCAL_STORAGE_DIR: blobDir,
    LOCAL_STORAGE_SECRET: SECRET,
    MONGODB_URI: mongo.getUri(),
    MONGODB_DB: 'secapper-test',
    RATE_LIMIT_PER_MINUTE: '10000',
    AUTH_RATE_LIMIT_PER_MINUTE: '10000',
    FAILED_AUTH_PER_MINUTE: '10000',
    ...env,
  };

  // PUBLIC_URL must point at the listening port, so build the app once the port is known.
  let server!: Server;
  let db!: Database;
  const events: TestServer['events'] = [];
  await new Promise<void>((resolve) => {
    server = http.createServer();
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const config = loadConfig({ ...base, PUBLIC_URL: url } as NodeJS.ProcessEnv);
  db = await connectDatabase(config.MONGODB_URI, config.MONGODB_DB);
  const verifier = createDevVerifier(SECRET);
  const storage = createLocalStorage(config);
  const hub = createRealtimeHub({ db, verifier, pingIntervalMs: 60_000, authTimeoutMs: 2_000 });
  const app = createApp({
    config,
    db,
    verifier,
    storage,
    notify: (userId, event) => {
      events.push({ userId, event });
      hub.notify(userId, event);
    },
  });
  server.on('request', app);
  hub.attach(server);

  return {
    url,
    db,
    storage,
    hub,
    events,
    async stop() {
      hub.close();
      await new Promise((r) => server.close(r));
      await db.close();
      await mongo.stop();
      await fs.rm(blobDir, { recursive: true, force: true });
    },
  };
}

// ---- Fake ciphertext of the right sizes (the server never decrypts it) --------

export const b64 = (bytes: number) => crypto.randomBytes(bytes).toString('base64url');
export const envelope = () => b64(60);
export const encName = (nameLength = 12) => b64(28 + nameLength);

export function keyBundle() {
  return {
    formatVersion: 1,
    kdf: { algorithm: 'argon2id', version: 19, memoryKiB: 65536, iterations: 3, parallelism: 1, salt: b64(16) },
    wrappedMasterKey: envelope(),
    wrappedMasterKeyRecovery: envelope(),
    recoveryPublicKey: b64(65),
    wrappedRecoveryPrivateKey: envelope(),
  };
}

// ---- A signed-in client --------------------------------------------------------

export interface Client {
  uid: string;
  token: string;
  deviceId?: string;
  call(method: string, path: string, body?: unknown): Promise<{ status: number; body: any; headers: Headers }>;
}

export function client(server: TestServer, uid: string, opts: { emailVerified?: boolean; authTime?: number } = {}): Client {
  const token = signDevToken(SECRET, { uid, ...opts });
  const c: Client = {
    uid,
    token,
    async call(method, p, body) {
      const headers: Record<string, string> = { authorization: `Bearer ${token}` };
      if (c.deviceId) headers['x-device-id'] = c.deviceId;
      if (body !== undefined) headers['content-type'] = 'application/json';
      const res = await fetch(server.url + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
      const text = await res.text();
      return { status: res.status, body: text ? JSON.parse(text) : undefined, headers: res.headers };
    },
  };
  return c;
}

/** Creates the account, sets up the vault and registers a device. */
export async function signedUpClient(server: TestServer, uid = `user${crypto.randomBytes(6).toString('hex')}`) {
  const c = client(server, uid);
  const acc = await c.call('POST', '/v1/account', { displayName: 'Test' });
  if (acc.status !== 201) throw new Error(`account: ${acc.status} ${JSON.stringify(acc.body)}`);
  const keys = await c.call('PUT', '/v1/account/keys', keyBundle());
  if (keys.status !== 201) throw new Error(`keys: ${keys.status} ${JSON.stringify(keys.body)}`);
  const dev = await c.call('POST', '/v1/devices', { name: 'Test PC', platform: 'windows', appVersion: '2.0.0' });
  if (dev.status !== 201) throw new Error(`device: ${dev.status} ${JSON.stringify(dev.body)}`);
  c.deviceId = dev.body.deviceId;
  return c;
}

/** Uploads a file of `size` bytes through the real link flow. Returns the completed version. */
export async function uploadFile(
  c: Client,
  opts: { itemId?: string; parentId?: string | null; size: number; baseVersionId?: string },
) {
  const itemId = opts.itemId ?? crypto.randomUUID();
  const versionId = crypto.randomUUID();
  const chunkSize = 4 * 1024 * 1024;
  const chunkCount = Math.max(1, Math.ceil(opts.size / chunkSize));
  const start = await c.call('POST', '/v1/uploads', {
    itemId,
    versionId,
    ...(opts.baseVersionId ? { baseVersionId: opts.baseVersionId } : { encName: encName(), parentId: opts.parentId ?? null }),
    size: opts.size,
    chunkCount,
    wrappedFileKey: envelope(),
  });
  if (start.status !== 201) return { start, itemId, versionId };
  for (const link of start.body.links as Array<{ index: number; url: string }>) {
    const plain = link.index < chunkCount - 1 ? chunkSize : opts.size - chunkSize * (chunkCount - 1);
    const put = await fetch(link.url, { method: 'PUT', body: crypto.randomBytes(plain + 16) });
    if (put.status !== 201) throw new Error(`chunk ${link.index}: ${put.status}`);
  }
  const done = await c.call('POST', `/v1/uploads/${start.body.uploadId}/complete`);
  return { start, done, itemId, versionId };
}
