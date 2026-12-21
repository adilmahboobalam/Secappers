// Performance measurements for the test report (NFR-PER-01..04).
// Start a local API first:  cd server; $env:RATE_LIMIT_PER_MINUTE='100000'; npm run dev:local
// Then:  cd packages/cloud; $env:SECAPPER_TEST_API_URL='http://localhost:8080'; npx tsx bench/perf.ts
// The rate limit is raised so the numbers show the server's speed, not the limiter.
import { randomBytes, randomUUID } from 'node:crypto';
import {
  CHUNK_SIZE,
  createVault,
  dedupHash,
  encryptChunk,
  unlockWithPassphrase,
} from '@secapper/crypto';
import { MemorySessionStore, SecapperClient } from '../src/index';

const apiUrl = process.env.SECAPPER_TEST_API_URL;
if (!apiUrl) throw new Error('Set SECAPPER_TEST_API_URL');

const ms = (t0: number) => performance.now() - t0;
const pct = (xs: number[], p: number) => [...xs].sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor((p / 100) * xs.length))]!;
const median = (xs: number[]) => pct(xs, 50);
const f = (x: number) => x.toFixed(x < 10 ? 2 : 0);

function client(store = new MemorySessionStore(), name = 'Bench') {
  return new SecapperClient({ settings: { apiUrl: apiUrl! }, store, deviceName: name, platform: 'android', appVersion: 'bench' });
}

async function newUser(prefix: string) {
  const store = new MemorySessionStore();
  const c = client(store);
  await c.signUp(`${prefix}-${randomUUID()}@example.test`, 'bench-password-1');
  await c.setUpVault('four random bench words');
  return { c, store };
}

// ---- NFR-PER-01: opening the vault (Argon2id, 64 MiB, 3 passes) -----------------------
async function unlockTime() {
  const v = await createVault('user-1', 'four random bench words');
  const times: number[] = [];
  for (let i = 0; i < 5; i++) {
    const t0 = performance.now();
    await unlockWithPassphrase('user-1', v.bundle, 'four random bench words');
    times.push(ms(t0));
  }
  return { medianMs: median(times), maxMs: Math.max(...times) };
}

// ---- NFR-PER-02: encryption overhead on upload ----------------------------------------
async function encryptionOverhead() {
  const size = 32 * 1024 * 1024;
  const data = new Uint8Array(randomBytes(size));
  const key = new Uint8Array(randomBytes(32));
  const dedupKey = new Uint8Array(randomBytes(32));
  const versionId = randomUUID();
  const count = Math.ceil(size / CHUNK_SIZE);

  // The work the client adds before sending: the dedup hash and sealing every chunk.
  const t0 = performance.now();
  await dedupHash(dedupKey, data);
  for (let i = 0; i < count; i++) {
    await encryptChunk(key, versionId, i, i === count - 1, data.subarray(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE));
  }
  const cryptoMs = ms(t0);

  // A real upload of the same file through the local API (encryption included).
  const { c } = await newUser('perf-upload');
  const t1 = performance.now();
  await c.upload(new Blob([data]), null, 'bench.bin');
  const uploadMs = ms(t1);
  const transferMs = uploadMs - cryptoMs;

  // The same bytes at typical home upload speeds: overhead = crypto time / transfer time.
  const at = (mbit: number) => (cryptoMs / ((size * 8) / (mbit * 1e6) * 1000)) * 100;
  return {
    sizeMiB: size / 1024 / 1024,
    cryptoMs,
    cryptoMiBps: size / 1024 / 1024 / (cryptoMs / 1000),
    localUploadMs: uploadMs,
    overheadLocalhostPct: (cryptoMs / transferMs) * 100,
    overheadAt100MbitPct: at(100),
    overheadAt20MbitPct: at(20),
  };
}

// ---- NFR-PER-03: a folder of 1,000 items ----------------------------------------------
async function thousandItems() {
  const { c } = await newUser('perf-list');
  const folder = await c.createFolder(null, 'Thousand');
  for (let i = 0; i < 1000; i += 50) {
    await Promise.all(Array.from({ length: 50 }, (_, j) => c.createFolder(folder.itemId, `Folder ${String(i + j).padStart(4, '0')}`)));
  }
  const times: number[] = [];
  let n = 0;
  for (let i = 0; i < 5; i++) {
    const t0 = performance.now();
    n = (await c.list(folder.itemId)).length; // API call plus decrypting every name
    times.push(ms(t0));
  }
  return { items: n, firstMs: times[0]!, medianMs: median(times.slice(1)) };
}

// ---- NFR-PER-04: API response times with 50 users at once ------------------------------
async function concurrentUsers(users = 50, seconds = 30) {
  const people = [];
  for (let i = 0; i < users; i++) {
    const { c, store } = await newUser(`perf-load-${i}`);
    await c.createFolder(null, 'Documents');
    const s = (await store.load())!;
    people.push({ token: s.idToken!, device: s.deviceId! });
  }
  const paths = ['/v1/account', '/v1/items?limit=500', '/v1/changes?since=0', '/v1/devices', '/v1/activity?limit=50', '/v1/alerts'];
  const latencies: number[] = [];
  const byPath = new Map<string, number[]>();
  let errors = 0;
  const end = Date.now() + seconds * 1000;

  await Promise.all(
    people.map(async (p, u) => {
      let k = u;
      while (Date.now() < end) {
        const path = paths[k++ % paths.length]!;
        const t0 = performance.now();
        const r = await fetch(apiUrl + path, { headers: { Authorization: `Bearer ${p.token}`, 'X-Device-Id': p.device } });
        await r.arrayBuffer();
        const t = ms(t0);
        if (!r.ok) errors++;
        latencies.push(t);
        (byPath.get(path) ?? byPath.set(path, []).get(path)!).push(t);
        await new Promise((res) => setTimeout(res, 100)); // a busy user: about 10 requests a second
      }
    }),
  );
  return {
    users,
    seconds,
    requests: latencies.length,
    perSecond: latencies.length / seconds,
    errors,
    p50Ms: pct(latencies, 50),
    p95Ms: pct(latencies, 95),
    p99Ms: pct(latencies, 99),
    p95ByPath: Object.fromEntries([...byPath].map(([k, v]) => [k, Number(f(pct(v, 95)))])),
  };
}

const results: Record<string, unknown> = { date: new Date().toISOString(), node: process.version, cpu: (await import('node:os')).cpus()[0]?.model };
results.unlock = await unlockTime();
console.log('unlock', results.unlock);
results.encryption = await encryptionOverhead();
console.log('encryption', results.encryption);
results.list1000 = await thousandItems();
console.log('list1000', results.list1000);
results.load = await concurrentUsers();
console.log('load', results.load);
console.log(JSON.stringify(results));
