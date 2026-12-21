// Phase 7: two-step sign-in (FR-ACC-04), rate limits (NFR-SEC-04) and per-endpoint data
// isolation (NFR-SEC-02).
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, describe, test } from 'node:test';
import { signDevToken } from '../src/auth.js';
import { base32Decode, base32Encode, totp, verifyTotp } from '../src/totp.js';
import { SECRET, client, encName, envelope, signedUpClient, startServer, uploadFile, type TestServer } from './helpers.js';

let server: TestServer;
before(async () => {
  server = await startServer();
});
after(async () => {
  await server?.stop();
});

async function post(path: string, body: unknown, token?: string) {
  const res = await fetch(server.url + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: (await res.json()) as any };
}

async function get(path: string, token: string) {
  const res = await fetch(server.url + path, { headers: { authorization: `Bearer ${token}` } });
  return { status: res.status, body: (await res.json()) as any };
}

describe('TOTP codes', () => {
  test('match the RFC 6238 test vector and allow one step of clock drift', () => {
    // RFC 6238 appendix B, SHA-1, secret "12345678901234567890", T = 59 s -> 94287082 (8 digits).
    const secret = base32Encode(Buffer.from('12345678901234567890'));
    assert.equal(totp(secret, 59_000, 30, 8), '94287082');
    assert.equal(totp(secret, 1111111109_000, 30, 8), '07081804');
    assert.deepEqual(base32Decode(secret), Buffer.from('12345678901234567890'));
    const now = Date.now();
    assert.ok(verifyTotp(secret, totp(secret, now - 30_000), now));
    assert.ok(!verifyTotp(secret, totp(secret, now - 90_000), now));
    assert.ok(!verifyTotp(secret, 'abcdef', now));
  });
});

describe('two-step sign-in (development flow, same shape as Firebase)', () => {
  test('turn on, sign in with a code, refresh, and turn off', async () => {
    const email = `mfa-${crypto.randomBytes(4).toString('hex')}@example.test`;
    let s = await post('/v1/dev/sign-in', { email });
    assert.equal(s.status, 200);
    assert.ok(s.body.idToken && s.body.refreshToken);
    const first = s.body;
    assert.equal((await post('/v1/account', {}, first.idToken)).status, 201);
    assert.equal((await get('/v1/account', first.idToken)).body.mfaEnabled, false);

    // Enrol: the app shows the key, the user types the code from the authenticator app.
    const start = await post('/v1/dev/mfa/enroll/start', {}, first.idToken);
    assert.equal(start.status, 200);
    const info = start.body.totpSessionInfo;
    assert.equal(info.verificationCodeLength, 6);
    assert.equal(info.periodSec, 30);
    const bad = await post('/v1/dev/mfa/enroll/finalize', { sessionInfo: info.sessionInfo, verificationCode: '000000' }, first.idToken);
    assert.equal(bad.status, 400);
    assert.equal(bad.body.error.code, 'invalid_code');
    const fin = await post('/v1/dev/mfa/enroll/finalize', { sessionInfo: info.sessionInfo, verificationCode: totp(info.sharedSecretKey) }, first.idToken);
    assert.equal(fin.status, 200, JSON.stringify(fin.body));

    // The account follows the sign-in provider.
    assert.equal((await get('/v1/account', fin.body.idToken)).body.mfaEnabled, true);
    assert.equal((await post('/v1/dev/mfa/enroll/start', {}, fin.body.idToken)).status, 409);

    // Signing in now needs the second step; the password step alone gives no token.
    s = await post('/v1/dev/sign-in', { email });
    assert.equal(s.status, 200);
    assert.equal(s.body.idToken, undefined);
    assert.ok(s.body.mfaPendingCredential);
    assert.equal(s.body.mfaInfo[0].mfaEnrollmentId, 'totp');
    const pending = s.body.mfaPendingCredential;

    // Five wrong codes and that sign-in attempt is over.
    for (let i = 0; i < 5; i++) {
      const r = await post('/v1/dev/mfa/sign-in', { mfaPendingCredential: pending, mfaEnrollmentId: 'totp', verificationCode: '123456' === totp(info.sharedSecretKey) ? '654321' : '123456' });
      assert.equal(r.body.error.code, 'invalid_code');
    }
    const locked = await post('/v1/dev/mfa/sign-in', { mfaPendingCredential: pending, mfaEnrollmentId: 'totp', verificationCode: totp(info.sharedSecretKey) });
    assert.equal(locked.status, 429);
    assert.equal(locked.body.error.code, 'too_many_attempts');

    // A fresh attempt with the right code works.
    s = await post('/v1/dev/sign-in', { email });
    const ok = await post('/v1/dev/mfa/sign-in', { mfaPendingCredential: s.body.mfaPendingCredential, mfaEnrollmentId: 'totp', verificationCode: totp(info.sharedSecretKey) });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.uid, first.uid);

    // A forged or altered pending credential is refused.
    const forged = await post('/v1/dev/mfa/sign-in', { mfaPendingCredential: s.body.mfaPendingCredential.replace(/.$/, (ch: string) => (ch === 'x' ? 'y' : 'x')), mfaEnrollmentId: 'totp', verificationCode: totp(info.sharedSecretKey) });
    assert.equal(forged.status, 400);

    // The refresh token renews the session without asking for the code again.
    const ref = await post('/v1/dev/refresh', { refreshToken: ok.body.refreshToken });
    assert.equal(ref.status, 200);
    assert.equal((await get('/v1/account', ref.body.idToken)).status, 200);
    assert.equal((await post('/v1/dev/refresh', { refreshToken: 'nope.nope' })).status, 401);

    // Turning it off needs a recent sign-in.
    const old = signDevToken(SECRET, { uid: first.uid, email, authTime: Math.floor(Date.now() / 1000) - 3600 });
    const stale = await post('/v1/dev/mfa/withdraw', { mfaEnrollmentId: 'totp' }, old);
    assert.equal(stale.status, 401);
    assert.equal(stale.body.error.code, 'recent_sign_in_required');
    assert.equal((await post('/v1/dev/mfa/withdraw', { mfaEnrollmentId: 'totp' }, ok.body.idToken)).status, 200);
    assert.equal((await get('/v1/account', ok.body.idToken)).body.mfaEnabled, false);
    assert.ok((await post('/v1/dev/sign-in', { email })).body.idToken);
  });

  test('the security score asks for two-step sign-in until it is on', async () => {
    const c = await signedUpClient(server);
    const ins = await c.call('GET', '/v1/insights/security');
    assert.ok(ins.body.recommendations.some((r: { id: string }) => r.id === 'enable_mfa'));
  });
});

describe('rate limits (NFR-SEC-04)', () => {
  let limited: TestServer;
  before(async () => {
    limited = await startServer({ RATE_LIMIT_PER_MINUTE: '20', AUTH_RATE_LIMIT_PER_MINUTE: '3', FAILED_AUTH_PER_MINUTE: '4' });
  });
  after(async () => {
    await limited?.stop();
  });

  test('vault key reads have a smaller budget than other requests', async () => {
    const c = await signedUpClient(limited); // uses 1 of the 3 key requests (PUT keys)
    assert.equal((await c.call('GET', '/v1/account/keys')).status, 200);
    assert.equal((await c.call('GET', '/v1/account/keys')).status, 200);
    const over = await c.call('GET', '/v1/account/keys');
    assert.equal(over.status, 429);
    assert.equal(over.body.error.code, 'rate_limited');
    assert.ok(over.headers.get('ratelimit') || over.headers.get('ratelimit-policy'));
    // Other requests still work.
    assert.equal((await c.call('GET', '/v1/account')).status, 200);
  });

  test('each device has its own general budget', async () => {
    const c = await signedUpClient(limited);
    let last = 0;
    for (let i = 0; i < 25; i++) last = (await c.call('GET', '/v1/items')).status;
    assert.equal(last, 429);
    const other = client(limited, `other${crypto.randomBytes(4).toString('hex')}`);
    assert.equal((await other.call('POST', '/v1/account', {})).status, 201);
  });

  test('repeated bad tokens from one address are refused, even with a good token after', async () => {
    for (let i = 0; i < 4; i++) {
      const r = await fetch(`${limited.url}/v1/account`, { headers: { authorization: 'Bearer guess' } });
      assert.equal(r.status, 401);
    }
    const good = client(limited, 'goodafterbad');
    assert.equal((await good.call('GET', '/v1/account')).status, 429);
  });

  test('development sign-in has the small budget too', async () => {
    let last = 0;
    for (let i = 0; i < 5; i++) {
      const r = await fetch(`${limited.url}/v1/dev/sign-in`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'x@example.test' }),
      });
      last = r.status;
    }
    assert.equal(last, 429);
  });
});

describe("data isolation: every endpoint refuses another user's data (NFR-SEC-02)", () => {
  test("bob can reach none of alice's items, versions, uploads, devices or alerts", async () => {
    const alice = await signedUpClient(server);
    const bob = await signedUpClient(server);
    const folder = crypto.randomUUID();
    await alice.call('POST', '/v1/items/folders', { itemId: folder, encName: encName() });
    const up = await uploadFile(alice, { size: 500, parentId: folder });
    assert.equal(up.done!.status, 200);
    const pending = await alice.call('POST', '/v1/uploads', {
      itemId: crypto.randomUUID(), versionId: crypto.randomUUID(), encName: encName(), parentId: null, size: 10, chunkCount: 1, wrappedFileKey: envelope(),
    });
    assert.equal(pending.status, 201);
    const alert = await alice.call('POST', '/v1/alerts', {
      kind: 'ransomware', severity: 'high', startedAt: new Date().toISOString(), reasons: ['test'], actionsTaken: ['sync_paused'],
    });
    assert.equal(alert.status, 201, JSON.stringify(alert.body));

    const notMine: Array<[string, string, unknown?]> = [
      ['GET', `/v1/items/${up.itemId}`],
      ['GET', `/v1/items/${up.itemId}/versions`],
      ['GET', `/v1/items/${up.itemId}/versions/${up.versionId}/download`],
      ['POST', `/v1/items/${up.itemId}/versions/${up.versionId}/restore`, { newVersionId: crypto.randomUUID(), wrappedFileKey: envelope() }],
      ['POST', `/v1/items/${up.itemId}/restore`],
      ['GET', `/v1/items/${folder}/subtree-keys`],
      ['DELETE', `/v1/items/${up.itemId}`],
      ['PATCH', `/v1/items/${up.itemId}`, { encName: encName() }],
      ['GET', `/v1/uploads/${pending.body.uploadId}`],
      ['DELETE', `/v1/uploads/${pending.body.uploadId}`],
      ['POST', `/v1/uploads/${pending.body.uploadId}/complete`],
      ['PATCH', `/v1/devices/${alice.deviceId}`, { name: 'mine now' }],
      ['DELETE', `/v1/devices/${alice.deviceId}`],
      ['POST', `/v1/devices/${alice.deviceId}/commands`, { type: 'panic_lock' }],
      ['PATCH', `/v1/alerts/${alert.body.alertId}`, { status: 'dismissed' }],
    ];
    for (const [method, path, body] of notMine) {
      const r = await bob.call(method, path, body);
      assert.ok(r.status === 404 || r.status === 400, `${method} ${path} answered ${r.status}`);
      assert.ok(!JSON.stringify(r.body ?? '').includes(alice.uid), `${method} ${path} leaked alice's id`);
    }

    // Lists show only bob's own data.
    for (const path of ['/v1/items', '/v1/items?trashed=true', '/v1/alerts', '/v1/activity', '/v1/changes?since=0']) {
      const r = await bob.call('GET', path);
      assert.equal(r.status, 200, path);
      assert.ok(!JSON.stringify(r.body).includes(up.itemId) && !JSON.stringify(r.body).includes(alert.body.alertId), `${path} shows alice's data`);
    }
    const devices = (await bob.call('GET', '/v1/devices')).body.data as Array<{ deviceId: string }>;
    assert.deepEqual(devices.map((d) => d.deviceId), [bob.deviceId]);

    // And alice's things are untouched.
    assert.equal((await alice.call('GET', `/v1/items/${up.itemId}`)).status, 200);
    assert.equal((await alice.call('GET', '/v1/alerts?status=open')).body.data.length, 1);
    const csv = await fetch(`${server.url}/v1/activity/export`, { headers: { authorization: `Bearer ${bob.token}`, 'x-device-id': bob.deviceId! } });
    assert.ok(!(await csv.text()).includes(alice.deviceId!));
  });
});
