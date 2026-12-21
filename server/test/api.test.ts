import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, describe, test } from 'node:test';
import { signDevToken } from '../src/auth.js';
import { SECRET, client, encName, envelope, keyBundle, signedUpClient, startServer, uploadFile, type TestServer } from './helpers.js';
import { sweepDeletedAccounts } from '../src/retention.js';

let server: TestServer;
before(async () => {
  server = await startServer();
});
after(async () => {
  await server?.stop();
});

describe('health and sign-in', () => {
  test('health needs no sign-in', async () => {
    const res = await fetch(`${server.url}/v1/health`);
    assert.equal(res.status, 200);
    assert.deepEqual((await res.json()) as unknown, { status: 'ok', version: '0.1.0', authMode: 'dev' });
  });

  test('development sign-in gives a working token (AUTH_MODE=dev only)', async () => {
    const res = await fetch(`${server.url}/v1/dev/sign-in`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'Dev@Example.com' }),
    });
    assert.equal(res.status, 200);
    const body = (await res.json()) as any;
    assert.equal(body.email, 'dev@example.com');
    const acc = await fetch(`${server.url}/v1/account`, {
      method: 'POST', headers: { authorization: `Bearer ${body.idToken}`, 'content-type': 'application/json' }, body: '{}',
    });
    assert.equal(acc.status, 201);
    assert.equal(((await acc.json()) as any).userId, body.uid);
  });

  test('requests without a token are refused', async () => {
    const res = await fetch(`${server.url}/v1/account`);
    assert.equal(res.status, 401);
    assert.equal(((await res.json()) as any).error.code, "unauthenticated");
  });

  test('tampered and expired tokens are refused', async () => {
    const good = signDevToken(SECRET, { uid: 'alice' });
    const tampered = good.slice(0, -2) + (good.endsWith('AA') ? 'BB' : 'AA');
    const expired = signDevToken(SECRET, { uid: 'alice' }, -10);
    for (const t of [tampered, expired, 'not-a-token']) {
      const res = await fetch(`${server.url}/v1/account`, { headers: { authorization: `Bearer ${t}` } });
      assert.equal(res.status, 401, t);
    }
  });

  test('errors use the documented shape', async () => {
    const res = await client(server, 'nobody').call('GET', '/v1/no-such-thing');
    assert.equal(res.status, 404);
    assert.equal(res.body.error.code, 'not_found');
    assert.equal(typeof res.body.error.requestId, 'string');
  });
});

describe('account and keys', () => {
  test('an unverified email cannot create an account', async () => {
    const res = await client(server, 'unverified', { emailVerified: false }).call('POST', '/v1/account', {});
    assert.equal(res.status, 403);
    assert.equal(res.body.error.code, 'email_not_verified');
  });

  test('create is idempotent and the vault starts not set up', async () => {
    const c = client(server, 'acct1');
    assert.equal((await c.call('POST', '/v1/account', {})).status, 201);
    const again = await c.call('POST', '/v1/account', {});
    assert.equal(again.status, 200);
    assert.equal(again.body.vaultSetUp, false);
    assert.equal((await c.call('GET', '/v1/account/keys')).body.error.code, 'vault_not_set_up');
  });

  test('the key bundle is stored once and returned as sent', async () => {
    const c = client(server, 'acct2');
    await c.call('POST', '/v1/account', {});
    const bundle = keyBundle();
    assert.equal((await c.call('PUT', '/v1/account/keys', bundle)).status, 201);
    assert.deepEqual((await c.call('GET', '/v1/account/keys')).body, bundle);
    assert.equal((await c.call('PUT', '/v1/account/keys', keyBundle())).status, 409);
    assert.equal((await c.call('GET', '/v1/account')).body.vaultSetUp, true);
  });

  test('a malformed key bundle is rejected', async () => {
    const c = client(server, 'acct3');
    await c.call('POST', '/v1/account', {});
    const bad = { ...keyBundle(), wrappedMasterKey: 'too-short' };
    const res = await c.call('PUT', '/v1/account/keys', bad);
    assert.equal(res.status, 422);
    assert.equal(res.body.error.code, 'validation_failed');
    const weak = keyBundle();
    weak.kdf.memoryKiB = 1024;
    assert.equal((await c.call('PUT', '/v1/account/keys', weak)).status, 422);
  });

  test('changing the passphrase needs the current wrapping', async () => {
    const c = client(server, 'acct4');
    await c.call('POST', '/v1/account', {});
    const bundle = keyBundle();
    await c.call('PUT', '/v1/account/keys', bundle);
    const next = { kdf: keyBundle().kdf, wrappedMasterKey: envelope() };
    const stale = await c.call('PUT', '/v1/account/keys/passphrase', { ...next, expectedWrappedMasterKey: envelope() });
    assert.equal(stale.status, 409);
    const ok = await c.call('PUT', '/v1/account/keys/passphrase', { ...next, expectedWrappedMasterKey: bundle.wrappedMasterKey });
    assert.equal(ok.status, 204);
    const now = (await c.call('GET', '/v1/account/keys')).body;
    assert.equal(now.wrappedMasterKey, next.wrappedMasterKey);
    assert.equal(now.wrappedMasterKeyRecovery, bundle.wrappedMasterKeyRecovery);
  });

  test('replacing the recovery key', async () => {
    const c = await signedUpClient(server);
    const body = { wrappedMasterKeyRecovery: envelope(), recoveryPublicKey: crypto.randomBytes(65).toString('base64url'), wrappedRecoveryPrivateKey: envelope(), sealedFolderKeys: [] };
    assert.equal((await c.call('PUT', '/v1/account/keys/recovery', body)).status, 204);
    assert.equal((await c.call('GET', '/v1/account/keys')).body.recoveryPublicKey, body.recoveryPublicKey);
  });

  test('deleting the account needs a recent sign-in and signs devices out', async () => {
    const c = await signedUpClient(server);
    const old = client(server, c.uid, { authTime: Math.floor(Date.now() / 1000) - 3600 });
    assert.equal((await old.call('DELETE', '/v1/account')).body.error.code, 'recent_sign_in_required');
    assert.equal((await c.call('DELETE', '/v1/account')).status, 202);
    assert.equal((await c.call('GET', '/v1/changes?since=0')).body.error.code, 'account_deleted');
  });

  test('a deleted account cannot be used, and the clean-up removes all its data and files', async () => {
    const c = await signedUpClient(server);
    const up = await uploadFile(c, { size: 1000 });
    assert.equal(up.done?.status, 200);
    const other = client(server, c.uid); // another device's token for the same account
    assert.equal((await c.call('DELETE', '/v1/account')).status, 202);
    const res = await other.call('GET', '/v1/account');
    assert.equal(res.status, 403);
    assert.equal(res.body.error.code, 'account_deleted');
    assert.equal((await other.call('POST', '/v1/account', {})).body.error.code, 'account_deleted');

    assert.ok((await sweepDeletedAccounts(server.db, server.storage)) >= 1);
    assert.equal(await server.db.col.users.countDocuments({ _id: c.uid }), 0);
    assert.equal(await server.db.col.items.countDocuments({ userId: c.uid }), 0);
    assert.equal(await server.db.col.versions.countDocuments({ userId: c.uid }), 0);
    assert.equal(await server.db.col.devices.countDocuments({ userId: c.uid }), 0);
    // The same sign-in can start again with an empty account.
    assert.equal((await other.call('POST', '/v1/account', {})).status, 201);
  });
});

describe('devices', () => {
  test('register, list, rename and sign out', async () => {
    const c = await signedUpClient(server);
    const second = await c.call('POST', '/v1/devices', { name: 'Phone', platform: 'android', appVersion: '2.0.0' });
    assert.equal(second.status, 201);
    assert.ok(server.events.some((e) => e.userId === c.uid && e.event.type === 'device_added'));

    const list = await c.call('GET', '/v1/devices');
    assert.equal(list.body.data.length, 2);
    assert.equal(list.body.data.find((d: any) => d.deviceId === c.deviceId).current, true);

    const renamed = await c.call('PATCH', `/v1/devices/${second.body.deviceId}`, { name: 'Pixel' });
    assert.equal(renamed.body.name, 'Pixel');

    assert.equal((await c.call('DELETE', `/v1/devices/${second.body.deviceId}`)).status, 204);
    assert.equal((await c.call('GET', '/v1/devices')).body.data.length, 1);

    const phone = client(server, c.uid);
    phone.deviceId = second.body.deviceId;
    const refused = await phone.call('GET', '/v1/devices/me/commands');
    assert.equal(refused.status, 401);
    assert.equal(refused.body.error.code, 'device_revoked');
    // Reading the vault is refused too, not only changing it.
    assert.equal((await phone.call('GET', '/v1/items')).body.error.code, 'device_revoked');
  });

  test('remote panic lock reaches the other device and is acknowledged', async () => {
    const pc = await signedUpClient(server);
    const phone = client(server, pc.uid);
    phone.deviceId = (await pc.call('POST', '/v1/devices', { name: 'Phone', platform: 'android', appVersion: '2.0.0' })).body.deviceId;

    const sent = await phone.call('POST', `/v1/devices/${pc.deviceId}/commands`, { type: 'panic_lock' });
    assert.equal(sent.status, 202);
    const pending = await pc.call('GET', '/v1/devices/me/commands');
    assert.equal(pending.body.data.length, 1);
    assert.equal(pending.body.data[0].type, 'panic_lock');
    const ack = await pc.call('POST', `/v1/devices/me/commands/${sent.body.commandId}/ack`, { result: 'done' });
    assert.equal(ack.status, 204);
    assert.equal((await pc.call('GET', '/v1/devices/me/commands')).body.data.length, 0);
  });

  test("another user's device is not found", async () => {
    const a = await signedUpClient(server);
    const b = await signedUpClient(server);
    assert.equal((await b.call('DELETE', `/v1/devices/${a.deviceId}`)).status, 404);
    assert.equal((await b.call('POST', `/v1/devices/${a.deviceId}/commands`, { type: 'panic_lock' })).status, 404);
  });

  test('vault requests need a registered device', async () => {
    const c = client(server, 'nodevice');
    await c.call('POST', '/v1/account', {});
    const res = await c.call('POST', '/v1/items/folders', { itemId: crypto.randomUUID(), encName: encName() });
    assert.equal(res.status, 400);
    assert.equal(res.body.error.code, 'device_required');
  });
});

describe('folders, trash and isolation', () => {
  test('create, list, rename, move and trash', async () => {
    const c = await signedUpClient(server);
    const a = crypto.randomUUID();
    const b = crypto.randomUUID();
    assert.equal((await c.call('POST', '/v1/items/folders', { itemId: a, encName: encName() })).status, 201);
    assert.equal((await c.call('POST', '/v1/items/folders', { itemId: b, parentId: a, encName: encName() })).status, 201);
    assert.equal((await c.call('POST', '/v1/items/folders', { itemId: a, encName: encName() })).body.error.code, 'item_exists');

    const root = await c.call('GET', '/v1/items');
    assert.deepEqual(root.body.data.map((i: any) => i.itemId), [a]);
    const inside = await c.call('GET', `/v1/items?parentId=${a}`);
    assert.deepEqual(inside.body.data.map((i: any) => i.itemId), [b]);

    const newName = encName(20);
    const renamed = await c.call('PATCH', `/v1/items/${b}`, { encName: newName });
    assert.equal(renamed.body.encName, newName);

    // A folder cannot go inside itself.
    assert.equal((await c.call('PATCH', `/v1/items/${a}`, { parentId: b })).status, 409);
    // Stale expectedSeq is refused.
    assert.equal((await c.call('PATCH', `/v1/items/${b}`, { encName: encName(), expectedSeq: 1 })).status, 409);

    const moved = await c.call('PATCH', `/v1/items/${b}`, { parentId: null });
    assert.equal(moved.body.parentId, null);

    assert.equal((await c.call('DELETE', `/v1/items/${a}`)).status, 204);
    assert.deepEqual((await c.call('GET', '/v1/items')).body.data.map((i: any) => i.itemId), [b]);
    assert.deepEqual((await c.call('GET', '/v1/items?trashed=true')).body.data.map((i: any) => i.itemId), [a]);
    assert.equal((await c.call('POST', `/v1/items/${a}/restore`)).status, 200);
    assert.equal((await c.call('GET', '/v1/items')).body.data.length, 2);
  });

  test('paging through a folder', async () => {
    const c = await signedUpClient(server);
    for (let i = 0; i < 5; i++) await c.call('POST', '/v1/items/folders', { itemId: crypto.randomUUID(), encName: encName() });
    const seen: string[] = [];
    let cursor: string | null = null;
    do {
      const page: any = await c.call('GET', `/v1/items?limit=2${cursor ? `&cursor=${cursor}` : ''}`);
      seen.push(...page.body.data.map((i: any) => i.itemId));
      cursor = page.body.nextCursor;
    } while (cursor);
    assert.equal(seen.length, 5);
    assert.equal(new Set(seen).size, 5);
  });

  test("one user can never see or change another user's items", async () => {
    const alice = await signedUpClient(server);
    const bob = await signedUpClient(server);
    const id = crypto.randomUUID();
    await alice.call('POST', '/v1/items/folders', { itemId: id, encName: encName() });

    assert.equal((await bob.call('GET', `/v1/items/${id}`)).status, 404);
    assert.equal((await bob.call('GET', `/v1/items?parentId=${id}`)).status, 404);
    assert.equal((await bob.call('PATCH', `/v1/items/${id}`, { encName: encName() })).status, 404);
    assert.equal((await bob.call('DELETE', `/v1/items/${id}`)).status, 404);
    assert.equal((await bob.call('POST', '/v1/items/folders', { itemId: crypto.randomUUID(), parentId: id, encName: encName() })).status, 404);
    assert.equal((await bob.call('GET', '/v1/items')).body.data.length, 0);
  });
});

describe('uploads, versions and downloads', () => {
  test('a small file uploads, lists and downloads', async () => {
    const c = await signedUpClient(server);
    const up = await uploadFile(c, { size: 1000 });
    assert.equal(up.done!.status, 200, JSON.stringify(up.done!.body));
    assert.equal(up.done!.body.versionId, up.versionId);

    const item = (await c.call('GET', `/v1/items/${up.itemId}`)).body;
    assert.equal(item.type, 'file');
    assert.equal(item.currentVersion.size, 1000);

    const dl = await c.call('GET', `/v1/items/${up.itemId}/versions/${up.versionId}/download`);
    assert.equal(dl.body.chunks.length, 1);
    const data = await fetch(dl.body.chunks[0].url);
    assert.equal(data.status, 200);
    assert.equal((await data.arrayBuffer()).byteLength, 1016);

    assert.equal((await c.call('GET', '/v1/account')).body.usedBytes, 1000);
  });

  test('a multi-chunk upload can be resumed and is checked on completion', async () => {
    const c = await signedUpClient(server);
    const size = 4 * 1024 * 1024 + 10;
    const start = await c.call('POST', '/v1/uploads', {
      itemId: crypto.randomUUID(), versionId: crypto.randomUUID(), encName: encName(), size, chunkCount: 2, wrappedFileKey: envelope(),
    });
    assert.equal(start.status, 201);
    assert.equal(start.body.links.length, 2);

    // Only the second chunk arrives.
    await fetch(start.body.links[1].url, { method: 'PUT', body: crypto.randomBytes(26) });
    const early = await c.call('POST', `/v1/uploads/${start.body.uploadId}/complete`);
    assert.equal(early.status, 409);
    assert.equal(early.body.error.code, 'chunks_missing');
    assert.deepEqual(early.body.error.details.missing, [0]);

    // Resuming gives a link for chunk 0 only.
    const resume = await c.call('GET', `/v1/uploads/${start.body.uploadId}`);
    assert.deepEqual(resume.body.receivedChunks, [1]);
    assert.deepEqual(resume.body.links.map((l: any) => l.index), [0]);
    await fetch(resume.body.links[0].url, { method: 'PUT', body: crypto.randomBytes(4 * 1024 * 1024 + 16) });
    assert.equal((await c.call('POST', `/v1/uploads/${start.body.uploadId}/complete`)).status, 200);
  });

  test('wrong chunk counts, sizes over 2 GB and wrong-size chunks are refused', async () => {
    const c = await signedUpClient(server);
    const base = { itemId: crypto.randomUUID(), versionId: crypto.randomUUID(), encName: encName(), wrappedFileKey: envelope() };
    assert.equal((await c.call('POST', '/v1/uploads', { ...base, size: 10, chunkCount: 2 })).status, 422);
    assert.equal((await c.call('POST', '/v1/uploads', { ...base, size: 3 * 1024 ** 3, chunkCount: 768 })).body.error.code, 'file_too_large');

    const start = await c.call('POST', '/v1/uploads', { ...base, size: 100, chunkCount: 1 });
    await fetch(start.body.links[0].url, { method: 'PUT', body: crypto.randomBytes(50) });
    assert.equal((await c.call('POST', `/v1/uploads/${start.body.uploadId}/complete`)).body.error.code, 'chunks_missing');
  });

  test('chunk links cannot be forged or reused to overwrite', async () => {
    const c = await signedUpClient(server);
    const up = await uploadFile(c, { size: 10 });
    const dl = await c.call('GET', `/v1/items/${up.itemId}/versions/${up.versionId}/download`);
    const forged = dl.body.chunks[0].url.replace(/sig=[^&]+/, 'sig=AAAA');
    assert.equal((await fetch(forged)).status, 403);
    // A read link does not allow writing.
    assert.equal((await fetch(dl.body.chunks[0].url.replace('op=r', 'op=w'), { method: 'PUT', body: 'x' })).status, 403);
    // The original write link cannot overwrite a stored chunk.
    assert.equal((await fetch(up.start.body.links[0].url, { method: 'PUT', body: crypto.randomBytes(26) })).status, 409);
  });

  test('the storage quota is enforced', async () => {
    const c = await signedUpClient(server);
    await server.db.col.users.updateOne({ _id: c.uid }, { $set: { quotaBytes: 1500 } });
    assert.equal((await uploadFile(c, { size: 1000 })).done!.status, 200);
    const over = await uploadFile(c, { size: 1000 });
    assert.equal(over.start.status, 413);
    assert.equal(over.start.body.error.code, 'quota_exceeded');
  });

  test('a new version based on an old one is a conflict (FR-SYNC-05)', async () => {
    const laptop = await signedUpClient(server);
    const phone = client(server, laptop.uid);
    phone.deviceId = (await laptop.call('POST', '/v1/devices', { name: 'Phone', platform: 'android', appVersion: '2.0.0' })).body.deviceId;

    const first = await uploadFile(laptop, { size: 10 });
    const v2 = await uploadFile(laptop, { itemId: first.itemId, baseVersionId: first.versionId, size: 20 });
    assert.equal(v2.done!.status, 200);

    // The phone still thinks version 1 is current.
    const stale = await uploadFile(phone, { itemId: first.itemId, baseVersionId: first.versionId, size: 30 });
    assert.equal(stale.start.status, 409);
    assert.equal(stale.start.body.error.code, 'version_conflict');
    assert.equal(stale.start.body.error.details.currentVersionId, v2.versionId);
  });

  test('version history and restoring an old version', async () => {
    const c = await signedUpClient(server);
    const v1 = await uploadFile(c, { size: 10 });
    await uploadFile(c, { itemId: v1.itemId, baseVersionId: v1.versionId, size: 20 });

    const history = await c.call('GET', `/v1/items/${v1.itemId}/versions`);
    assert.equal(history.body.data.length, 2);
    assert.equal(history.body.data[1].versionId, v1.versionId);

    const newVersionId = crypto.randomUUID();
    const restored = await c.call('POST', `/v1/items/${v1.itemId}/versions/${v1.versionId}/restore`, { newVersionId, wrappedFileKey: envelope() });
    assert.equal(restored.status, 200);
    const item = (await c.call('GET', `/v1/items/${v1.itemId}`)).body;
    assert.equal(item.currentVersion.versionId, newVersionId);
    assert.equal(item.currentVersion.size, 10);

    // The restored version reads the old chunks; no new storage is used.
    const dl = await c.call('GET', `/v1/items/${v1.itemId}/versions/${newVersionId}/download`);
    assert.equal(dl.body.chunksVersionId, v1.versionId);
    assert.equal((await fetch(dl.body.chunks[0].url)).status, 200);
    assert.equal((await c.call('GET', '/v1/account')).body.usedBytes, 30);
  });

  test('deleting forever removes the subtree, its chunks and frees storage', async () => {
    const c = await signedUpClient(server);
    const folder = crypto.randomUUID();
    await c.call('POST', '/v1/items/folders', { itemId: folder, encName: encName() });
    const f = await uploadFile(c, { parentId: folder, size: 100 });
    const dl = await c.call('GET', `/v1/items/${f.itemId}/versions/${f.versionId}/download`);

    assert.equal((await c.call('DELETE', `/v1/items/${folder}?permanent=true`)).status, 409); // not in trash yet
    await c.call('DELETE', `/v1/items/${folder}`);
    assert.equal((await c.call('DELETE', `/v1/items/${folder}?permanent=true`)).status, 204);

    assert.equal((await c.call('GET', `/v1/items/${f.itemId}`)).status, 404);
    assert.equal((await fetch(dl.body.chunks[0].url)).status, 404);
    assert.equal((await c.call('GET', '/v1/account')).body.usedBytes, 0);
  });
});

describe('change feed', () => {
  test('changes arrive in order with the current item state', async () => {
    const laptop = await signedUpClient(server);
    const phone = client(server, laptop.uid);
    phone.deviceId = (await laptop.call('POST', '/v1/devices', { name: 'Phone', platform: 'android', appVersion: '2.0.0' })).body.deviceId;

    const folder = crypto.randomUUID();
    await laptop.call('POST', '/v1/items/folders', { itemId: folder, encName: encName() });
    const file = await uploadFile(laptop, { parentId: folder, size: 5 });
    await laptop.call('PATCH', `/v1/items/${file.itemId}`, { encName: encName() });
    await laptop.call('DELETE', `/v1/items/${file.itemId}`);

    const feed = await phone.call('GET', '/v1/changes?since=0');
    assert.equal(feed.status, 200);
    assert.deepEqual(feed.body.changes.map((ch: any) => ch.op), ['create', 'create', 'rename', 'trash']);
    assert.deepEqual(feed.body.changes.map((ch: any) => ch.seq), [1, 2, 3, 4]);
    assert.equal(feed.body.latestSeq, 4);
    assert.equal(feed.body.hasMore, false);
    assert.ok(feed.body.changes[1].item.deletedAt, 'item state is the current one');
    assert.ok(server.events.some((e) => e.userId === laptop.uid && e.event.type === 'changes'));

    const paged = await phone.call('GET', '/v1/changes?since=1&limit=2');
    assert.deepEqual(paged.body.changes.map((ch: any) => ch.seq), [2, 3]);
    assert.equal(paged.body.hasMore, true);
    assert.equal(paged.body.latestSeq, 3);

    const none = await phone.call('GET', '/v1/changes?since=4');
    assert.deepEqual(none.body.changes, []);
  });

  test('a client too far behind is told to list the vault again', async () => {
    const c = await signedUpClient(server);
    for (let i = 0; i < 3; i++) await c.call('POST', '/v1/items/folders', { itemId: crypto.randomUUID(), encName: encName() });
    await server.db.col.changes.deleteMany({ userId: c.uid, seq: { $lte: 2 } }); // as the 90-day clean-up would
    const res = await c.call('GET', '/v1/changes?since=0');
    assert.equal(res.status, 410);
    assert.equal(res.body.error.code, 'feed_expired');
    assert.equal((await c.call('GET', '/v1/changes?since=2')).status, 200);
  });
});
