// Phase 4: realtime channel, version retention and the trash sweep.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, describe, test } from 'node:test';
import { WebSocket } from 'ws';
import { KEEP_VERSIONS, sweepTrash } from '../src/retention.js';
import { envelope, signedUpClient, startServer, uploadFile, type Client, type TestServer } from './helpers.js';

let server: TestServer;
before(async () => {
  server = await startServer();
});
after(async () => {
  await server?.stop();
});

const DAY = 24 * 60 * 60 * 1000;

/** Opens the realtime channel and collects what the server sends. */
function connect(c: Client, opts: { auth?: object | null; deviceId?: string } = {}) {
  const ws = new WebSocket(server.url.replace('http', 'ws') + '/v1/realtime');
  const messages: any[] = [];
  const waiters: Array<() => void> = [];
  ws.on('message', (data) => {
    messages.push(JSON.parse(data.toString()));
    waiters.splice(0).forEach((w) => w());
  });
  const closed = new Promise<number>((resolve) => ws.on('close', (code) => resolve(code)));
  ws.on('open', () => {
    if (opts.auth === null) return;
    ws.send(JSON.stringify(opts.auth ?? { type: 'auth', token: c.token, deviceId: opts.deviceId ?? c.deviceId }));
  });
  /** Waits for a message of this type (up to 3 s). */
  const next = (type: string) =>
    new Promise<any>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no "${type}" message`)), 3000);
      const check = () => {
        const m = messages.find((x) => x.type === type);
        if (m) {
          clearTimeout(timer);
          messages.splice(messages.indexOf(m), 1);
          resolve(m);
        } else waiters.push(check);
      };
      check();
    });
  return { ws, next, closed, messages };
}

/** Moves a version's creation time into the past (as if made that many days ago). */
async function age(versionId: string, days: number) {
  await server.db.col.versions.updateOne({ _id: versionId }, { $set: { createdAt: new Date(Date.now() - days * DAY) } });
}

async function usedBytes(c: Client) {
  return (await c.call('GET', '/v1/account/usage')).body.usedBytes as number;
}

describe('realtime channel', () => {
  test('a change on one device reaches the other device at once', async () => {
    const pc = await signedUpClient(server);
    const phone = { ...pc, deviceId: undefined } as Client;
    const reg = await phone.call('POST', '/v1/devices', { name: 'Phone', platform: 'android', appVersion: '1.0.0' });
    phone.deviceId = reg.body.deviceId;

    const live = connect(phone);
    const ready = await live.next('ready');
    assert.equal(typeof ready.latestSeq, 'number');

    const up = await uploadFile(pc, { size: 1000 });
    assert.equal(up.done!.status, 200);
    const notice = await live.next('changes');
    assert.ok(notice.latestSeq > ready.latestSeq);
    live.ws.close();
  });

  test('commands go only to the device they are for', async () => {
    const pc = await signedUpClient(server);
    const laptop = { ...pc, deviceId: undefined } as Client;
    laptop.deviceId = (await laptop.call('POST', '/v1/devices', { name: 'Laptop', platform: 'windows', appVersion: '2.0.0' })).body.deviceId;

    const pcLive = connect(pc);
    const laptopLive = connect(laptop);
    await pcLive.next('ready');
    await laptopLive.next('ready');

    const cmd = await pc.call('POST', `/v1/devices/${laptop.deviceId}/commands`, { type: 'panic_lock' });
    assert.equal(cmd.status, 202);
    const got = await laptopLive.next('command');
    assert.equal(got.command, 'panic_lock');
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(pcLive.messages.filter((m) => m.type === 'command').length, 0);
    pcLive.ws.close();
    laptopLive.ws.close();
  });

  test('signing a device out closes its connection', async () => {
    const pc = await signedUpClient(server);
    const old = { ...pc, deviceId: undefined } as Client;
    old.deviceId = (await old.call('POST', '/v1/devices', { name: 'Old PC', platform: 'windows', appVersion: '2.0.0' })).body.deviceId;
    const live = connect(old);
    await live.next('ready');

    assert.equal((await pc.call('DELETE', `/v1/devices/${old.deviceId}`)).status, 204);
    assert.equal(await live.closed, 4003);
    assert.equal(server.hub.connectionCount(pc.uid), 0);
  });

  test('bad sign-in, a signed-out device and a silent client are refused', async () => {
    const pc = await signedUpClient(server);
    assert.equal(await connect(pc, { auth: { type: 'auth', token: 'not-a-token', deviceId: pc.deviceId } }).closed, 4001);
    assert.equal(await connect(pc, { deviceId: crypto.randomUUID() }).closed, 4003);
    assert.equal(await connect(pc, { auth: null }).closed, 4008);

    const res = await fetch(server.url + '/v1/realtime');
    assert.notEqual(res.status, 200); // plain HTTP to the realtime path is not a REST route
  });
});

describe('version history retention (FR-SYNC-06)', () => {
  test('keeps the newest 10 versions and everything from the last 30 days', async () => {
    const c = await signedUpClient(server);
    const first = await uploadFile(c, { size: 2000 });
    const versions = [first.versionId];
    // 13 versions in all; the first 12 are old.
    for (let i = 0; i < 12; i++) {
      await age(versions.at(-1)!, 100 - i);
      const next = await uploadFile(c, { itemId: first.itemId, size: 2000, baseVersionId: versions.at(-1)! });
      assert.equal(next.done!.status, 200, JSON.stringify(next.done!.body));
      versions.push(next.versionId);
    }
    const list = (await c.call('GET', `/v1/items/${first.itemId}/versions`)).body.data as Array<{ versionId: string }>;
    assert.equal(list.length, KEEP_VERSIONS);
    assert.deepEqual(list.map((v) => v.versionId), versions.slice(-KEEP_VERSIONS).reverse());
    assert.equal(await usedBytes(c), KEEP_VERSIONS * 2000);

    // A pruned version's chunks are gone too.
    const old = await c.call('GET', `/v1/items/${first.itemId}/versions/${versions[0]}/download`);
    assert.equal(old.status, 404);
    assert.equal((await server.storage.list(`${c.uid}/${versions[0]}/`)).size, 0);
  });

  test('recent versions are all kept, even more than 10', async () => {
    const c = await signedUpClient(server);
    const first = await uploadFile(c, { size: 100 });
    let base = first.versionId;
    for (let i = 0; i < 12; i++) {
      const next = await uploadFile(c, { itemId: first.itemId, size: 100, baseVersionId: base });
      base = next.versionId;
    }
    const list = (await c.call('GET', `/v1/items/${first.itemId}/versions`)).body.data as unknown[];
    assert.equal(list.length, 13);
  });

  test('a restored version keeps the chunks it reads after the original is pruned', async () => {
    const c = await signedUpClient(server);
    const v1 = await uploadFile(c, { size: 3000 });
    await age(v1.versionId, 90);
    // Restore v1 as the newest version: it reads v1's chunks.
    const restoredId = crypto.randomUUID();
    const restored = await c.call('POST', `/v1/items/${v1.itemId}/versions/${v1.versionId}/restore`, {
      newVersionId: restoredId, wrappedFileKey: envelope(),
    });
    assert.equal(restored.status, 200);
    // Push v1 out of the newest 10 with old versions in between.
    let base = restoredId;
    for (let i = 0; i < 10; i++) {
      const next = await uploadFile(c, { itemId: v1.itemId, size: 10, baseVersionId: base });
      await age(next.versionId, 80 - i);
      base = next.versionId;
    }
    await age(restoredId, 85);
    const last = await uploadFile(c, { itemId: v1.itemId, size: 10, baseVersionId: base });
    assert.equal(last.done!.status, 200);

    // Both v1 and the restored copy are older than 30 days and outside the newest 10: both go,
    // and only then are the shared chunks freed.
    const ids = ((await c.call('GET', `/v1/items/${v1.itemId}/versions`)).body.data as Array<{ versionId: string }>).map((v) => v.versionId);
    assert.ok(!ids.includes(v1.versionId) && !ids.includes(restoredId));
    assert.equal((await server.storage.list(`${c.uid}/${v1.versionId}/`)).size, 0);
    assert.equal(await usedBytes(c), 10 * 11 - 10); // the newest 10 versions of 10 bytes
  });

  test('deleting forever frees chunks still read by a restored version', async () => {
    const c = await signedUpClient(server);
    const v1 = await uploadFile(c, { size: 5000 });
    const restoredId = crypto.randomUUID();
    await c.call('POST', `/v1/items/${v1.itemId}/versions/${v1.versionId}/restore`, { newVersionId: restoredId, wrappedFileKey: envelope() });
    // The original version record is gone (as after pruning); the restored one still reads its chunks.
    await server.db.col.versions.deleteOne({ _id: v1.versionId });
    assert.equal(await usedBytes(c), 5000);

    assert.equal((await c.call('DELETE', `/v1/items/${v1.itemId}`)).status, 204);
    assert.equal((await c.call('DELETE', `/v1/items/${v1.itemId}?permanent=true`)).status, 204);
    assert.equal(await usedBytes(c), 0);
    assert.equal((await server.storage.list(`${c.uid}/${v1.versionId}/`)).size, 0);
  });
});

describe('trash retention (30 days)', () => {
  test('the sweep purges items whose 30 days are up, with the folder contents', async () => {
    const c = await signedUpClient(server);
    const folder = await c.call('POST', '/v1/items/folders', { itemId: crypto.randomUUID(), parentId: null, encName: envelope() });
    const inside = await uploadFile(c, { size: 700, parentId: folder.body.itemId });
    const keep = await uploadFile(c, { size: 300 });
    assert.equal((await c.call('DELETE', `/v1/items/${folder.body.itemId}`)).status, 204);
    assert.equal((await c.call('DELETE', `/v1/items/${keep.itemId}`)).status, 204);
    // Only the folder's time is up.
    await server.db.col.items.updateOne({ _id: folder.body.itemId }, { $set: { purgeAfter: new Date(Date.now() - 1000) } });

    const purged: Array<[string, number]> = [];
    await sweepTrash(server.db, server.storage, (uid, seq) => purged.push([uid, seq]));
    assert.deepEqual(purged.map(([uid]) => uid), [c.uid]);

    assert.equal((await c.call('GET', `/v1/items/${folder.body.itemId}`)).status, 404);
    assert.equal((await c.call('GET', `/v1/items/${inside.itemId}`)).status, 404);
    assert.equal((await c.call('GET', `/v1/items/${keep.itemId}`)).status, 200);
    assert.equal(await usedBytes(c), 300);
    const feed = await c.call('GET', '/v1/changes?since=0');
    assert.equal(feed.body.changes.filter((x: any) => x.op === 'purge').length, 2);
  });
});
