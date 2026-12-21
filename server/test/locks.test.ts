// Locked folders (spec 6, FR-LCK-02..06): the server stores the lock and checks that every
// name and file key under the folder was re-encrypted, all at once.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, describe, test } from 'node:test';
import { b64, encName, envelope, signedUpClient, startServer, uploadFile, type Client, type TestServer } from './helpers.js';

let server: TestServer;
before(async () => {
  server = await startServer();
});
after(async () => {
  await server?.stop();
});

const folderLock = () => ({
  kdf: { algorithm: 'argon2id', version: 19, memoryKiB: 65536, iterations: 3, parallelism: 1, salt: b64(16) },
  wrappedFolderKey: envelope(),
  sealedFolderKey: b64(125),
});

async function folder(c: Client, parentId: string | null = null) {
  const r = await c.call('POST', '/v1/items/folders', { itemId: crypto.randomUUID(), parentId, encName: encName() });
  assert.equal(r.status, 201);
  return r.body.itemId as string;
}

/** A rewrap with fresh ciphertext for everything the server lists under the folder. */
async function rewrapFor(c: Client, folderId: string) {
  const keys = await c.call('GET', `/v1/items/${folderId}/subtree-keys`);
  assert.equal(keys.status, 200);
  return {
    items: keys.body.items.map((i: { itemId: string }) => ({ itemId: i.itemId, encName: encName() })),
    versions: keys.body.versions.map((v: { versionId: string }) => ({ versionId: v.versionId, wrappedFileKey: envelope() })),
  };
}

describe('locked folders', () => {
  test('lock, add inside, change password, refuse boundary moves, remove the lock', async () => {
    const c = await signedUpClient(server);
    const taxes = await folder(c);
    const inner = await folder(c, taxes);
    const file = await uploadFile(c, { parentId: inner, size: 1000 });
    const trashed = await uploadFile(c, { parentId: taxes, size: 10 });
    assert.equal((await c.call('DELETE', `/v1/items/${trashed.itemId}`)).status, 204);
    const outside = await folder(c);

    const keys = await c.call('GET', `/v1/items/${taxes}/subtree-keys`);
    assert.equal(keys.body.items.length, 3, 'inner folder, file and trashed file');
    assert.equal(keys.body.versions.length, 2);

    // Incomplete rewraps are refused.
    const rewrap = await rewrapFor(c, taxes);
    const lock = folderLock();
    let r = await c.call('PUT', `/v1/items/${taxes}/lock`, { lock, rewrap: { ...rewrap, items: rewrap.items.slice(1) } });
    assert.equal(r.status, 422);
    assert.equal(r.body.error.code, 'invalid_rewrap');
    r = await c.call('PUT', `/v1/items/${taxes}/lock`, { lock });
    assert.equal(r.status, 422);

    r = await c.call('PUT', `/v1/items/${taxes}/lock`, { lock, rewrap });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.lock, lock);
    assert.equal(r.body.lockId, null, "the folder's own name keeps its parent's keys");

    const list = await c.call('GET', `/v1/items?parentId=${inner}`);
    assert.equal(list.body.data[0].lockId, taxes);
    assert.equal(list.body.data[0].encName, rewrap.items.find((i: { itemId: string }) => i.itemId === file.itemId).encName);
    assert.equal(list.body.data[0].currentVersion.wrappedFileKey, rewrap.versions.find((v: { versionId: string }) => v.versionId === file.versionId).wrappedFileKey);

    // New items inside get the folder's lock.
    const added = await folder(c, inner);
    assert.equal((await c.call('GET', `/v1/items/${added}`)).body.lockId, taxes);
    const up = await uploadFile(c, { parentId: taxes, size: 5 });
    assert.equal((await c.call('GET', `/v1/items/${up.itemId}`)).body.lockId, taxes);

    // No moves across the lock, no nested locks.
    r = await c.call('PATCH', `/v1/items/${file.itemId}`, { parentId: outside });
    assert.equal(r.status, 409);
    assert.equal(r.body.error.code, 'lock_boundary');
    r = await c.call('PATCH', `/v1/items/${outside}`, { parentId: taxes });
    assert.equal(r.body.error.code, 'lock_boundary');
    assert.equal((await c.call('PATCH', `/v1/items/${file.itemId}`, { parentId: taxes })).status, 200, 'moves inside are fine');
    r = await c.call('PUT', `/v1/items/${inner}/lock`, { lock: folderLock(), rewrap: await rewrapFor(c, inner) });
    assert.equal(r.status, 409);
    r = await c.call('PUT', `/v1/items/${outside}/lock`, { lock: folderLock(), rewrap: await rewrapFor(c, outside) });
    assert.equal(r.status, 200, 'a separate folder can have its own lock');
    r = await c.call('PATCH', `/v1/items/${outside}`, { parentId: inner });
    assert.equal(r.body.error.code, 'lock_boundary', 'a locked folder cannot go inside another');

    // Change of password: only the lock, same recovery copy.
    const newLock = { ...folderLock(), sealedFolderKey: lock.sealedFolderKey };
    assert.equal((await c.call('PUT', `/v1/items/${taxes}/lock`, { lock: { ...newLock, sealedFolderKey: b64(125) } })).status, 422);
    r = await c.call('PUT', `/v1/items/${taxes}/lock`, { lock: newLock });
    assert.equal(r.status, 200);
    assert.equal(r.body.lock.wrappedFolderKey, newLock.wrappedFolderKey);

    // A trashed item from the locked folder goes back into it.
    assert.equal((await c.call('DELETE', `/v1/items/${inner}`)).status, 204);
    assert.equal((await c.call('DELETE', `/v1/items/${file.itemId}`)).status, 204);
    const restored = await c.call('POST', `/v1/items/${file.itemId}/restore`);
    assert.equal(restored.status, 200);
    assert.equal(restored.body.parentId, taxes);

    // Remove the lock: everything back to the vault keys.
    r = await c.call('DELETE', `/v1/items/${taxes}/lock`, { rewrap: await rewrapFor(c, taxes) });
    assert.equal(r.status, 200);
    assert.equal(r.body.lock, undefined);
    assert.equal((await c.call('GET', `/v1/items/${up.itemId}`)).body.lockId, null);
    assert.equal((await c.call('DELETE', `/v1/items/${taxes}/lock`, { rewrap: { items: [], versions: [] } })).status, 409);

    // The change feed tells other devices.
    const feed = await c.call('GET', '/v1/changes?since=0&limit=1000');
    const ops = feed.body.changes.filter((ch: { itemId: string }) => ch.itemId === taxes).map((ch: { op: string }) => ch.op);
    assert.ok(ops.includes('lock') && ops.includes('unlock'));
  });

  test("another user's folder cannot be read or locked", async () => {
    const alice = await signedUpClient(server);
    const bob = await signedUpClient(server);
    const f = await folder(alice);
    assert.equal((await bob.call('GET', `/v1/items/${f}/subtree-keys`)).status, 404);
    assert.equal((await bob.call('PUT', `/v1/items/${f}/lock`, { lock: folderLock(), rewrap: { items: [], versions: [] } })).status, 404);
    assert.equal((await bob.call('DELETE', `/v1/items/${f}/lock`, { rewrap: { items: [], versions: [] } })).status, 404);
  });
});
