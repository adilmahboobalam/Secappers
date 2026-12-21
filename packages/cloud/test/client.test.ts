// Runs the cloud client against a real local API (`npm run dev:local` in server/).
// Skipped unless SECAPPER_TEST_API_URL is set, e.g. http://localhost:8091.
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { describe, it } from 'node:test';
import { CloudError, MemorySessionStore, RealtimeConnection, SecapperClient, checkName } from '../src/index';

const apiUrl = process.env.SECAPPER_TEST_API_URL ?? '';
const live = { skip: apiUrl ? false : 'Set SECAPPER_TEST_API_URL to a server started with `npm run dev:local`.' };
const PASSPHRASE = 'correct horse battery staple';

function newClient(name = 'Test phone', store = new MemorySessionStore()) {
  return new SecapperClient({ settings: { apiUrl }, store, deviceName: name, platform: 'android', appVersion: '2.0.0-test' });
}

async function blobText(b: Blob) {
  return new TextDecoder().decode(await b.arrayBuffer());
}

async function waitFor(check: () => boolean, ms = 5000) {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error('Timed out');
    await new Promise((r) => setTimeout(r, 50));
  }
}

describe('cloud client', () => {
  it('rejects names Windows or Android cannot store', () => {
    assert.equal(checkName('  Holiday.jpg '), 'Holiday.jpg');
    assert.throws(() => checkName('a/b'), /without/);
    assert.throws(() => checkName('   '), /1 to 255/);
  });

  it('signs up, sets up the vault, uploads and downloads a multi-chunk file', live, async () => {
    const phone = newClient();
    const email = `phone${randomUUID().replace(/-/g, '')}@example.test`;
    const r = await phone.signUp(email, 'password123');
    assert.deepEqual(r, { signedIn: true, needsEmailVerification: false, vaultSetUp: false });

    const recovery = await phone.setUpVault(PASSPHRASE);
    assert.equal(recovery.split('-').length, 14);
    assert.ok(phone.isUnlocked);

    const folder = await phone.createFolder(null, 'Camera');
    const data = randomBytes(4 * 1024 * 1024 + 1234);
    const progress: number[] = [];
    const item = await phone.upload(new Blob([data]), folder.itemId, 'IMG_0001.jpg', (p) => progress.push(p.chunksDone));
    assert.equal(item.name, 'IMG_0001.jpg');
    assert.equal(item.size, data.length);
    assert.deepEqual(progress, [1, 2]);
    assert.equal(item.dedupHash, await phone.dedupHashOf(new Blob([data])));

    const listed = await phone.list(folder.itemId);
    assert.deepEqual(listed.map((i) => i.name), ['IMG_0001.jpg']);
    const back = new Uint8Array(await (await phone.download(item.itemId)).arrayBuffer());
    assert.deepEqual(Buffer.from(back), data);

    // Another device on the same account (the PC) sees the same names and content.
    const pc = newClient('PC');
    await pc.signIn(email, 'password123');
    await assert.rejects(pc.unlock('wrong passphrase!!'), (e: CloudError) => e.code === 'wrong_passphrase');
    await pc.unlock(PASSPHRASE);
    assert.deepEqual((await pc.list(null)).map((i) => i.name), ['Camera']);
    const devices = await pc.devices();
    assert.equal(devices.length, 2);
    assert.deepEqual(devices.filter((d) => d.current).map((d) => d.name), ['PC']);
  });

  it('keeps versions, restores an old one and recovers with the recovery key', live, async () => {
    const phone = newClient();
    const email = `phone${randomUUID().replace(/-/g, '')}@example.test`;
    await phone.signUp(email, 'password123');
    const recovery = await phone.setUpVault(PASSPHRASE);

    const item = await phone.upload(new Blob(['first draft']), null, 'Notes.txt');
    await phone.uploadNewVersion(new Blob(['second draft']), item.itemId, item.currentVersionId!);
    await assert.rejects(
      phone.uploadNewVersion(new Blob(['stale']), item.itemId, item.currentVersionId!),
      (e: CloudError) => e.code === 'version_conflict',
    );
    let versions = await phone.versions(item.itemId);
    assert.equal(versions.length, 2);
    assert.ok(versions[0]!.isCurrent);
    assert.equal(await blobText(await phone.download(item.itemId)), 'second draft');

    await phone.restoreVersion(item.itemId, versions[1]!.versionId);
    versions = await phone.versions(item.itemId);
    assert.equal(versions.length, 3);
    assert.equal(await blobText(await phone.download(item.itemId)), 'first draft');
    assert.equal(await blobText(await phone.download(item.itemId, versions[2]!.versionId)), 'first draft');

    // Trash and restore.
    await phone.trash(item.itemId);
    assert.deepEqual(await phone.list(null), []);
    assert.deepEqual((await phone.list(null, true)).map((i) => i.name), ['Notes.txt']);
    await phone.restore(item.itemId);
    assert.deepEqual((await phone.list(null)).map((i) => i.name), ['Notes.txt']);

    // Forgotten passphrase: the recovery key opens the vault and sets a new one.
    phone.lock();
    await phone.recover(recovery.toLowerCase(), 'a brand new passphrase');
    assert.equal(await blobText(await phone.download(item.itemId)), 'first draft');
    phone.lock();
    await assert.rejects(phone.unlock(PASSPHRASE), (e: CloudError) => e.code === 'wrong_passphrase');
    await phone.unlock('a brand new passphrase');

    // Fingerprint unlock keeps the master key on the phone and opens the vault with it.
    const mk = phone.exportMasterKey();
    phone.lock();
    await assert.rejects(phone.list(null), (e: CloudError) => e.code === 'vault_locked');
    await phone.unlockWithMasterKey(mk);
    assert.equal((await phone.list(null)).length, 1);
  });

  it('offline copies stay encrypted and open without the network', live, async () => {
    const phone = newClient();
    await phone.signUp(`phone${randomUUID().replace(/-/g, '')}@example.test`, 'password123');
    await phone.setUpVault(PASSPHRASE);
    const item = await phone.upload(new Blob(['passport scan']), null, 'Passport.pdf');

    const sealed = await phone.fetchSealed(item.itemId, item.currentVersionId!);
    assert.ok(!Buffer.from(sealed.chunks[0]!).toString().includes('passport'));
    assert.equal(await blobText(await phone.open(sealed)), 'passport scan');

    sealed.chunks[0]![5]! ^= 1; // a changed byte is refused
    await assert.rejects(phone.open(sealed), /wrong key or the data was changed/);
  });

  it('hears about changes and Panic Lock at once, and is signed out remotely', live, async () => {
    const phone = newClient();
    const email = `phone${randomUUID().replace(/-/g, '')}@example.test`;
    await phone.signUp(email, 'password123');
    await phone.setUpVault(PASSPHRASE);
    const pc = newClient('PC');
    await pc.signIn(email, 'password123');
    await pc.unlock(PASSPHRASE);

    const seqs: number[] = [];
    const commands: string[] = [];
    let signedOut = false;
    const rt = new RealtimeConnection(phone, {
      onChanges: (s) => seqs.push(s),
      onCommand: (_id, c) => commands.push(c),
      onSignedOut: () => (signedOut = true),
    });
    rt.start();
    await waitFor(() => rt.connected);
    const start = seqs.length;

    await pc.createFolder(null, 'From the PC');
    await waitFor(() => seqs.length > start);

    await pc.sendPanicLock(phone.deviceId!);
    await waitFor(() => commands.includes('panic_lock'));
    const pending = await phone.pendingCommands();
    assert.equal(pending.length, 1);
    await phone.acknowledgeCommand(pending[0]!.commandId, true);
    assert.deepEqual(await phone.pendingCommands(), []);

    // Signed out from the PC: the phone hears it and its next call forgets the session.
    const phoneId = phone.deviceId!;
    const gone = new Promise<void>((resolve) => phone.on('signedOut', resolve));
    await (pc as unknown as { call(m: string, p: string): Promise<unknown> }).call('DELETE', `/v1/devices/${phoneId}`);
    await waitFor(() => signedOut);
    rt.stop();
    await assert.rejects(phone.list(null), (e: CloudError) => e.code === 'device_revoked');
    await gone;
    assert.equal(phone.isSignedIn, false);
  });
});

describe('activity, alerts and insights', () => {
  it('reports unlocks, scores posture, raises alerts and finds duplicates', live, async () => {
    const pc = newClient('PC');
    const email = `ai${randomUUID().replace(/-/g, '')}@example.test`;
    await pc.signUp(email, 'password123');
    await pc.setUpVault('shortpass1');
    const a = await pc.account();
    assert.equal(a.posture.passphraseStrength, 'weak');
    assert.equal(a.posture.recoveryKeyConfirmed, false);

    const alerts: string[] = [];
    const rt = new RealtimeConnection(pc, { onAlert: (x) => alerts.push(x.kind) });
    rt.start();
    await waitFor(() => rt.connected);

    // A phone signs in: the PC hears about it at once.
    const phone = newClient('Phone');
    await phone.signIn(email, 'password123');
    await waitFor(() => alerts.includes('new_device'));

    // Wrong passphrases on the phone are reported and counted.
    for (let i = 0; i < 3; i++) await assert.rejects(phone.unlock('wrong passphrase!'), /Wrong vault passphrase/);
    await phone.unlock('shortpass1');
    await waitFor(() => false, 300).catch(() => {});
    const log = await pc.activity({ type: 'vault_open_failed' });
    assert.equal(log.data.length, 3);
    assert.equal(log.data[0]!.deviceName, 'Phone');
    assert.match(await pc.exportActivity(), /"vault_open_failed","Phone"/);

    let sec = await pc.securityInsights();
    assert.ok(sec.recommendations.some((r) => r.id === 'save_recovery_key'));
    assert.ok(sec.recommendations.some((r) => r.id === 'strengthen_passphrase'));
    await pc.reportPosture({ recoveryKeyConfirmed: true });
    await pc.changePassphrase('shortpass1', 'four random words together');
    sec = await pc.securityInsights();
    assert.equal(sec.score, 100);

    // "This wasn't me" on the phone's sign-in signs the phone out.
    const alert = (await pc.alerts('open')).find((x) => x.kind === 'new_device')!;
    await pc.resolveAlert(alert.alertId, 'confirmed');
    await assert.rejects(phone.list(null), (e: CloudError) => e.code === 'device_revoked');

    // Same content twice: a duplicate group with decryptable names.
    const bytes = randomBytes(2000);
    const one = await pc.upload(new Blob([bytes]), null, 'scan.pdf');
    const two = await pc.upload(new Blob([bytes]), null, 'scan copy.pdf');
    const storage = await pc.storageInsights();
    assert.equal(storage.duplicates.length, 1);
    const names = await pc.names(storage.duplicates[0]!.itemIds);
    assert.deepEqual([...names.values()].map((i) => i.name).sort(), ['scan copy.pdf', 'scan.pdf']);
    assert.ok(names.has(one.itemId) && names.has(two.itemId));

    await pc.setAiFeatures({ storageReport: false });
    await assert.rejects(pc.storageInsights(), (e: CloudError) => e.code === 'feature_disabled');
    rt.stop();
  });
});
