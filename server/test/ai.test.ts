// Activity log, alerts, unusual-activity scoring (built-in rules) and insights (Phase 6).
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { client, signedUpClient, startServer, uploadFile, type TestServer } from './helpers.js';

let server: TestServer;
before(async () => {
  server = await startServer({ ANOMALY_DEBOUNCE_MS: '0', COUNTRY_HEADER: 'x-test-country' });
});
after(async () => {
  await server?.stop();
});

async function waitFor<T>(fn: () => Promise<T | undefined>, ms = 5000): Promise<T> {
  const until = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > until) throw new Error('timed out');
    await new Promise((r) => setTimeout(r, 50));
  }
}

describe('activity and alerts', () => {
  test('server records uploads and downloads; devices report their own events; CSV export', async () => {
    const c = await signedUpClient(server);
    const up = await uploadFile(c, { size: 1000 });
    assert.equal(up.done!.status, 200);
    const dl = await c.call('GET', `/v1/items/${up.itemId}/versions/${up.versionId}/download`);
    assert.equal(dl.status, 200);
    const rep = await c.call('POST', '/v1/activity', { events: [{ type: 'vault_open', at: new Date().toISOString() }] });
    assert.equal(rep.status, 202);
    const bad = await c.call('POST', '/v1/activity', { events: [{ type: 'upload', at: new Date().toISOString() }] });
    assert.equal(bad.body.error.code, 'validation_failed', 'server-side event types cannot be reported by a device');

    const list = await c.call('GET', '/v1/activity');
    const types = list.body.data.map((a: any) => a.type);
    for (const t of ['sign_in', 'upload', 'download', 'vault_open']) assert.ok(types.includes(t), t);
    assert.equal(list.body.data.find((a: any) => a.type === 'download').deviceName, 'Test PC');
    const only = await c.call('GET', '/v1/activity?type=upload');
    assert.deepEqual(only.body.data.map((a: any) => a.type), ['upload']);

    const csv = await fetch(`${server.url}/v1/activity/export`, { headers: { authorization: `Bearer ${c.token}` } });
    assert.equal(csv.status, 200);
    const text = await csv.text();
    assert.match(text, /^time,event,device,item,count,bytes,country\r\n/);
    assert.match(text, /"upload","Test PC"/);
  });

  test('a second device raises a new-device alert; "this wasn\'t me" signs it out', async () => {
    const pc = await signedUpClient(server);
    const phone = client(server, pc.uid);
    const reg = await fetch(`${server.url}/v1/devices`, {
      method: 'POST',
      headers: { authorization: `Bearer ${phone.token}`, 'content-type': 'application/json', 'x-test-country': 'ae' },
      body: JSON.stringify({ name: 'Unknown phone', platform: 'android', appVersion: '2.0.0' }),
    });
    phone.deviceId = ((await reg.json()) as any).deviceId;
    const alerts = await pc.call('GET', '/v1/alerts?status=open');
    const alert = alerts.body.data.find((a: any) => a.kind === 'new_device');
    assert.ok(alert);
    assert.equal(alert.deviceId, phone.deviceId);
    assert.match(alert.reasons[0], /Android phone named "Unknown phone" \(AE\)/);
    assert.ok(server.events.some((e) => e.userId === pc.uid && e.event.type === 'alert'));

    const ans = await pc.call('PATCH', `/v1/alerts/${alert.alertId}`, { status: 'confirmed' });
    assert.equal(ans.status, 200);
    assert.ok(ans.body.actionsTaken.includes('device_signed_out'));
    const after = await phone.call('GET', '/v1/items');
    assert.equal(after.status, 401);
    assert.equal(after.body.error.code, 'device_revoked');
  });

  test('failed unlocks are scored: alert, and above the second threshold the passphrase is required', async () => {
    const c = await signedUpClient(server);
    const at = new Date().toISOString();
    await c.call('POST', '/v1/activity', { events: Array.from({ length: 11 }, () => ({ type: 'vault_open_failed', at })) });
    const alert = await waitFor(async () => {
      const r = await c.call('GET', '/v1/alerts');
      return r.body.data.find((a: any) => a.kind === 'anomaly' && a.actionsTaken.includes('passphrase_required'));
    });
    assert.equal(alert.severity, 'critical');
    assert.match(alert.reasons[0], /\d+ failed unlock attempts/);
    assert.equal(alert.method, 'rules');
    const cmds = await c.call('GET', '/v1/devices/me/commands');
    assert.ok(cmds.body.data.some((x: any) => x.type === 'require_passphrase'));
  });

  test('anomaly detection can be turned off (FR-AI-08)', async () => {
    const c = await signedUpClient(server);
    await c.call('PATCH', '/v1/account', { aiFeatures: { anomalyDetection: false } });
    const at = new Date().toISOString();
    await c.call('POST', '/v1/activity', { events: Array.from({ length: 12 }, () => ({ type: 'vault_open_failed', at })) });
    await new Promise((r) => setTimeout(r, 600));
    const r = await c.call('GET', '/v1/alerts');
    assert.equal(r.body.data.filter((a: any) => a.kind === 'anomaly').length, 0);
  });

  test('a PC reports ransomware it stopped', async () => {
    const c = await signedUpClient(server);
    const r = await c.call('POST', '/v1/alerts', {
      kind: 'ransomware', severity: 'critical', score: 0.97, startedAt: new Date().toISOString(),
      reasons: ['90% of the changed files now look encrypted'], actionsTaken: ['local_folders_locked', 'sync_paused'],
    });
    assert.equal(r.status, 201);
    assert.equal(r.body.deviceId, c.deviceId);
    const act = await c.call('GET', '/v1/activity?type=threat_detected');
    assert.equal(act.body.data.length, 1);
  });
});

describe('insights', () => {
  test('security score: recovery key, weak passphrase, open alerts; hide for 30 days', async () => {
    const c = await signedUpClient(server);
    let s = await c.call('GET', '/v1/insights/security');
    assert.equal(s.status, 200);
    assert.deepEqual(s.body.recommendations.map((r: any) => r.id), ['enable_mfa', 'save_recovery_key']);
    assert.equal(s.body.score, 60);

    await c.call('PATCH', '/v1/account', { posture: { recoveryKeyConfirmed: true, passphraseStrength: 'weak' } });
    await c.call('PATCH', '/v1/devices/me', { ransomwareProtection: false, sensitiveUnlocked: 3 });
    s = await c.call('GET', '/v1/insights/security');
    assert.deepEqual(s.body.recommendations.map((r: any) => r.id), ['enable_mfa', 'strengthen_passphrase', 'enable_ransomware_protection', 'lock_sensitive_files']);
    assert.equal(s.body.score, 40);

    assert.equal((await c.call('POST', '/v1/insights/recommendations/lock_sensitive_files/dismiss')).status, 204);
    s = await c.call('GET', '/v1/insights/security');
    assert.equal(s.body.hiddenCount, 1);
    assert.equal(s.body.score, 40, 'hiding does not raise the score');
  });

  test('storage report: duplicates by content hash, largest, forecast', async () => {
    const c = await signedUpClient(server);
    const hash = Buffer.alloc(32, 7).toString('base64url');
    const ids: string[] = [];
    for (let i = 0; i < 3; i++) {
      const itemId = crypto.randomUUID();
      const versionId = crypto.randomUUID();
      const start = await c.call('POST', '/v1/uploads', {
        itemId, versionId, encName: Buffer.alloc(40, i).toString('base64url'), parentId: null, size: 500, chunkCount: 1,
        wrappedFileKey: Buffer.alloc(60, 1).toString('base64url'), dedupHash: hash,
      });
      assert.equal(start.status, 201, JSON.stringify(start.body));
      await fetch(start.body.links[0].url, { method: 'PUT', body: Buffer.alloc(516) });
      assert.equal((await c.call('POST', `/v1/uploads/${start.body.uploadId}/complete`)).status, 200);
      ids.push(itemId);
    }
    await uploadFile(c, { size: 5000 });
    const r = await c.call('GET', '/v1/insights/storage');
    assert.equal(r.status, 200);
    assert.equal(r.body.duplicates.length, 1);
    assert.deepEqual(new Set(r.body.duplicates[0].itemIds), new Set(ids));
    assert.equal(r.body.duplicates[0].reclaimableBytes, 1000);
    assert.equal(r.body.largest[0].size, 5000);
    assert.ok(r.body.forecast.dailyGrowthBytes > 0);
    assert.equal(r.body.usage.fileCount, 4);

    await c.call('PATCH', '/v1/account', { aiFeatures: { storageReport: false } });
    assert.equal((await c.call('GET', '/v1/insights/storage')).status, 403);
  });
});
