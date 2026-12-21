#!/usr/bin/env node
// Signs Secapper's update manifest (latest.json) for FR-DSK-02. No packages needed: Node's crypto.
//
//   node tools/release/update-signing.mjs keygen <folder>
//       Makes the release key pair: <folder>/update-signing-private.pem (keep it secret, never
//       commit it) and prints the public key to paste into UpdateSigning.EmbeddedPublicKey.
//
//   node tools/release/update-signing.mjs sign <latest.json> <private.pem> [installer.exe]
//       Fills in sha256 from the installer (when given), then signs every field and writes the
//       signature into latest.json.
//
//   node tools/release/update-signing.mjs verify <latest.json> <public key base64>
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/** Must match UpdateSigning.SignedText in src/SecApper.Security/Updates/UpdateSigning.cs. */
export function signedText(m) {
  return Buffer.from(
    [
      'secapper-update-manifest-v1',
      String(m.version ?? '').trim(),
      String(m.releaseDate ?? '').trim(),
      String(m.downloadUrl ?? '').trim(),
      String(m.sha256 ?? '').trim().toLowerCase(),
      m.mandatory ? 'true' : 'false',
      String(m.minSupportedVersion ?? '').trim(),
      String(m.releaseNotes ?? '').replace(/\r\n/g, '\n'),
    ].join('\n'),
    'utf8',
  );
}

export function sign(manifest, privateKeyPem) {
  return crypto.sign('sha256', signedText(manifest), { key: privateKeyPem, dsaEncoding: 'ieee-p1363' }).toString('base64');
}

export function verify(manifest, publicKeyBase64) {
  if (!manifest.signature) return false;
  const key = crypto.createPublicKey({ key: Buffer.from(publicKeyBase64, 'base64'), format: 'der', type: 'spki' });
  return crypto.verify('sha256', signedText(manifest), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(manifest.signature, 'base64'));
}

function main([cmd, ...args]) {
  if (cmd === 'keygen' && args[0]) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    fs.mkdirSync(args[0], { recursive: true });
    const file = path.join(args[0], 'update-signing-private.pem');
    if (fs.existsSync(file)) throw new Error(`${file} already exists; not overwriting the release key.`);
    fs.writeFileSync(file, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    console.log(`Private key: ${file}  (keep it secret and backed up; never commit it)`);
    console.log('Public key for UpdateSigning.EmbeddedPublicKey:');
    console.log(publicKey.export({ type: 'spki', format: 'der' }).toString('base64'));
  } else if (cmd === 'sign' && args[0] && args[1]) {
    const manifest = JSON.parse(fs.readFileSync(args[0], 'utf8'));
    if (args[2]) manifest.sha256 = crypto.createHash('sha256').update(fs.readFileSync(args[2])).digest('hex');
    if (!/^[0-9a-f]{64}$/i.test(manifest.sha256 ?? '')) throw new Error('latest.json needs the installer sha256: pass the installer as the third argument.');
    manifest.signature = sign(manifest, fs.readFileSync(args[1], 'utf8'));
    fs.writeFileSync(args[0], JSON.stringify(manifest, null, 2) + '\n');
    console.log(`Signed ${args[0]} (version ${manifest.version}, sha256 ${manifest.sha256}).`);
  } else if (cmd === 'verify' && args[0] && args[1]) {
    const ok = verify(JSON.parse(fs.readFileSync(args[0], 'utf8')), args[1]);
    console.log(ok ? 'Signature is valid.' : 'Signature is NOT valid.');
    process.exitCode = ok ? 0 : 1;
  } else {
    console.log('Usage: keygen <folder> | sign <latest.json> <private.pem> [installer.exe] | verify <latest.json> <public key>');
    process.exitCode = 2;
  }
}

if (import.meta.url === `file:///${process.argv[1].replace(/\\/g, '/').replace(/^\//, '')}` || process.argv[1]?.endsWith('update-signing.mjs')) {
  main(process.argv.slice(2));
}
