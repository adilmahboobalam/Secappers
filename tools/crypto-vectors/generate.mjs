// Secapper encryption format v1: test vector generator and self-check.
// Spec: docs/design/encryption-spec.md
//
// Usage:
//   node tools/crypto-vectors/generate.mjs           writes docs/design/crypto-test-vectors.json
//   node tools/crypto-vectors/generate.mjs --check   regenerates and fails if the file differs
//
// Every value is computed from fixed inputs, so the output never changes unless the format does.
// The C# (desktop) and TypeScript (mobile) implementations must reproduce these exact bytes.
// Needs Node.js 24.7 or later (crypto.argon2Sync).

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const outFile = path.resolve(here, '../../docs/design/crypto-test-vectors.json');

// ---- encoding helpers -------------------------------------------------------

const hex = (b) => Buffer.from(b).toString('hex');
const fromHex = (h) => Buffer.from(h, 'hex');
const utf8 = (s) => Buffer.from(s, 'utf8');
const u32be = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};
const u64be = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
};
/** A UUID string to its 16 raw bytes. */
const uuidBytes = (u) => fromHex(u.replace(/-/g, ''));

// Crockford Base32, used to show the recovery key to people.
const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
function base32(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

// ---- primitives (section 3 of the spec) -------------------------------------

const KDF = { algorithm: 'argon2id', version: 0x13, memoryKiB: 65536, iterations: 3, parallelism: 1 };

function argon2id(passphrase, salt) {
  return crypto.argon2Sync('argon2id', {
    message: utf8(passphrase.normalize('NFC')),
    nonce: salt,
    parallelism: KDF.parallelism,
    tagLength: 32,
    memory: KDF.memoryKiB,
    passes: KDF.iterations,
  });
}

function hkdf(ikm, info, length = 32) {
  return Buffer.from(crypto.hkdfSync('sha256', ikm, Buffer.alloc(0), utf8(info), length));
}

/** AES-256-GCM. Returns ciphertext || 16-byte tag. */
function gcmSeal(key, nonce, plaintext, aad) {
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(aad);
  return Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
}

function gcmOpen(key, nonce, sealed, aad) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  d.setAAD(aad);
  d.setAuthTag(sealed.subarray(sealed.length - 16));
  return Buffer.concat([d.update(sealed.subarray(0, sealed.length - 16)), d.final()]);
}

/** Envelope = nonce(12) || ciphertext || tag(16). */
const envelopeSeal = (key, nonce, pt, aad) => Buffer.concat([nonce, gcmSeal(key, nonce, pt, aad)]);
const envelopeOpen = (key, env, aad) => gcmOpen(key, env.subarray(0, 12), env.subarray(12), aad);

// ---- format (section 4 onwards) ---------------------------------------------

const AAD = {
  mkWrap: (userId) => Buffer.concat([utf8('SCP1MKWP'), utf8(userId)]),
  mkRecoveryWrap: (userId) => Buffer.concat([utf8('SCP1MKRC'), utf8(userId)]),
  recoveryPrivWrap: (userId) => Buffer.concat([utf8('SCP1RPRV'), utf8(userId)]),
  fileKey: (versionId) => Buffer.concat([utf8('SCP1FKEY'), uuidBytes(versionId)]),
  meta: (itemId) => Buffer.concat([utf8('SCP1META'), uuidBytes(itemId)]),
  chunk: (versionId, index, isLast) =>
    Buffer.concat([utf8('SCP1CHNK'), uuidBytes(versionId), u32be(index), Buffer.from([isLast ? 1 : 0])]),
  folderKeyWrap: (folderId) => Buffer.concat([utf8('SCP1LFKW'), uuidBytes(folderId)]),
  folderKeySeal: (folderId) => Buffer.concat([utf8('SCP1LFKS'), uuidBytes(folderId)]),
};

const chunkNonce = (index) => Buffer.concat([Buffer.alloc(4), u64be(index)]);

function subkeys(masterKey) {
  return {
    fileKeyWrapKey: hkdf(masterKey, 'secapper/v1/file-key-wrap'),
    metadataKey: hkdf(masterKey, 'secapper/v1/metadata'),
    dedupKey: hkdf(masterKey, 'secapper/v1/dedup'),
  };
}

/** ECIES over P-256: seal a 32-byte key to a public key. */
function ecdhSeal(recipientPublicRaw, ephemeralPrivate, plaintext, aad, nonce) {
  const eph = crypto.createECDH('prime256v1');
  eph.setPrivateKey(ephemeralPrivate);
  const ephPublic = eph.getPublicKey(); // 65 bytes, uncompressed
  const shared = eph.computeSecret(recipientPublicRaw);
  const key = Buffer.from(
    crypto.hkdfSync('sha256', shared, Buffer.concat([ephPublic, recipientPublicRaw]), utf8('secapper/v1/ecies'), 32),
  );
  return Buffer.concat([ephPublic, envelopeSeal(key, nonce, plaintext, aad)]);
}

function ecdhOpen(recipientPrivate, sealed, aad) {
  const me = crypto.createECDH('prime256v1');
  me.setPrivateKey(recipientPrivate);
  const ephPublic = sealed.subarray(0, 65);
  const shared = me.computeSecret(ephPublic);
  const key = Buffer.from(
    crypto.hkdfSync('sha256', shared, Buffer.concat([ephPublic, me.getPublicKey()]), utf8('secapper/v1/ecies'), 32),
  );
  return envelopeOpen(key, sealed.subarray(65), aad);
}

// ---- fixed inputs -----------------------------------------------------------

const seq = (start, len) => Buffer.from(Array.from({ length: len }, (_, i) => (start + i) & 0xff));

const input = {
  userId: 'firebase-uid-test-0001',
  passphrase: 'correct horse battery staple ✓',
  kdfSalt: seq(0x10, 16),
  masterKey: seq(0x20, 32),
  recoveryKey: seq(0x40, 32),
  mkWrapNonce: seq(0x60, 12),
  mkRecoveryWrapNonce: seq(0x70, 12),
  recoveryPrivate: fromHex('c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721'),
  recoveryPrivWrapNonce: seq(0x80, 12),
  itemId: '6f1c2b3a-4d5e-4f60-8a71-92b3c4d5e6f7',
  fileName: 'Passport scan — 2026.pdf',
  metaNonce: seq(0x90, 12),
  versionId: '0a1b2c3d-4e5f-4061-8273-8495a6b7c8d9',
  fileKey: seq(0xa0, 32),
  fileKeyWrapNonce: seq(0xc0, 12),
  chunk0: utf8('Secapper chunk zero. '.repeat(3)),
  chunk1: utf8('Last chunk.'),
  dedupPlaintext: utf8('Secapper chunk zero. '.repeat(3) + 'Last chunk.'),
  folderId: '1e2d3c4b-5a69-4788-97a6-b5c4d3e2f100',
  folderPassword: 'Folder pass 2026',
  folderKdfSalt: seq(0xd0, 16),
  folderKey: seq(0xe0, 32),
  folderKeyWrapNonce: seq(0xf0, 12),
  ephemeralPrivate: fromHex('519b423d715f8b581f4fa8ee59f4771a5b44c8130b4e3eacca54a56dda72b464'),
  folderKeySealNonce: seq(0x05, 12),
};

// ---- build vectors ----------------------------------------------------------

function build() {
  const kek = argon2id(input.passphrase, input.kdfSalt);
  const wrappedMasterKey = envelopeSeal(kek, input.mkWrapNonce, input.masterKey, AAD.mkWrap(input.userId));

  const recoveryKek = hkdf(input.recoveryKey, 'secapper/v1/recovery-kek');
  const wrappedMasterKeyRecovery = envelopeSeal(
    recoveryKek, input.mkRecoveryWrapNonce, input.masterKey, AAD.mkRecoveryWrap(input.userId));

  const recEcdh = crypto.createECDH('prime256v1');
  recEcdh.setPrivateKey(input.recoveryPrivate);
  const recoveryPublic = recEcdh.getPublicKey();
  const wrappedRecoveryPrivateKey = envelopeSeal(
    recoveryKek, input.recoveryPrivWrapNonce, input.recoveryPrivate, AAD.recoveryPrivWrap(input.userId));

  const sk = subkeys(input.masterKey);

  const encryptedName = envelopeSeal(sk.metadataKey, input.metaNonce, utf8(input.fileName), AAD.meta(input.itemId));

  const wrappedFileKey = envelopeSeal(sk.fileKeyWrapKey, input.fileKeyWrapNonce, input.fileKey, AAD.fileKey(input.versionId));

  const chunk0 = gcmSeal(input.fileKey, chunkNonce(0), input.chunk0, AAD.chunk(input.versionId, 0, false));
  const chunk1 = gcmSeal(input.fileKey, chunkNonce(1), input.chunk1, AAD.chunk(input.versionId, 1, true));

  const dedupHash = crypto.createHmac('sha256', sk.dedupKey).update(input.dedupPlaintext).digest();

  const folderKek = argon2id(input.folderPassword, input.folderKdfSalt);
  const wrappedFolderKey = envelopeSeal(folderKek, input.folderKeyWrapNonce, input.folderKey, AAD.folderKeyWrap(input.folderId));
  const folderSubkeys = subkeys(input.folderKey);
  const sealedFolderKey = ecdhSeal(
    recoveryPublic, input.ephemeralPrivate, input.folderKey, AAD.folderKeySeal(input.folderId), input.folderKeySealNonce);

  // Round trips: the spec is only useful if every value opens again.
  const checks = [
    envelopeOpen(argon2id(input.passphrase, input.kdfSalt), wrappedMasterKey, AAD.mkWrap(input.userId)).equals(input.masterKey),
    envelopeOpen(recoveryKek, wrappedMasterKeyRecovery, AAD.mkRecoveryWrap(input.userId)).equals(input.masterKey),
    envelopeOpen(recoveryKek, wrappedRecoveryPrivateKey, AAD.recoveryPrivWrap(input.userId)).equals(input.recoveryPrivate),
    envelopeOpen(sk.metadataKey, encryptedName, AAD.meta(input.itemId)).toString('utf8') === input.fileName,
    envelopeOpen(sk.fileKeyWrapKey, wrappedFileKey, AAD.fileKey(input.versionId)).equals(input.fileKey),
    gcmOpen(input.fileKey, chunkNonce(0), chunk0, AAD.chunk(input.versionId, 0, false)).equals(input.chunk0),
    gcmOpen(input.fileKey, chunkNonce(1), chunk1, AAD.chunk(input.versionId, 1, true)).equals(input.chunk1),
    envelopeOpen(folderKek, wrappedFolderKey, AAD.folderKeyWrap(input.folderId)).equals(input.folderKey),
    ecdhOpen(input.recoveryPrivate, sealedFolderKey, AAD.folderKeySeal(input.folderId)).equals(input.folderKey),
  ];
  // Tampering must fail: a chunk moved to another index, and a last chunk presented as not-last.
  const mustFail = [
    () => gcmOpen(input.fileKey, chunkNonce(0), chunk1, AAD.chunk(input.versionId, 0, true)),
    () => gcmOpen(input.fileKey, chunkNonce(1), chunk1, AAD.chunk(input.versionId, 1, false)),
    () => envelopeOpen(sk.metadataKey, encryptedName, AAD.meta(input.versionId)),
  ];
  checks.forEach((ok, i) => {
    if (!ok) throw new Error(`Round-trip check ${i} failed`);
  });
  mustFail.forEach((fn, i) => {
    let failed = false;
    try {
      fn();
    } catch {
      failed = true;
    }
    if (!failed) throw new Error(`Tamper check ${i} was accepted`);
  });

  return {
    formatVersion: 1,
    spec: 'docs/design/encryption-spec.md',
    note: 'Generated by tools/crypto-vectors/generate.mjs. All byte values are lowercase hex unless stated.',
    kdf: KDF,
    vectors: {
      passphraseKek: {
        passphrase: input.passphrase,
        passphraseUtf8Nfc: hex(utf8(input.passphrase.normalize('NFC'))),
        salt: hex(input.kdfSalt),
        kek: hex(kek),
      },
      masterKeyWrap: {
        userId: input.userId,
        masterKey: hex(input.masterKey),
        nonce: hex(input.mkWrapNonce),
        aad: hex(AAD.mkWrap(input.userId)),
        wrappedMasterKey: hex(wrappedMasterKey),
      },
      recoveryKey: {
        recoveryKey: hex(input.recoveryKey),
        displayed: formatRecoveryKey(input.recoveryKey),
        recoveryKek: hex(recoveryKek),
        masterKeyWrapNonce: hex(input.mkRecoveryWrapNonce),
        masterKeyWrapAad: hex(AAD.mkRecoveryWrap(input.userId)),
        wrappedMasterKeyRecovery: hex(wrappedMasterKeyRecovery),
        recoveryPrivateKey: hex(input.recoveryPrivate),
        recoveryPublicKey: hex(recoveryPublic),
        privateKeyWrapNonce: hex(input.recoveryPrivWrapNonce),
        privateKeyWrapAad: hex(AAD.recoveryPrivWrap(input.userId)),
        wrappedRecoveryPrivateKey: hex(wrappedRecoveryPrivateKey),
      },
      subkeys: {
        masterKey: hex(input.masterKey),
        fileKeyWrapKey: hex(sk.fileKeyWrapKey),
        metadataKey: hex(sk.metadataKey),
        dedupKey: hex(sk.dedupKey),
      },
      metadata: {
        itemId: input.itemId,
        plaintext: input.fileName,
        nonce: hex(input.metaNonce),
        aad: hex(AAD.meta(input.itemId)),
        encryptedName: hex(encryptedName),
        encryptedNameBase64url: encryptedName.toString('base64url'),
      },
      fileKeyWrap: {
        versionId: input.versionId,
        fileKey: hex(input.fileKey),
        nonce: hex(input.fileKeyWrapNonce),
        aad: hex(AAD.fileKey(input.versionId)),
        wrappedFileKey: hex(wrappedFileKey),
      },
      chunks: {
        versionId: input.versionId,
        fileKey: hex(input.fileKey),
        note: 'Real chunks are 4 MiB except the last; short plaintexts keep the vectors readable. The function is the same.',
        items: [
          {
            index: 0,
            isLast: false,
            plaintext: hex(input.chunk0),
            nonce: hex(chunkNonce(0)),
            aad: hex(AAD.chunk(input.versionId, 0, false)),
            ciphertextAndTag: hex(chunk0),
          },
          {
            index: 1,
            isLast: true,
            plaintext: hex(input.chunk1),
            nonce: hex(chunkNonce(1)),
            aad: hex(AAD.chunk(input.versionId, 1, true)),
            ciphertextAndTag: hex(chunk1),
          },
        ],
      },
      dedupHash: {
        dedupKey: hex(sk.dedupKey),
        plaintext: hex(input.dedupPlaintext),
        hmacSha256: hex(dedupHash),
      },
      lockedFolder: {
        folderId: input.folderId,
        folderPassword: input.folderPassword,
        kdfSalt: hex(input.folderKdfSalt),
        folderKek: hex(folderKek),
        folderKey: hex(input.folderKey),
        wrapNonce: hex(input.folderKeyWrapNonce),
        wrapAad: hex(AAD.folderKeyWrap(input.folderId)),
        wrappedFolderKey: hex(wrappedFolderKey),
        folderSubkeys: {
          fileKeyWrapKey: hex(folderSubkeys.fileKeyWrapKey),
          metadataKey: hex(folderSubkeys.metadataKey),
          dedupKey: hex(folderSubkeys.dedupKey),
        },
        recoverySeal: {
          recoveryPublicKey: hex(recoveryPublic),
          ephemeralPrivateKey: hex(input.ephemeralPrivate),
          nonce: hex(input.folderKeySealNonce),
          aad: hex(AAD.folderKeySeal(input.folderId)),
          sealedFolderKey: hex(sealedFolderKey),
        },
      },
    },
  };
}

/** 32 bytes -> 52 Crockford Base32 chars + 4-char checksum, in groups of 4: XXXX-XXXX-... (14 groups). */
function formatRecoveryKey(key) {
  const body = base32(key); // 52 chars
  const checksum = base32(crypto.createHash('sha256').update(key).digest().subarray(0, 3)).slice(0, 4);
  return (body + checksum).match(/.{4}/g).join('-');
}

// ---- run --------------------------------------------------------------------

const json = JSON.stringify(build(), null, 2) + '\n';

if (process.argv.includes('--check')) {
  const current = fs.existsSync(outFile) ? fs.readFileSync(outFile, 'utf8').replace(/\r\n/g, '\n') : '';
  if (current !== json) {
    console.error('crypto-test-vectors.json is out of date or was edited by hand. Re-run without --check.');
    process.exit(1);
  }
  console.log('crypto-test-vectors.json matches the generator; all round-trip and tamper checks passed.');
} else {
  fs.writeFileSync(outFile, json);
  console.log(`Wrote ${path.relative(process.cwd(), outFile)}; all round-trip and tamper checks passed.`);
}
