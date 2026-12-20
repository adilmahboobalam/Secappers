// Checks this library against the shared test vectors (docs/design/crypto-test-vectors.json),
// which the C# desktop library must match too.
import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import fs from 'node:fs';
import { describe, test } from 'node:test';
import {
  AAD,
  DecryptError,
  createVault,
  decryptChunk,
  decryptFile,
  decryptName,
  dedupHash,
  deriveKek,
  deriveRecoveryKek,
  deriveSubkeys,
  encryptChunk,
  encryptFile,
  encryptName,
  envelopeOpen,
  envelopeSeal,
  formatRecoveryKey,
  fromBase64Url,
  fromHex,
  openSealed,
  parseRecoveryKey,
  rewrapMasterKey,
  sealToPublicKey,
  toBase64Url,
  toHex,
  unlockWithPassphrase,
  unlockWithRecoveryKey,
  unwrapFileKey,
  utf8,
  wrapFileKey,
  CHUNK_SIZE,
} from '../src/index.js';

const V = JSON.parse(fs.readFileSync(new URL('../../../docs/design/crypto-test-vectors.json', import.meta.url), 'utf8'));
const v = V.vectors;
const kdf = (saltHex: string) => ({ ...V.kdf, version: 19 as const, salt: toBase64Url(fromHex(saltHex)) });

describe('test vectors', () => {
  test('passphrase → KEK (Argon2id)', async () => {
    const kek = await deriveKek(v.passphraseKek.passphrase, kdf(v.passphraseKek.salt));
    assert.equal(toHex(kek), v.passphraseKek.kek);
  });

  test('master key wrap', async () => {
    const m = v.masterKeyWrap;
    const sealed = await envelopeSeal(fromHex(v.passphraseKek.kek), fromHex(m.masterKey), AAD.mkWrap(m.userId), fromHex(m.nonce));
    assert.equal(toHex(AAD.mkWrap(m.userId)), m.aad);
    assert.equal(toHex(sealed), m.wrappedMasterKey);
  });

  test('recovery key, its display form and the recovery wrappings', async () => {
    const r = v.recoveryKey;
    const userId = v.masterKeyWrap.userId;
    assert.equal(await formatRecoveryKey(fromHex(r.recoveryKey)), r.displayed);
    assert.equal(toHex(await parseRecoveryKey(r.displayed)), r.recoveryKey);
    const rk = await deriveRecoveryKek(fromHex(r.recoveryKey));
    assert.equal(toHex(rk), r.recoveryKek);
    assert.equal(toHex(await envelopeSeal(rk, fromHex(v.masterKeyWrap.masterKey), AAD.mkRecoveryWrap(userId), fromHex(r.masterKeyWrapNonce))), r.wrappedMasterKeyRecovery);
    assert.equal(toHex(await envelopeSeal(rk, fromHex(r.recoveryPrivateKey), AAD.recoveryPrivWrap(userId), fromHex(r.privateKeyWrapNonce))), r.wrappedRecoveryPrivateKey);
  });

  test('subkeys', async () => {
    const s = await deriveSubkeys(fromHex(v.subkeys.masterKey));
    assert.equal(toHex(s.fileKeyWrapKey), v.subkeys.fileKeyWrapKey);
    assert.equal(toHex(s.metadataKey), v.subkeys.metadataKey);
    assert.equal(toHex(s.dedupKey), v.subkeys.dedupKey);
  });

  test('encrypted name', async () => {
    const m = v.metadata;
    const sealed = await envelopeSeal(fromHex(v.subkeys.metadataKey), utf8(m.plaintext), AAD.meta(m.itemId), fromHex(m.nonce));
    assert.equal(toHex(sealed), m.encryptedName);
    assert.equal(await decryptName(fromHex(v.subkeys.metadataKey), m.itemId, m.encryptedNameBase64url), m.plaintext);
  });

  test('file key wrap', async () => {
    const f = v.fileKeyWrap;
    const sealed = await envelopeSeal(fromHex(v.subkeys.fileKeyWrapKey), fromHex(f.fileKey), AAD.fileKey(f.versionId), fromHex(f.nonce));
    assert.equal(toHex(sealed), f.wrappedFileKey);
    const back = await unwrapFileKey(fromHex(v.subkeys.fileKeyWrapKey), f.versionId, toBase64Url(sealed));
    assert.equal(toHex(back), f.fileKey);
  });

  test('chunks', async () => {
    const c = v.chunks;
    for (const item of c.items) {
      const sealed = await encryptChunk(fromHex(c.fileKey), c.versionId, item.index, item.isLast, fromHex(item.plaintext));
      assert.equal(toHex(AAD.chunk(c.versionId, item.index, item.isLast)), item.aad);
      assert.equal(toHex(sealed), item.ciphertextAndTag);
      const back = await decryptChunk(fromHex(c.fileKey), c.versionId, item.index, item.isLast, sealed);
      assert.equal(toHex(back), item.plaintext);
    }
  });

  test('dedup hash', async () => {
    assert.equal(toHex(fromBase64Url(await dedupHash(fromHex(v.dedupHash.dedupKey), fromHex(v.dedupHash.plaintext)))), v.dedupHash.hmacSha256);
  });

  test('locked folder key and its recovery seal', async () => {
    const l = v.lockedFolder;
    const folderKek = await deriveKek(l.folderPassword, kdf(l.kdfSalt));
    assert.equal(toHex(folderKek), l.folderKek);
    assert.equal(toHex(await envelopeSeal(folderKek, fromHex(l.folderKey), AAD.folderKeyWrap(l.folderId), fromHex(l.wrapNonce))), l.wrappedFolderKey);
    const fs2 = await deriveSubkeys(fromHex(l.folderKey));
    assert.equal(toHex(fs2.metadataKey), l.folderSubkeys.metadataKey);

    const ephPrivate = fromHex(l.recoverySeal.ephemeralPrivateKey);
    const ecdh = nodeCrypto.createECDH('prime256v1');
    ecdh.setPrivateKey(ephPrivate);
    const sealed = await sealToPublicKey(
      fromHex(l.recoverySeal.recoveryPublicKey),
      fromHex(l.folderKey),
      AAD.folderKeySeal(l.folderId),
      { privateRaw: ephPrivate, publicRaw: new Uint8Array(ecdh.getPublicKey()) },
      fromHex(l.recoverySeal.nonce),
    );
    assert.equal(toHex(sealed), l.recoverySeal.sealedFolderKey);
    const opened = await openSealed(fromHex(v.recoveryKey.recoveryPrivateKey), fromHex(v.recoveryKey.recoveryPublicKey), sealed, AAD.folderKeySeal(l.folderId));
    assert.equal(toHex(opened), l.folderKey);
  });
});

describe('tampering is detected', () => {
  test('moved, truncated and wrong-context data does not open', async () => {
    const c = v.chunks;
    const key = fromHex(c.fileKey);
    const last = fromHex(c.items[1].ciphertextAndTag);
    await assert.rejects(decryptChunk(key, c.versionId, 0, true, last), DecryptError);
    await assert.rejects(decryptChunk(key, c.versionId, 1, false, last), DecryptError);
    await assert.rejects(decryptName(fromHex(v.subkeys.metadataKey), c.versionId, v.metadata.encryptedNameBase64url), DecryptError);
    const flipped = fromHex(c.items[0].ciphertextAndTag);
    flipped[0]! ^= 1;
    await assert.rejects(decryptChunk(key, c.versionId, 0, false, flipped), DecryptError);
  });

  test('a recovery key with a typo is refused', async () => {
    const shown: string = v.recoveryKey.displayed;
    const typo = (shown[0] === 'A' ? 'B' : 'A') + shown.slice(1);
    await assert.rejects(parseRecoveryKey(typo), /typo/);
    // Lower case, spaces and look-alike letters are accepted.
    assert.equal(toHex(await parseRecoveryKey(shown.toLowerCase().replace(/-/g, ' '))), v.recoveryKey.recoveryKey);
  });
});

describe('vault flows', () => {
  const userId = 'user-flow-test';
  const fast = { algorithm: 'argon2id', version: 19, memoryKiB: 65536, iterations: 3, parallelism: 1 } as const;

  test('create, unlock with passphrase, unlock with recovery key, change passphrase', async () => {
    const vault = await createVault(userId, 'my long passphrase', fast);
    assert.equal(vault.recoveryKeyText.split('-').length, 14);
    assert.equal(fromBase64Url(vault.bundle.wrappedMasterKey).length, 60);
    assert.equal(fromBase64Url(vault.bundle.recoveryPublicKey).length, 65);

    assert.deepEqual(await unlockWithPassphrase(userId, vault.bundle, 'my long passphrase'), vault.masterKey);
    await assert.rejects(unlockWithPassphrase(userId, vault.bundle, 'wrong passphrase'), DecryptError);
    await assert.rejects(unlockWithPassphrase('another-user', vault.bundle, 'my long passphrase'), DecryptError);
    assert.deepEqual(await unlockWithRecoveryKey(userId, vault.bundle, vault.recoveryKeyText), vault.masterKey);

    const next = await rewrapMasterKey(userId, vault.masterKey, 'a new passphrase', fast);
    const bundle2 = { ...vault.bundle, ...next };
    assert.deepEqual(await unlockWithPassphrase(userId, bundle2, 'a new passphrase'), vault.masterKey);
  });

  test('a file round-trips through names, file keys and chunks', async () => {
    const sk = await deriveSubkeys(nodeCrypto.randomBytes(32));
    const itemId = nodeCrypto.randomUUID();
    const versionId = nodeCrypto.randomUUID();
    const name = await encryptName(sk.metadataKey, itemId, 'Résumé.docx');
    assert.equal(await decryptName(sk.metadataKey, itemId, name), 'Résumé.docx');

    const fileKey = new Uint8Array(nodeCrypto.randomBytes(32));
    const wrapped = await wrapFileKey(sk.fileKeyWrapKey, versionId, fileKey);
    assert.deepEqual(await unwrapFileKey(sk.fileKeyWrapKey, versionId, wrapped), fileKey);

    const data = new Uint8Array(nodeCrypto.randomBytes(CHUNK_SIZE + 123));
    const chunks = await encryptFile(fileKey, versionId, data);
    assert.equal(chunks.length, 2);
    assert.equal(chunks[1]!.length, 123 + 16);
    assert.deepEqual(await decryptFile(fileKey, versionId, chunks, data.length), data);
    await assert.rejects(decryptFile(fileKey, versionId, chunks.slice(0, 1), data.length), DecryptError);

    const empty = await encryptFile(fileKey, versionId, new Uint8Array(0));
    assert.equal(empty.length, 1);
    assert.equal((await decryptFile(fileKey, versionId, empty, 0)).length, 0);
  });

  test('envelope round trip with a random nonce', async () => {
    const key = new Uint8Array(nodeCrypto.randomBytes(32));
    const a = await envelopeSeal(key, utf8('x'), utf8('aad'));
    const b = await envelopeSeal(key, utf8('x'), utf8('aad'));
    assert.notEqual(toHex(a), toHex(b));
    assert.equal(toHex(await envelopeOpen(key, a, utf8('aad'))), '78');
  });
});
