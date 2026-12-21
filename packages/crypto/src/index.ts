// Secapper encryption format v1 — TypeScript implementation.
// Spec: docs/design/encryption-spec.md. Test vectors: docs/design/crypto-test-vectors.json.
//
// Uses only WebCrypto (AES-256-GCM, HKDF-SHA256, HMAC-SHA256, ECDH P-256) and hash-wasm for
// Argon2id, so it runs in browsers, WebView2, the Android WebView and Node 20+.
import { argon2id } from 'hash-wasm';

const subtle = globalThis.crypto.subtle;

// ---- Bytes ------------------------------------------------------------------

export type Bytes = Uint8Array;

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });

export const utf8 = (s: string): Bytes => enc.encode(s);
export const fromUtf8 = (b: Bytes): string => dec.decode(b);

export function concat(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function toHex(b: Bytes): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

export function fromHex(h: string): Bytes {
  if (h.length % 2 || /[^0-9a-f]/i.test(h)) throw new Error('Invalid hex');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function toBase64Url(b: Bytes): string {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(s: string): Bytes {
  if (/[^A-Za-z0-9_-]/.test(s)) throw new Error('Invalid base64url');
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export const randomBytes = (n: number): Bytes => globalThis.crypto.getRandomValues(new Uint8Array(n));

function equal(a: Bytes, b: Bytes): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

const u32be = (n: number): Bytes => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
};
const u64be = (n: number): Bytes => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
};

/** A UUID string to its 16 raw bytes. */
export function uuidBytes(uuid: string): Bytes {
  const h = uuid.replace(/-/g, '');
  if (h.length !== 32) throw new Error('Invalid UUID');
  return fromHex(h);
}

// WebCrypto wants ArrayBuffer-backed views.
const buf = (b: Bytes): ArrayBuffer => b.slice().buffer as ArrayBuffer;

// ---- Primitives (spec section 3) ---------------------------------------------

export interface KdfParams {
  algorithm: 'argon2id';
  version: 19;
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  /** base64url, 16 bytes */
  salt: string;
}

export const DEFAULT_KDF = { algorithm: 'argon2id', version: 19, memoryKiB: 65536, iterations: 3, parallelism: 1 } as const;

/** Argon2id of the NFC-normalised passphrase: 32 bytes. */
export async function deriveKek(passphrase: string, kdf: KdfParams): Promise<Bytes> {
  if (kdf.algorithm !== 'argon2id' || kdf.version !== 19) throw new Error('Unsupported KDF');
  return argon2id({
    password: utf8(passphrase.normalize('NFC')),
    salt: fromBase64Url(kdf.salt),
    parallelism: kdf.parallelism,
    iterations: kdf.iterations,
    memorySize: kdf.memoryKiB,
    hashLength: 32,
    outputType: 'binary',
  });
}

export async function hkdf(ikm: Bytes, info: string, salt: Bytes = new Uint8Array(0), length = 32): Promise<Bytes> {
  const key = await subtle.importKey('raw', buf(ikm), 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: buf(salt), info: buf(utf8(info)) }, key, length * 8);
  return new Uint8Array(bits);
}

export async function hmacSha256(key: Bytes, data: Bytes): Promise<Bytes> {
  const k = await subtle.importKey('raw', buf(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, buf(data)));
}

/** Thrown when ciphertext does not open: wrong key, wrong context or tampered data. */
export class DecryptError extends Error {
  constructor(message = 'Could not decrypt: wrong key or the data was changed.') {
    super(message);
    this.name = 'DecryptError';
  }
}

/** AES-256-GCM. Returns ciphertext ‖ tag (16 bytes). */
export async function gcmSeal(key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes): Promise<Bytes> {
  if (key.length !== 32 || nonce.length !== 12) throw new Error('Bad key or nonce length');
  const k = await subtle.importKey('raw', buf(key), 'AES-GCM', false, ['encrypt']);
  return new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: buf(nonce), additionalData: buf(aad), tagLength: 128 }, k, buf(plaintext)));
}

export async function gcmOpen(key: Bytes, nonce: Bytes, sealed: Bytes, aad: Bytes): Promise<Bytes> {
  if (key.length !== 32 || nonce.length !== 12 || sealed.length < 16) throw new DecryptError();
  const k = await subtle.importKey('raw', buf(key), 'AES-GCM', false, ['decrypt']);
  try {
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: buf(nonce), additionalData: buf(aad), tagLength: 128 }, k, buf(sealed)));
  } catch {
    throw new DecryptError();
  }
}

/** Envelope = nonce(12) ‖ ciphertext ‖ tag(16). A random nonce is used unless one is given (tests only). */
export async function envelopeSeal(key: Bytes, plaintext: Bytes, aad: Bytes, nonce: Bytes = randomBytes(12)): Promise<Bytes> {
  return concat(nonce, await gcmSeal(key, nonce, plaintext, aad));
}

export async function envelopeOpen(key: Bytes, envelope: Bytes, aad: Bytes): Promise<Bytes> {
  if (envelope.length < 28) throw new DecryptError();
  return gcmOpen(key, envelope.subarray(0, 12), envelope.subarray(12), aad);
}

// ---- Associated data (spec sections 4–6) -------------------------------------

export const AAD = {
  mkWrap: (userId: string) => concat(utf8('SCP1MKWP'), utf8(userId)),
  mkRecoveryWrap: (userId: string) => concat(utf8('SCP1MKRC'), utf8(userId)),
  recoveryPrivWrap: (userId: string) => concat(utf8('SCP1RPRV'), utf8(userId)),
  fileKey: (versionId: string) => concat(utf8('SCP1FKEY'), uuidBytes(versionId)),
  meta: (itemId: string) => concat(utf8('SCP1META'), uuidBytes(itemId)),
  chunk: (versionId: string, index: number, isLast: boolean) =>
    concat(utf8('SCP1CHNK'), uuidBytes(versionId), u32be(index), new Uint8Array([isLast ? 1 : 0])),
  folderKeyWrap: (folderId: string) => concat(utf8('SCP1LFKW'), uuidBytes(folderId)),
  folderKeySeal: (folderId: string) => concat(utf8('SCP1LFKS'), uuidBytes(folderId)),
};

// ---- Keys --------------------------------------------------------------------

export interface Subkeys {
  fileKeyWrapKey: Bytes;
  metadataKey: Bytes;
  dedupKey: Bytes;
}

/** Subkeys of the master key, or of a locked folder's key (spec 4.3, 6.1). */
export async function deriveSubkeys(rootKey: Bytes): Promise<Subkeys> {
  const [fileKeyWrapKey, metadataKey, dedupKey] = await Promise.all([
    hkdf(rootKey, 'secapper/v1/file-key-wrap'),
    hkdf(rootKey, 'secapper/v1/metadata'),
    hkdf(rootKey, 'secapper/v1/dedup'),
  ]);
  return { fileKeyWrapKey, metadataKey, dedupKey };
}

export const deriveRecoveryKek = (recoveryKey: Bytes) => hkdf(recoveryKey, 'secapper/v1/recovery-kek');

// ---- Recovery key display (spec 4.6) -----------------------------------------

const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

function base32(bytes: Bytes): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

async function recoveryChecksum(key: Bytes): Promise<string> {
  const digest = new Uint8Array(await subtle.digest('SHA-256', buf(key)));
  return base32(digest.subarray(0, 3)).slice(0, 4);
}

/** 32 bytes → 14 groups of 4 Crockford Base32 characters, the last group a checksum. */
export async function formatRecoveryKey(key: Bytes): Promise<string> {
  if (key.length !== 32) throw new Error('Recovery key must be 32 bytes');
  return ((base32(key) + (await recoveryChecksum(key))).match(/.{4}/g) as string[]).join('-');
}

/** Reads a typed recovery key. Accepts lower case, spaces, and the look-alikes O→0, I/L→1. */
export async function parseRecoveryKey(text: string): Promise<Bytes> {
  const clean = text
    .toUpperCase()
    .replace(/[\s-]/g, '')
    .replace(/O/g, '0')
    .replace(/[IL]/g, '1');
  if (clean.length !== 56 || [...clean].some((c) => !B32.includes(c))) {
    throw new Error('A recovery key has 56 letters and digits.');
  }
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const c of clean.slice(0, 52)) {
    value = ((value << 5) | B32.indexOf(c)) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const key = new Uint8Array(out.slice(0, 32));
  if ((await recoveryChecksum(key)) !== clean.slice(52)) throw new Error('This recovery key has a typo.');
  return key;
}

// ---- Account key bundle (spec 4.4, 4.5) ---------------------------------------

export interface KeyBundle {
  formatVersion: 1;
  kdf: KdfParams;
  wrappedMasterKey: string;
  wrappedMasterKeyRecovery: string;
  recoveryPublicKey: string;
  wrappedRecoveryPrivateKey: string;
}

export interface NewVault {
  bundle: KeyBundle;
  masterKey: Bytes;
  /** Shown once to the user to print or write down. */
  recoveryKeyText: string;
}

async function generateP256(): Promise<{ privateRaw: Bytes; publicRaw: Bytes }> {
  const pair = (await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])) as CryptoKeyPair;
  const jwk = await subtle.exportKey('jwk', pair.privateKey);
  return { privateRaw: fromBase64Url(jwk.d!), publicRaw: new Uint8Array(await subtle.exportKey('raw', pair.publicKey)) };
}

/** Vault setup: new master key, recovery key and recovery key pair. Nothing secret leaves the device. */
export async function createVault(userId: string, passphrase: string, kdf = DEFAULT_KDF): Promise<NewVault> {
  const masterKey = randomBytes(32);
  const recoveryKey = randomBytes(32);
  const params: KdfParams = { ...kdf, salt: toBase64Url(randomBytes(16)) };
  const kek = await deriveKek(passphrase, params);
  const recoveryKek = await deriveRecoveryKek(recoveryKey);
  const rec = await generateP256();
  const bundle: KeyBundle = {
    formatVersion: 1,
    kdf: params,
    wrappedMasterKey: toBase64Url(await envelopeSeal(kek, masterKey, AAD.mkWrap(userId))),
    wrappedMasterKeyRecovery: toBase64Url(await envelopeSeal(recoveryKek, masterKey, AAD.mkRecoveryWrap(userId))),
    recoveryPublicKey: toBase64Url(rec.publicRaw),
    wrappedRecoveryPrivateKey: toBase64Url(await envelopeSeal(recoveryKek, rec.privateRaw, AAD.recoveryPrivWrap(userId))),
  };
  return { bundle, masterKey, recoveryKeyText: await formatRecoveryKey(recoveryKey) };
}

/** Opens the vault with the passphrase. Throws DecryptError for a wrong passphrase. */
export async function unlockWithPassphrase(userId: string, bundle: KeyBundle, passphrase: string): Promise<Bytes> {
  const kek = await deriveKek(passphrase, bundle.kdf);
  return envelopeOpen(kek, fromBase64Url(bundle.wrappedMasterKey), AAD.mkWrap(userId));
}

/** Opens the vault with the recovery key. Throws DecryptError for a wrong key. */
export async function unlockWithRecoveryKey(userId: string, bundle: KeyBundle, recoveryKeyText: string): Promise<Bytes> {
  const recoveryKek = await deriveRecoveryKek(await parseRecoveryKey(recoveryKeyText));
  return envelopeOpen(recoveryKek, fromBase64Url(bundle.wrappedMasterKeyRecovery), AAD.mkRecoveryWrap(userId));
}

/** New passphrase wrapping for `PUT /v1/account/keys/passphrase` (change or after recovery). */
export async function rewrapMasterKey(userId: string, masterKey: Bytes, newPassphrase: string, kdf = DEFAULT_KDF) {
  const params: KdfParams = { ...kdf, salt: toBase64Url(randomBytes(16)) };
  const kek = await deriveKek(newPassphrase, params);
  return { kdf: params, wrappedMasterKey: toBase64Url(await envelopeSeal(kek, masterKey, AAD.mkWrap(userId))) };
}

// ---- Names, file keys, chunks (spec 5) ------------------------------------------

export const encryptName = async (metadataKey: Bytes, itemId: string, name: string) =>
  toBase64Url(await envelopeSeal(metadataKey, utf8(name.normalize('NFC')), AAD.meta(itemId)));

export const decryptName = async (metadataKey: Bytes, itemId: string, encName: string) =>
  fromUtf8(await envelopeOpen(metadataKey, fromBase64Url(encName), AAD.meta(itemId)));

export const wrapFileKey = async (fileKeyWrapKey: Bytes, versionId: string, fileKey: Bytes) =>
  toBase64Url(await envelopeSeal(fileKeyWrapKey, fileKey, AAD.fileKey(versionId)));

export const unwrapFileKey = async (fileKeyWrapKey: Bytes, versionId: string, wrapped: string) =>
  envelopeOpen(fileKeyWrapKey, fromBase64Url(wrapped), AAD.fileKey(versionId));

export const CHUNK_SIZE = 4 * 1024 * 1024;
export const chunkCountFor = (size: number) => Math.max(1, Math.ceil(size / CHUNK_SIZE));
const chunkNonce = (index: number) => concat(new Uint8Array(4), u64be(index));

export const encryptChunk = (fileKey: Bytes, versionId: string, index: number, isLast: boolean, plaintext: Bytes) =>
  gcmSeal(fileKey, chunkNonce(index), plaintext, AAD.chunk(versionId, index, isLast));

export const decryptChunk = (fileKey: Bytes, versionId: string, index: number, isLast: boolean, sealed: Bytes) =>
  gcmOpen(fileKey, chunkNonce(index), sealed, AAD.chunk(versionId, index, isLast));

export const dedupHash = async (dedupKey: Bytes, plaintext: Bytes) => toBase64Url(await hmacSha256(dedupKey, plaintext));

/** Encrypts a whole file held in memory. Returns the stored chunks in order. */
export async function encryptFile(fileKey: Bytes, versionId: string, data: Bytes): Promise<Bytes[]> {
  const count = chunkCountFor(data.length);
  const out: Bytes[] = [];
  for (let i = 0; i < count; i++) {
    out.push(await encryptChunk(fileKey, versionId, i, i === count - 1, data.subarray(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE)));
  }
  return out;
}

/** Decrypts stored chunks back into the file. Refuses missing, extra or reordered chunks. */
export async function decryptFile(fileKey: Bytes, chunksVersionId: string, chunks: Bytes[], expectedSize: number): Promise<Bytes> {
  if (chunks.length !== chunkCountFor(expectedSize)) throw new DecryptError('The file is incomplete.');
  const parts: Bytes[] = [];
  for (let i = 0; i < chunks.length; i++) {
    parts.push(await decryptChunk(fileKey, chunksVersionId, i, i === chunks.length - 1, chunks[i]!));
  }
  const data = concat(...parts);
  if (data.length !== expectedSize) throw new DecryptError('The file size does not match.');
  return data;
}

// ---- Sealing to the recovery key (spec 6.2) ------------------------------------

async function importPrivate(privateRaw: Bytes, publicRaw: Bytes): Promise<CryptoKey> {
  return subtle.importKey(
    'jwk',
    {
      kty: 'EC',
      crv: 'P-256',
      d: toBase64Url(privateRaw),
      x: toBase64Url(publicRaw.subarray(1, 33)),
      y: toBase64Url(publicRaw.subarray(33, 65)),
      ext: true,
    },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
}

const importPublic = (publicRaw: Bytes) =>
  subtle.importKey('raw', buf(publicRaw), { name: 'ECDH', namedCurve: 'P-256' }, false, []);

async function eciesKey(privateKey: CryptoKey, peerPublicRaw: Bytes, ephPublic: Bytes, recipientPublic: Bytes) {
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: await importPublic(peerPublicRaw) }, privateKey, 256));
  return hkdf(shared, 'secapper/v1/ecies', concat(ephPublic, recipientPublic));
}

/**
 * ECIES over P-256: ephemeralPublic(65) ‖ envelope. `ephemeral` and `nonce` are for test vectors only.
 */
export async function sealToPublicKey(
  recipientPublic: Bytes,
  plaintext: Bytes,
  aad: Bytes,
  ephemeral?: { privateRaw: Bytes; publicRaw: Bytes },
  nonce?: Bytes,
): Promise<Bytes> {
  const eph = ephemeral ?? (await generateP256());
  const key = await eciesKey(await importPrivate(eph.privateRaw, eph.publicRaw), recipientPublic, eph.publicRaw, recipientPublic);
  return concat(eph.publicRaw, await envelopeSeal(key, plaintext, aad, nonce));
}

export async function openSealed(recipientPrivate: Bytes, recipientPublic: Bytes, sealed: Bytes, aad: Bytes): Promise<Bytes> {
  if (sealed.length < 65 + 28) throw new DecryptError();
  const ephPublic = sealed.subarray(0, 65);
  let key: Bytes;
  try {
    key = await eciesKey(await importPrivate(recipientPrivate, recipientPublic), ephPublic, ephPublic, recipientPublic);
  } catch {
    throw new DecryptError();
  }
  return envelopeOpen(key, sealed.subarray(65), aad);
}

// ---- Locked folders (spec 6) ----------------------------------------------------

export interface FolderLock {
  kdf: KdfParams;
  wrappedFolderKey: string;
  sealedFolderKey: string;
}

const lockKdf = (): KdfParams => ({ ...DEFAULT_KDF, salt: toBase64Url(randomBytes(16)) });

/** A new folder key, wrapped with the folder password and sealed to the recovery public key. */
export async function createFolderLock(folderId: string, password: string, recoveryPublicKey: string): Promise<{ lock: FolderLock; folderKey: Bytes }> {
  const folderKey = randomBytes(32);
  const sealed = await sealToPublicKey(fromBase64Url(recoveryPublicKey), folderKey, AAD.folderKeySeal(folderId));
  const lock = await relockFolder(folderId, folderKey, password, toBase64Url(sealed));
  return { lock, folderKey };
}

/** The same folder key under a new password; the recovery copy stays as it is. */
export async function relockFolder(folderId: string, folderKey: Bytes, password: string, sealedFolderKey: string): Promise<FolderLock> {
  const kdf = lockKdf();
  const kek = await deriveKek(password, kdf);
  return {
    kdf,
    wrappedFolderKey: toBase64Url(await envelopeSeal(kek, folderKey, AAD.folderKeyWrap(folderId))),
    sealedFolderKey,
  };
}

/** Opens a locked folder with its password. Throws DecryptError for a wrong password. */
export async function openFolderLock(folderId: string, lock: FolderLock, password: string): Promise<Bytes> {
  const kek = await deriveKek(password, lock.kdf);
  return envelopeOpen(kek, fromBase64Url(lock.wrappedFolderKey), AAD.folderKeyWrap(folderId));
}

/** The recovery key pair, opened with the recovery key (spec 4.4). */
export async function openRecoveryKeyPair(userId: string, bundle: KeyBundle, recoveryKeyText: string) {
  const rk = await parseRecoveryKey(recoveryKeyText);
  const rkek = await deriveRecoveryKek(rk);
  const privateRaw = await envelopeOpen(rkek, fromBase64Url(bundle.wrappedRecoveryPrivateKey), AAD.recoveryPrivWrap(userId));
  return { privateRaw, publicRaw: fromBase64Url(bundle.recoveryPublicKey) };
}

/** Opens a locked folder with the recovery key pair (forgotten folder password, FR-LCK-05). */
export async function openFolderWithRecovery(folderId: string, lock: FolderLock, pair: { privateRaw: Bytes; publicRaw: Bytes }): Promise<Bytes> {
  return openSealed(pair.privateRaw, pair.publicRaw, fromBase64Url(lock.sealedFolderKey), AAD.folderKeySeal(folderId));
}

/**
 * A new recovery key for an open vault (FR-VLT-07): a new key and key pair, the master key
 * wrapped again, and every locked folder key sealed to the new public key.
 */
export async function replaceRecoveryKey(userId: string, masterKey: Bytes, folderKeys: { itemId: string; folderKey: Bytes }[]) {
  const recoveryKey = randomBytes(32);
  const rkek = await deriveRecoveryKek(recoveryKey);
  const pair = await generateP256();
  const sealedFolderKeys = [];
  for (const f of folderKeys) {
    sealedFolderKeys.push({ itemId: f.itemId, sealedFolderKey: toBase64Url(await sealToPublicKey(pair.publicRaw, f.folderKey, AAD.folderKeySeal(f.itemId))) });
  }
  return {
    request: {
      wrappedMasterKeyRecovery: toBase64Url(await envelopeSeal(rkek, masterKey, AAD.mkRecoveryWrap(userId))),
      recoveryPublicKey: toBase64Url(pair.publicRaw),
      wrappedRecoveryPrivateKey: toBase64Url(await envelopeSeal(rkek, pair.privateRaw, AAD.recoveryPrivWrap(userId))),
      sealedFolderKeys,
    },
    recoveryKeyText: await formatRecoveryKey(recoveryKey),
  };
}
