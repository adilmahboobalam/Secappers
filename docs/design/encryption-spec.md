# Secapper Encryption Format — Version 1

Status: draft for Phase 1 review. Covers requirements R2, R3, R5 and R12 of the proposal
(see `docs/srs/SRS.md`, section 3.2.2).

This document is the single definition of how Secapper encrypts data. The desktop app (C#) and the
mobile app (TypeScript) implement it separately, and both must reproduce the test vectors in
[`crypto-test-vectors.json`](crypto-test-vectors.json) byte for byte. The vectors come from
[`tools/crypto-vectors/generate.mjs`](../../tools/crypto-vectors/generate.mjs). Run it with
`--check` in CI so the file can never drift from the generator.

---

## 1. Goals

1. **End-to-end encryption.** The server, Azure, MongoDB, Firebase and anyone who reads their data
   only ever see ciphertext, wrapped keys and sizes. File contents and file and folder names are
   never readable outside the user's devices.
2. **One account, many devices.** A user can open the vault on a new device with their vault
   passphrase alone.
3. **Recovery without a back door.** A printed recovery key can restore access. Nobody else,
   including the Secapper team, can.
4. **Locked folders that stay locked everywhere.** Unlocking the vault does not open a locked
   folder; that needs the folder's own password on every device.
5. **Tamper evidence.** Any change, reorder, truncation or swap of stored ciphertext is detected.

### Not goals (stated as limits in the report)

- Hiding file **sizes**, item counts, folder structure (which item is inside which) and access
  times from the server.
- Protecting data on a device that is already compromised while the vault is open.
- Recovering data when the user has lost **both** the vault passphrase and the recovery key.

---

## 2. Notation

| Notation | Meaning |
|---|---|
| `a ‖ b` | Byte concatenation |
| `UTF8(s)` | UTF-8 bytes of string `s` (no terminator) |
| `UUID(u)` | The 16 raw bytes of UUID `u` (hex digits in order, dashes removed) |
| `u32be(n)`, `u64be(n)` | Unsigned big-endian integers, 4 and 8 bytes |
| `random(n)` | `n` bytes from the platform CSPRNG |
| `HKDF(ikm, info)` | HKDF-SHA256 (RFC 5869), empty salt, 32-byte output |
| `Seal(k, n, p, aad)` | AES-256-GCM, 12-byte nonce `n`, returns `ciphertext ‖ tag(16)` |
| `Envelope(k, p, aad)` | `n = random(12)`; returns `n ‖ Seal(k, n, p, aad)` (length = 28 + len(p)) |

All binary values sent to the API are **base64url without padding**.

---

## 3. Primitives

| Purpose | Algorithm | Parameters |
|---|---|---|
| Passphrase → key | Argon2id (RFC 9106), version 0x13 | memory 64 MiB (65536 KiB), 3 passes, parallelism 1, 32-byte output, 16-byte random salt |
| Key derivation from a key | HKDF-SHA256 | empty salt, ASCII `info` labels below |
| Encryption | AES-256-GCM | 12-byte nonce, 16-byte tag |
| Content hash for duplicates | HMAC-SHA256 | keyed with the user's dedup key |
| Public-key sealing (recovery) | ECDH P-256 + HKDF-SHA256 + AES-256-GCM | uncompressed 65-byte points |

Passphrases are normalised to Unicode **NFC** before UTF-8 encoding, so the same passphrase typed on
Windows and Android gives the same key.

Why these:

- **Argon2id** is the current recommendation for passwords (memory-hard). Node's built-in
  implementation matches the RFC 9106 test vector. Desktop: `Konscious.Security.Cryptography.Argon2`;
  mobile: `hash-wasm`. Both are checked against the vectors.
- **AES-256-GCM, HKDF, HMAC, ECDH P-256** are in WebCrypto (Android WebView) and in .NET 8
  without extra libraries. P-256 is used instead of X25519 because .NET 8 on Windows has no
  built-in X25519.
- The KDF parameters are stored with each wrapped key (section 4.4), so they can be raised later
  without breaking existing vaults.

---

## 4. Account keys

### 4.1 Keys

| Key | Size | Created | Stored where |
|---|---|---|---|
| Master key `MK` | 32 bytes | `random(32)` at vault setup | Never stored in plain form off a device |
| Passphrase key `KEK` | 32 bytes | `Argon2id(passphrase, kdfSalt)` | Never stored |
| Recovery key `RK` | 32 bytes | `random(32)` at vault setup | Shown once to the user; never stored |
| Recovery key-encryption key `RKEK` | 32 bytes | `HKDF(RK, "secapper/v1/recovery-kek")` | Never stored |
| Recovery key pair `(rPriv, rPub)` | P-256 | Random at vault setup | `rPub` in plain form on the server; `rPriv` wrapped |

### 4.2 Wrapping

```
wrappedMasterKey          = Envelope(KEK,  MK,    "SCP1MKWP" ‖ UTF8(userId))
wrappedMasterKeyRecovery  = Envelope(RKEK, MK,    "SCP1MKRC" ‖ UTF8(userId))
wrappedRecoveryPrivateKey = Envelope(RKEK, rPriv, "SCP1RPRV" ‖ UTF8(userId))
```

`userId` is the Firebase UID. Binding it into the AAD stops a wrapped key from one account being
accepted for another. `rPriv` is the 32-byte private scalar.

### 4.3 Subkeys

Each purpose gets its own key, derived from `MK`:

```
fileKeyWrapKey = HKDF(MK, "secapper/v1/file-key-wrap")
metadataKey    = HKDF(MK, "secapper/v1/metadata")
dedupKey       = HKDF(MK, "secapper/v1/dedup")
```

### 4.4 Key bundle (what the server stores)

```json
{
  "formatVersion": 1,
  "kdf": { "algorithm": "argon2id", "version": 19, "memoryKiB": 65536, "iterations": 3, "parallelism": 1, "salt": "<b64url 16>" },
  "wrappedMasterKey": "<b64url 60>",
  "wrappedMasterKeyRecovery": "<b64url 60>",
  "recoveryPublicKey": "<b64url 65>",
  "wrappedRecoveryPrivateKey": "<b64url 60>"
}
```

### 4.5 Operations

| Operation | Steps |
|---|---|
| **Set up vault** (first device) | Generate `MK`, `RK`, `(rPriv, rPub)`, salt. Build the bundle. Show `RK` (section 4.6), make the user type back 2 random groups, then upload the bundle. |
| **Open vault on a new device** | Download the bundle. `KEK = Argon2id(passphrase, salt)`. Open `wrappedMasterKey`; a GCM failure means a wrong passphrase. Store `MK` in the device key store (section 9). |
| **Change passphrase** | New salt, new `KEK`, re-wrap `MK`. Upload only `kdf` and `wrappedMasterKey`. Files are untouched. |
| **Recover with recovery key** | Parse and checksum `RK`. Open `wrappedMasterKeyRecovery`. The user must set a new passphrase, which re-wraps `MK`. |
| **Replace recovery key** | Needs an open vault. New `RK`, new key pair, re-wrap `MK` and `rPriv`, re-seal every locked folder key (section 6.3). |

### 4.6 Recovery key display

`RK` is shown as Crockford Base32: 52 characters for the key plus a 4-character checksum (the first
3 bytes of `SHA-256(RK)`, encoded and cut to 4), in 14 groups of 4 separated by `-`. Input ignores
case and dashes and reads `O` as `0` and `I`/`L` as `1`. A bad checksum is reported before any
decryption is tried. Example from the vectors:

```
810M-4GT4-8N34-EJ29-995M-RKAE-9X85-2MJK-AHAN-CNTR-B5D5-PQ2X-BSFG-S8N4
```

---

## 5. Files

### 5.1 Items and versions

An **item** is a file or folder, with an `itemId` (UUID v4). A file has one or more immutable
**versions**, each with a `versionId` (UUID v4). Every new version gets a new file key, so a key is
never used for two different plaintexts.

### 5.2 Names

```
encryptedName = Envelope(metadataKey, UTF8(name), "SCP1META" ‖ UUID(itemId))
```

Binding `itemId` stops the server from swapping names between items. A rename creates a new
envelope. Names are limited to 255 UTF-8 bytes.

### 5.3 File key

```
FK             = random(32)                         # per version
wrappedFileKey = Envelope(fileKeyWrapKey, FK, "SCP1FKEY" ‖ UUID(versionId))
```

### 5.4 Content chunks

The plaintext is split into chunks of **4 MiB** (4,194,304 bytes). Only the last chunk may be
shorter. An empty file is one empty chunk.

```
nonce_i = 0x00000000 ‖ u64be(i)
aad_i   = "SCP1CHNK" ‖ UUID(versionId) ‖ u32be(i) ‖ isLast_i     # isLast_i is one byte, 0x00 or 0x01
blob_i  = Seal(FK, nonce_i, chunk_i, aad_i)                       # len(chunk_i) + 16 bytes
```

- A counter nonce is safe because `FK` encrypts only this version.
- `i` in the AAD stops chunks from being reordered.
- `isLast` stops truncation: dropping the last chunk leaves a chunk whose tag says "not last", so
  the client reports the file as incomplete. The client also checks that it read exactly
  `chunkCount` chunks.
- `versionId` in the AAD stops chunks from being moved between versions.

Blobs are stored in Azure at `{userId}/{versionId}/{i, 6 digits}`, for example
`uid123/0a1b…/000000`.

**Version restore.** Restoring an old version creates a new version that reuses the old version's
chunks and file key, so nothing is uploaded again. The client wraps the same `FK` with the new
version's ID (5.3). The chunks keep the old version's ID in their AAD, and the server returns
that ID as `chunksVersionId` with the download links.

### 5.5 Duplicate detection

```
dedupHash = HMAC-SHA256(dedupKey, whole plaintext)
```

The server can group a user's files with the same `dedupHash` (storage insights, R11) without
learning anything about their contents. Different users have different `dedupKey`s, so hashes
cannot be compared across accounts.

### 5.6 Integrity of the file list

GCM protects each value, but the server could still hide an item or serve an old version. Clients
reduce this risk by keeping the last change-feed sequence number they saw and refusing a feed that
goes backwards. Full protection (a signed tree) is out of scope for version 1 and is listed in the
report as a limit.

---

## 6. Locked folders

A locked folder needs its own password even when the vault is open (R5, R7).

### 6.1 Keys

```
LFK              = random(32)                                    # the folder key
folderKEK        = Argon2id(folderPassword, folderSalt)          # folderSalt = random(16)
wrappedFolderKey = Envelope(folderKEK, LFK, "SCP1LFKW" ‖ UUID(folderId))
sealedFolderKey  = ECIES(rPub, LFK, "SCP1LFKS" ‖ UUID(folderId))   # section 6.2
```

Inside a locked folder, every item uses keys derived from `LFK` instead of `MK`:

```
fileKeyWrapKey = HKDF(LFK, "secapper/v1/file-key-wrap")
metadataKey    = HKDF(LFK, "secapper/v1/metadata")
dedupKey       = HKDF(LFK, "secapper/v1/dedup")
```

So the vault master key alone cannot read the names or contents of a locked folder. Locks are not
nested: the server refuses to lock a folder that is inside a locked folder or that contains one
(`409 conflict`), and it refuses to move an item into or out of a locked folder
(`409 lock_boundary`).

### 6.2 Sealing to the recovery key (ECIES)

The recovery key must be able to open locked folders, but the user does not type it when locking a
folder. The folder key is therefore sealed to the recovery **public** key:

```
(ePriv, ePub) = new P-256 key pair
shared        = ECDH(ePriv, rPub)                                    # 32-byte x coordinate
k             = HKDF-SHA256(ikm = shared, salt = ePub ‖ rPub, info = "secapper/v1/ecies")
sealed        = ePub(65) ‖ n(12) ‖ Seal(k, n, LFK, aad)              # 125 bytes for a 32-byte key
```

Opening: recover `rPriv` with `RK` (section 4.2), compute `ECDH(rPriv, ePub)`, then the same steps.

### 6.3 Operations

| Operation | Steps |
|---|---|
| **Lock a folder** | Create `LFK`, wrap and seal it. Re-encrypt each child's name with the folder's `metadataKey` and re-wrap each version's `FK` with the folder's `fileKeyWrapKey`. Contents are not re-encrypted (the `FK`s don't change). Upload everything in one request; the server applies it atomically. |
| **Open a locked folder** | Ask for the folder password, open `wrappedFolderKey`, keep `LFK` in memory only. It is wiped when the folder is closed, the app is locked, or after the auto-lock timeout. |
| **Remove a lock** | Re-wrap the children back to the vault keys, then delete the lock envelope. |
| **Forgotten folder password** | Use the recovery key to open `sealedFolderKey`, then set a new folder password. |

The local Windows folder lock (NTFS permissions) stays as it is for local folders. Cloud locked
folders add encryption that holds on every device.

---

## 7. Sizes

| Value | Bytes |
|---|---|
| Envelope of a 32-byte key | 60 |
| Encrypted name | 28 + name length |
| Chunk blob | plaintext length + 16 |
| Sealed folder key | 125 |
| Storage overhead for a 1 GiB file | 256 chunks × 16 = 4 KiB |

---

## 8. Versioning

`formatVersion` is stored in the key bundle, and every AAD label starts with `SCP1`. A future
format would use `SCP2` labels and a new `formatVersion`. Clients refuse versions they don't know
rather than guessing.

---

## 9. Key storage on devices

| Platform | Where `MK` lives while the vault is set up on the device | Unlock |
|---|---|---|
| Windows | DPAPI (`ProtectedData`, current user scope) in `%LOCALAPPDATA%\SecApper` | Windows sign-in plus the app's Master PIN |
| Android | Android Keystore AES key (hardware-backed where available) wraps `MK` | Biometric or app PIN (`setUserAuthenticationRequired`) |

- Keys are held in byte arrays and zeroed after use where the language allows it.
- `LFK`s and `KEK`s are never written to disk.
- Signing a device out (remotely or locally) deletes its stored `MK`.

---

## 10. Test vectors

[`crypto-test-vectors.json`](crypto-test-vectors.json) covers:

| Vector | Checks |
|---|---|
| `passphraseKek` | Argon2id parameters and NFC handling (the passphrase contains `✓`) |
| `masterKeyWrap` | Envelope format and the `userId` AAD |
| `recoveryKey` | Recovery KEK, display format with checksum, wrapped `MK` and `rPriv`, public key |
| `subkeys` | The three HKDF labels |
| `metadata` | Name encryption and the `itemId` AAD (the name contains `—`) |
| `fileKeyWrap` | File key wrapping |
| `chunks` | Counter nonce, binary chunk AAD, `isLast` flag |
| `dedupHash` | HMAC over the whole plaintext |
| `lockedFolder` | Folder KEK, wrapped folder key, folder subkeys, ECIES seal with a fixed ephemeral key |

The generator also checks that every value opens again, and that three tampered values (a chunk
moved to another index, a last chunk marked as not last, a name opened with the wrong item ID) are
rejected.

Implementations add tests that:

1. Reproduce every vector from its inputs (fixed nonces and the fixed ephemeral key are test-only).
2. Decrypt every vector produced by the **other** platform.
3. Reject one flipped bit in every ciphertext, tag, nonce and AAD.

---

## 11. Threat summary

| Attacker | Can | Cannot |
|---|---|---|
| Someone with the server database or Azure storage | See sizes, counts, folder structure, timestamps, device names | Read file contents or names; open locked folders; guess passphrases cheaply (Argon2id, 64 MiB per guess) |
| A malicious or hacked server | Withhold items, serve old versions, delete data | Change contents or names without detection; move chunks between files |
| A thief with a locked phone or PC | — | Open the vault without the Windows sign-in or biometric/PIN, then the app PIN |
| Ransomware on an unlocked PC | Encrypt local files, which then sync up | Change older cloud versions. The user restores from version history (SRS FR-SYNC-07) |
| Someone who learns the Firebase password | Sign in and see the same as the server | Open the vault; the vault passphrase is separate and never sent |
