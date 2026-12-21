// Request validation, matching components.schemas in docs/api/openapi.yaml.
import { z } from 'zod';

export const uuid = z.string().uuid();

const b64url = (min: number, max = min) =>
  z
    .string()
    .regex(/^[A-Za-z0-9_-]*$/, 'must be base64url without padding')
    .min(min)
    .max(max);

/** Envelope of a 32-byte key: 60 bytes. */
export const envelope60 = b64url(80);
/** ECIES-sealed 32-byte key: 125 bytes. */
export const sealedKey = b64url(167);
/** Uncompressed P-256 point: 65 bytes. */
export const p256PublicKey = b64url(87);
/** Name envelope: 28 + 1..255 bytes. */
export const encryptedName = b64url(39, 378);
/** HMAC-SHA256: 32 bytes. */
export const dedupHash = b64url(43);

/** A locked folder (spec 6.1). */
export const folderLockBody = () =>
  z.object({ kdf: kdfParams, wrappedFolderKey: envelope60, sealedFolderKey: sealedKey }).strict();

export const kdfParams = z
  .object({
    algorithm: z.literal('argon2id'),
    version: z.literal(19),
    memoryKiB: z.number().int().min(65536).max(1048576),
    iterations: z.number().int().min(3).max(20),
    parallelism: z.number().int().min(1).max(4),
    salt: b64url(22),
  })
  .strict();

export const keyBundle = z
  .object({
    formatVersion: z.literal(1),
    kdf: kdfParams,
    wrappedMasterKey: envelope60,
    wrappedMasterKeyRecovery: envelope60,
    recoveryPublicKey: p256PublicKey,
    wrappedRecoveryPrivateKey: envelope60,
  })
  .strict();

export const platform = z.enum(['windows', 'android']);

export const aiFeatures = z
  .object({
    anomalyDetection: z.boolean(),
    recommendations: z.boolean(),
    storageReport: z.boolean(),
    organiser: z.boolean(),
  })
  .partial()
  .strict();

export const CHUNK_SIZE = 4 * 1024 * 1024;
export const MAX_FILE_SIZE = 2 * 1024 * 1024 * 1024;
/** AES-GCM tag added to every chunk. */
export const TAG_SIZE = 16;

export const expectedChunkCount = (size: number) => Math.max(1, Math.ceil(size / CHUNK_SIZE));

/** Stored size of chunk `i` of a file of `size` plaintext bytes. */
export function storedChunkSize(size: number, i: number): number {
  const count = expectedChunkCount(size);
  const plain = i < count - 1 ? CHUNK_SIZE : size - CHUNK_SIZE * (count - 1);
  return plain + TAG_SIZE;
}
