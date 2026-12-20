// Encrypted chunk storage. Devices send and fetch chunks directly with short-lived links,
// so file data never passes through the API (architecture section 6.2).
//
// Blob path: {userId}/{blobVersionId}/{chunk index, 6 digits}  (encryption spec 5.4)
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import express, { type Router } from 'express';
import {
  BlobSASPermissions,
  BlobServiceClient,
  StorageSharedKeyCredential,
  generateBlobSASQueryParameters,
  type ContainerClient,
} from '@azure/storage-blob';
import type { Config } from './config.js';
import { AppError } from './errors.js';

export const LINK_LIFETIME_MS = 15 * 60 * 1000;

export const chunkPath = (userId: string, blobVersionId: string, index: number) =>
  `${userId}/${blobVersionId}/${String(index).padStart(6, '0')}`;

export interface ChunkLink {
  index: number;
  url: string;
  expiresAt: string;
}

export interface BlobStorage {
  writeLink(blobPath: string, index: number): ChunkLink;
  readLink(blobPath: string, index: number): ChunkLink;
  /** Sizes of the blobs stored under `prefix`, keyed by full path. */
  list(prefix: string): Promise<Map<string, number>>;
  deletePrefix(prefix: string): Promise<void>;
  /** Extra routes (local storage serves the links itself). */
  router?: Router;
}

// ---- Azure Blob Storage -------------------------------------------------------

export async function createAzureStorage(config: Config): Promise<BlobStorage> {
  const account = config.AZURE_STORAGE_ACCOUNT!;
  const credential = new StorageSharedKeyCredential(account, config.AZURE_STORAGE_KEY!);
  const service = new BlobServiceClient(`https://${account}.blob.core.windows.net`, credential);
  const container: ContainerClient = service.getContainerClient(config.AZURE_STORAGE_CONTAINER);
  await container.createIfNotExists(); // private by default

  const link = (blobPath: string, index: number, permissions: string): ChunkLink => {
    const expiresOn = new Date(Date.now() + LINK_LIFETIME_MS);
    const sas = generateBlobSASQueryParameters(
      {
        containerName: container.containerName,
        blobName: blobPath,
        permissions: BlobSASPermissions.parse(permissions),
        startsOn: new Date(Date.now() - 60_000),
        expiresOn,
        protocol: 'https' as never,
      },
      credential,
    ).toString();
    return { index, url: `${container.getBlockBlobClient(blobPath).url}?${sas}`, expiresAt: expiresOn.toISOString() };
  };

  return {
    // Create-only: a write link cannot overwrite a chunk that already exists.
    writeLink: (p, i) => link(p, i, 'c'),
    readLink: (p, i) => link(p, i, 'r'),
    async list(prefix) {
      const out = new Map<string, number>();
      for await (const b of container.listBlobsFlat({ prefix })) out.set(b.name, b.properties.contentLength ?? 0);
      return out;
    },
    async deletePrefix(prefix) {
      for await (const b of container.listBlobsFlat({ prefix })) await container.deleteBlob(b.name).catch(() => {});
    },
  };
}

// ---- Local disk (development and tests only) ----------------------------------

export function createLocalStorage(config: Config): BlobStorage {
  const root = path.resolve(config.LOCAL_STORAGE_DIR);
  const secret = config.LOCAL_STORAGE_SECRET!;
  const base = `${config.PUBLIC_URL.replace(/\/$/, '')}/local-blobs`;

  const sign = (blobPath: string, op: string, exp: number) =>
    crypto.createHmac('sha256', secret).update(`${op}\n${blobPath}\n${exp}`).digest('base64url');

  const link = (blobPath: string, index: number, op: 'w' | 'r'): ChunkLink => {
    const exp = Date.now() + LINK_LIFETIME_MS;
    return {
      index,
      url: `${base}/${blobPath}?op=${op}&exp=${exp}&sig=${sign(blobPath, op, exp)}`,
      expiresAt: new Date(exp).toISOString(),
    };
  };

  const fileFor = (blobPath: string) => {
    if (!/^[A-Za-z0-9_-]+\/[0-9a-f-]{36}\/\d{6}$/.test(blobPath)) throw new AppError(400, 'validation_failed', 'Bad blob path.');
    return path.join(root, ...blobPath.split('/'));
  };

  const check = (blobPath: string, op: string, q: Record<string, unknown>) => {
    const exp = Number(q.exp);
    const sig = String(q.sig ?? '');
    const expected = sign(blobPath, op, exp);
    if (q.op !== op || !Number.isFinite(exp) || exp < Date.now() || sig.length !== expected.length ||
      !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
      throw new AppError(403, 'unauthenticated', 'The link is invalid or has expired.');
    }
  };

  const router = express.Router();
  router.put(/^\/(.+)$/, express.raw({ type: () => true, limit: '5mb' }), async (req, res, next) => {
    try {
      const blobPath = (req.params as Record<string, string>)[0]!;
      check(blobPath, 'w', req.query);
      const file = fileFor(blobPath);
      await fs.mkdir(path.dirname(file), { recursive: true });
      await fs.writeFile(file, req.body as Buffer, { flag: 'wx' }).catch((e: NodeJS.ErrnoException) => {
        if (e.code === 'EEXIST') throw new AppError(409, 'conflict', 'This chunk was already uploaded.');
        throw e;
      });
      res.status(201).end();
    } catch (err) {
      next(err);
    }
  });
  router.get(/^\/(.+)$/, async (req, res, next) => {
    try {
      const blobPath = (req.params as Record<string, string>)[0]!;
      check(blobPath, 'r', req.query);
      const data = await fs.readFile(fileFor(blobPath)).catch(() => {
        throw new AppError(404, 'not_found', 'Chunk not found.');
      });
      res.type('application/octet-stream').send(data);
    } catch (err) {
      next(err);
    }
  });

  return {
    writeLink: (p, i) => link(p, i, 'w'),
    readLink: (p, i) => link(p, i, 'r'),
    async list(prefix) {
      const dir = path.join(root, ...prefix.replace(/\/$/, '').split('/'));
      const out = new Map<string, number>();
      const names = await fs.readdir(dir).catch(() => [] as string[]);
      for (const n of names) out.set(`${prefix.replace(/\/$/, '')}/${n}`, (await fs.stat(path.join(dir, n))).size);
      return out;
    },
    async deletePrefix(prefix) {
      await fs.rm(path.join(root, ...prefix.replace(/\/$/, '').split('/')), { recursive: true, force: true });
    },
    router,
  };
}
