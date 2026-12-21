// Files kept on the phone for use without a connection. They are kept exactly as the server
// stores them, still encrypted; opening one needs the unlocked vault, like any other file.
import { Directory, Encoding, Filesystem } from '@capacitor/filesystem';
import type { SealedVersion, SecapperClient } from '@secapper/cloud';
import { base64ToBytes, blobToBase64 } from './platform';

export interface OfflineEntry {
  itemId: string;
  versionId: string;
  name: string;
  size: number;
  savedAt: string;
}

const ROOT = 'offline';
const INDEX = `${ROOT}/index.json`;
const dir = Directory.Data;

async function readIndex(): Promise<Record<string, OfflineEntry>> {
  try {
    const { data } = await Filesystem.readFile({ path: INDEX, directory: dir, encoding: Encoding.UTF8 });
    return JSON.parse(typeof data === 'string' ? data : await data.text());
  } catch {
    return {};
  }
}

async function writeIndex(index: Record<string, OfflineEntry>) {
  await Filesystem.writeFile({ path: INDEX, directory: dir, encoding: Encoding.UTF8, data: JSON.stringify(index), recursive: true });
}

export async function listOffline(): Promise<OfflineEntry[]> {
  return Object.values(await readIndex()).sort((a, b) => a.name.localeCompare(b.name));
}

export async function isOffline(itemId: string): Promise<boolean> {
  return itemId in (await readIndex());
}

/** Downloads the current version and keeps it, encrypted, on the phone. */
export async function keepOffline(
  client: SecapperClient,
  item: { itemId: string; currentVersionId: string | null; name: string },
  onProgress?: (done: number, count: number) => void,
): Promise<OfflineEntry> {
  if (!item.currentVersionId) throw new Error('Only files can be kept offline.');
  const sealed = await client.fetchSealed(item.itemId, item.currentVersionId, (p) => onProgress?.(p.chunksDone, p.chunkCount));
  const base = `${ROOT}/${item.itemId}`;
  await Filesystem.rmdir({ path: base, directory: dir, recursive: true }).catch(() => undefined);
  for (let i = 0; i < sealed.chunks.length; i++) {
    await Filesystem.writeFile({
      path: `${base}/${i}.chunk`,
      directory: dir,
      data: await blobToBase64(new Blob([sealed.chunks[i]! as BlobPart])),
      recursive: true,
    });
  }
  const meta = { ...sealed, chunks: sealed.chunks.length };
  await Filesystem.writeFile({ path: `${base}/meta.json`, directory: dir, encoding: Encoding.UTF8, data: JSON.stringify(meta), recursive: true });

  const entry: OfflineEntry = {
    itemId: item.itemId,
    versionId: item.currentVersionId,
    name: item.name,
    size: sealed.size,
    savedAt: new Date().toISOString(),
  };
  const index = await readIndex();
  index[item.itemId] = entry;
  await writeIndex(index);
  return entry;
}

/** The kept copy, still encrypted. Null if it is not on the phone. */
export async function readOffline(itemId: string): Promise<SealedVersion | null> {
  const base = `${ROOT}/${itemId}`;
  try {
    const m = await Filesystem.readFile({ path: `${base}/meta.json`, directory: dir, encoding: Encoding.UTF8 });
    const meta = JSON.parse(typeof m.data === 'string' ? m.data : await m.data.text());
    const chunks: Uint8Array[] = [];
    for (let i = 0; i < meta.chunks; i++) {
      const { data } = await Filesystem.readFile({ path: `${base}/${i}.chunk`, directory: dir });
      chunks.push(typeof data === 'string' ? base64ToBytes(data) : new Uint8Array(await data.arrayBuffer()));
    }
    return { ...meta, chunks };
  } catch {
    return null;
  }
}

export async function removeOffline(itemId: string): Promise<void> {
  await Filesystem.rmdir({ path: `${ROOT}/${itemId}`, directory: dir, recursive: true }).catch(() => undefined);
  const index = await readIndex();
  delete index[itemId];
  await writeIndex(index);
}

export async function clearOffline(): Promise<void> {
  await Filesystem.rmdir({ path: ROOT, directory: dir, recursive: true }).catch(() => undefined);
}

/** Replaces kept copies whose file has a newer version in the cloud. */
export async function refreshOffline(
  client: SecapperClient,
  items: { itemId: string; currentVersionId: string | null; name: string; type: string }[],
): Promise<number> {
  const index = await readIndex();
  let updated = 0;
  for (const item of items) {
    const kept = index[item.itemId];
    if (kept && item.type === 'file' && item.currentVersionId && kept.versionId !== item.currentVersionId) {
      try {
        await keepOffline(client, item);
        updated++;
      } catch {
        // In a closed locked folder, or gone: the kept copy stays as it is.
      }
    }
  }
  return updated;
}
