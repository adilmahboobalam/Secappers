// Files shared into Secapper from other apps (FR-FIL-07). The native ShareIn plugin
// (android/.../ShareInPlugin.java) copies them into the app's cache; they wait here until the
// vault is open and the user picks a folder.
import { ref } from 'vue';
import { Capacitor, registerPlugin, type PluginListenerHandle } from '@capacitor/core';
import { Filesystem } from '@capacitor/filesystem';
import { base64ToBytes } from './platform';

export interface SharedFile {
  name: string;
  /** Absolute path of the copy in the app's cache. */
  path: string;
  mimeType: string;
  size: number;
}

interface ShareInPlugin {
  getShared(): Promise<{ files: SharedFile[] }>;
  addListener(event: 'shared', fn: (data: { files: SharedFile[] }) => void): Promise<PluginListenerHandle>;
}

/** Files waiting to be added to the vault. */
export const sharedFiles = ref<SharedFile[]>([]);

let plugin: ShareInPlugin | null = null;

async function collect() {
  if (!plugin) return;
  try {
    const { files } = await plugin.getShared();
    const known = new Set(sharedFiles.value.map((f) => f.path));
    sharedFiles.value = [...sharedFiles.value, ...(files ?? []).filter((f) => !known.has(f.path))];
  } catch {
    /* nothing shared */
  }
}

/** Starts listening for shares. Does nothing outside the Android app. */
export function startShareIn() {
  if (plugin || !Capacitor.isPluginAvailable('ShareIn')) return;
  plugin = registerPlugin<ShareInPlugin>('ShareIn');
  void collect();
  void plugin.addListener('shared', () => void collect());
}

/** Reads a shared copy as a Blob. */
export async function readShared(f: SharedFile): Promise<Blob> {
  try {
    const res = await fetch(Capacitor.convertFileSrc(`file://${f.path}`));
    if (res.ok) {
      const blob = await res.blob();
      return f.mimeType ? new Blob([blob], { type: f.mimeType }) : blob;
    }
  } catch {
    /* read it through the filesystem plugin below */
  }
  const { data } = await Filesystem.readFile({ path: f.path });
  if (data instanceof Blob) return data;
  return new Blob([base64ToBytes(data) as BlobPart], { type: f.mimeType || 'application/octet-stream' });
}

/** Removes the cached copy once it is in the vault (or the user cancelled). */
export async function removeShared(f: SharedFile): Promise<void> {
  await Filesystem.deleteFile({ path: f.path }).catch(() => undefined);
}

/** Takes the waiting files out of the queue. */
export function takeShared(): SharedFile[] {
  const files = sharedFiles.value;
  sharedFiles.value = [];
  return files;
}
