// Everything the app needs from the phone, with browser fallbacks so the same screens run in a
// desktop browser during development (`npm run dev`).
import { App } from '@capacitor/app';
import { Capacitor } from '@capacitor/core';
import { Device } from '@capacitor/device';
import { Directory, Filesystem } from '@capacitor/filesystem';
import { Preferences } from '@capacitor/preferences';
import { Share } from '@capacitor/share';
import { BiometricAuth } from '@aparajita/capacitor-biometric-auth';
import { SecureStorage } from '@aparajita/capacitor-secure-storage';
import type { Session, SessionStore } from '@secapper/cloud';
import { fromBase64Url, toBase64Url } from '@secapper/crypto';

export const isNative = Capacitor.isNativePlatform();

// ---- Settings (not secret) ----------------------------------------------------------

export interface AppSettings {
  apiUrl: string;
  /** Use the fingerprint (or the phone's screen lock) to open the vault. */
  biometricUnlock: boolean;
  /** Lock the vault this many seconds after the app leaves the screen. */
  lockAfterSeconds: number;
  /** FR-SYNC-09: stop updating offline copies in the background. */
  syncPaused?: boolean;
  /** FR-SYNC-09: update offline copies only on Wi-Fi (or Ethernet), not on mobile data. */
  wifiOnly?: boolean;
}

const DEFAULT_SETTINGS: AppSettings = {
  apiUrl: import.meta.env.VITE_SECAPPER_API_URL || 'http://localhost:8080',
  biometricUnlock: false,
  lockAfterSeconds: 60,
};

export async function loadSettings(): Promise<AppSettings> {
  const { value } = await Preferences.get({ key: 'settings' });
  try {
    return { ...DEFAULT_SETTINGS, ...(value ? JSON.parse(value) : {}) };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

export async function saveSettings(s: AppSettings): Promise<void> {
  await Preferences.set({ key: 'settings', value: JSON.stringify(s) });
}

export const firebaseApiKey = import.meta.env.VITE_FIREBASE_API_KEY || null;

// ---- Network: Wi-Fi or mobile data (FR-SYNC-09) ------------------------------------------
// Android's web view reports the connection type (Network Information API); no plugin needed.

interface NetworkInformation extends EventTarget {
  type?: 'wifi' | 'cellular' | 'ethernet' | 'bluetooth' | 'wimax' | 'none' | 'other' | 'unknown';
}

function connection(): NetworkInformation | undefined {
  return (navigator as Navigator & { connection?: NetworkInformation }).connection;
}

/** 'mobile' only when the phone says it is on mobile data; unknown counts as unmetered. */
export function networkKind(): 'wifi' | 'mobile' | 'none' {
  if (!navigator.onLine) return 'none';
  return connection()?.type === 'cellular' ? 'mobile' : 'wifi';
}

/** Whether background updates may run now under the user's sync settings. */
export function backgroundSyncAllowed(s: Pick<AppSettings, 'syncPaused' | 'wifiOnly'> | null | undefined): boolean {
  if (s?.syncPaused) return false;
  const kind = networkKind();
  return kind !== 'none' && !(s?.wifiOnly && kind === 'mobile');
}

/** Calls fn when the connection changes (Wi-Fi to mobile data, offline, back online). */
export function onNetworkChange(fn: () => void): () => void {
  const c = connection();
  c?.addEventListener('change', fn);
  window.addEventListener('online', fn);
  return () => {
    c?.removeEventListener('change', fn);
    window.removeEventListener('online', fn);
  };
}

// ---- Secrets: Android Keystore ---------------------------------------------------------
// SecureStorage encrypts with a key held in the Android Keystore (hardware-backed where the
// phone has it). In the browser it falls back to localStorage: development only.

const SESSION_KEY = 'session';
const MASTER_KEY = 'vault-key';

// Every call waits for the prefix: otherwise the first read at start-up can use the default
// prefix, find no session and show the sign-in screen although the phone is signed in.
const storageReady = SecureStorage.setKeyPrefix('secapper_').catch(() => undefined);
const secure = {
  get: async (key: string) => (await storageReady, SecureStorage.get(key)),
  set: async (key: string, value: Parameters<typeof SecureStorage.set>[1]) => (await storageReady, SecureStorage.set(key, value)),
  remove: async (key: string) => (await storageReady, SecureStorage.remove(key)),
};

export const secureSessionStore: SessionStore = {
  async load() {
    const v = await secure.get(SESSION_KEY).catch(() => null);
    return v && typeof v === 'object' ? (v as unknown as Session) : null;
  },
  async save(session) {
    await secure.set(SESSION_KEY, session as unknown as Record<string, unknown>);
  },
  async clear() {
    await secure.remove(SESSION_KEY).catch(() => false);
    await secure.remove(MASTER_KEY).catch(() => false);
  },
};

export interface BiometryInfo {
  available: boolean;
  /** The phone has a screen lock (PIN, pattern or password). */
  deviceSecure: boolean;
  label: string;
}

export async function biometry(): Promise<BiometryInfo> {
  if (!isNative) return { available: false, deviceSecure: false, label: 'Fingerprint' };
  const r = await BiometricAuth.checkBiometry();
  const label = /face/i.test(String(r.biometryType)) ? 'Face unlock' : 'Fingerprint';
  return { available: r.isAvailable, deviceSecure: r.deviceIsSecure, label };
}

/** Shows the fingerprint (or screen lock) prompt. False if the user cancels or it fails. */
export async function confirmWithBiometrics(reason: string): Promise<boolean> {
  if (!isNative) return false;
  try {
    await BiometricAuth.authenticate({
      reason,
      cancelTitle: 'Use passphrase',
      allowDeviceCredential: true,
      androidTitle: 'Open your Secapper vault',
      androidSubtitle: reason,
      androidConfirmationRequired: false,
    });
    return true;
  } catch {
    return false;
  }
}

/** Keeps the vault key in the Keystore-backed store, opened only after the fingerprint prompt. */
export async function rememberVaultKey(masterKey: Uint8Array): Promise<void> {
  await secure.set(MASTER_KEY, toBase64Url(masterKey));
}

export async function recallVaultKey(): Promise<Uint8Array | null> {
  const v = await secure.get(MASTER_KEY).catch(() => null);
  return typeof v === 'string' ? fromBase64Url(v) : null;
}

export async function forgetVaultKey(): Promise<void> {
  await secure.remove(MASTER_KEY).catch(() => false);
}

// ---- Device and app state --------------------------------------------------------------

export async function deviceName(): Promise<string> {
  if (!isNative) return 'Browser (development)';
  const info = await Device.getInfo();
  const maker = info.manufacturer ? info.manufacturer[0]!.toUpperCase() + info.manufacturer.slice(1) : '';
  return `${maker} ${info.model}`.trim() || 'Android phone';
}

export const appVersion = '2.0.0';

/** Calls back with true when the app comes to the screen and false when it leaves. */
export function onAppActive(fn: (active: boolean) => void): () => void {
  if (isNative) {
    const handle = App.addListener('appStateChange', (s) => fn(s.isActive));
    return () => void handle.then((h) => h.remove());
  }
  const listener = () => fn(document.visibilityState === 'visible');
  document.addEventListener('visibilitychange', listener);
  return () => document.removeEventListener('visibilitychange', listener);
}

/** Android's back button. Return true when the app handled it. */
export function onBackButton(fn: () => boolean): () => void {
  if (!isNative) return () => {};
  const handle = App.addListener('backButton', () => {
    if (!fn()) void App.minimizeApp();
  });
  return () => void handle.then((h) => h.remove());
}

// ---- Files on the phone ------------------------------------------------------------------

export async function blobToBase64(blob: Blob): Promise<string> {
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

export function base64ToBytes(b64: string): Uint8Array {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function browserDownload(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/** Saves a decrypted copy in Documents/Secapper, where other apps and the Files app see it. */
export async function saveToPhone(blob: Blob, name: string): Promise<string> {
  if (!isNative) {
    browserDownload(blob, name);
    return `Downloads/${name}`;
  }
  const path = `Secapper/${name}`;
  await Filesystem.writeFile({ path, data: await blobToBase64(blob), directory: Directory.Documents, recursive: true });
  return `Documents/${path}`;
}

/**
 * Opens the Android share sheet ("Open with", send by WhatsApp, save to Drive). The decrypted copy
 * is written to the app's cache and removed the next time the app starts.
 */
export async function shareFile(blob: Blob, name: string): Promise<void> {
  if (!isNative) {
    browserDownload(blob, name);
    return;
  }
  const { uri } = await Filesystem.writeFile({
    path: `shared/${Date.now()}/${name}`,
    data: await blobToBase64(blob),
    directory: Directory.Cache,
    recursive: true,
  });
  await Share.share({ title: name, files: [uri], dialogTitle: `Open or send ${name}` });
}

export async function clearSharedCopies(): Promise<void> {
  if (!isNative) return;
  await Filesystem.rmdir({ path: 'shared', directory: Directory.Cache, recursive: true }).catch(() => undefined);
}

// ---- File types ------------------------------------------------------------------------

const TYPES: Record<string, string> = {
  jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', heic: 'image/heic',
  bmp: 'image/bmp', svg: 'image/svg+xml',
  mp4: 'video/mp4', mov: 'video/quicktime', webm: 'video/webm', '3gp': 'video/3gpp',
  mp3: 'audio/mpeg', m4a: 'audio/mp4', wav: 'audio/wav', ogg: 'audio/ogg', aac: 'audio/aac',
  pdf: 'application/pdf', txt: 'text/plain', md: 'text/markdown', csv: 'text/csv', json: 'application/json',
  log: 'text/plain', xml: 'text/xml', html: 'text/html',
  doc: 'application/msword', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xls: 'application/vnd.ms-excel', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  ppt: 'application/vnd.ms-powerpoint', pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  zip: 'application/zip',
};

export function mimeOf(name: string): string {
  const ext = name.split('.').pop()?.toLowerCase() ?? '';
  return TYPES[ext] ?? 'application/octet-stream';
}

export type PreviewKind = 'image' | 'video' | 'audio' | 'text' | 'none';

export function previewKind(name: string): PreviewKind {
  const t = mimeOf(name);
  if (t.startsWith('image/') && t !== 'image/heic' && t !== 'image/svg+xml') return 'image';
  if (t.startsWith('video/')) return 'video';
  if (t.startsWith('audio/')) return 'audio';
  if (t.startsWith('text/') || t === 'application/json') return 'text';
  return 'none';
}

export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let v = bytes / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

export function formatDate(iso: string): string {
  const d = new Date(iso);
  const today = new Date();
  if (d.toDateString() === today.toDateString()) return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return d.toLocaleDateString([], { day: 'numeric', month: 'short', year: d.getFullYear() === today.getFullYear() ? undefined : 'numeric' });
}
