// Secapper cloud client for the browser, Android WebView and Node (Phase 5). The same calls as the
// desktop's C# CloudService (src/SecApper.Cloud): sign-in, vault keys, encrypted folders and files,
// versions, trash and the realtime channel. Everything is encrypted here, on the device, with
// @secapper/crypto (docs/design/encryption-spec.md); the server only stores ciphertext.
import * as sc from '@secapper/crypto';
import { createHMAC, createSHA256 } from 'hash-wasm';

// ---- Types -------------------------------------------------------------------------

export interface CloudSettings {
  /** Base URL of the Secapper API, e.g. https://api.secapper.app or http://192.168.1.5:8080 */
  apiUrl: string;
  /** Firebase Web API key. Without one the server's development sign-in is used. */
  firebaseApiKey?: string | null;
}

export interface Session {
  userId: string;
  email: string;
  idToken: string | null;
  refreshToken: string | null;
  /** Milliseconds since 1970. */
  idTokenExpiresAt: number;
  deviceId: string | null;
}

/** Where the session (not the vault keys) is kept between app starts. */
export interface SessionStore {
  load(): Promise<Session | null>;
  save(session: Session): Promise<void>;
  clear(): Promise<void>;
}

export class MemorySessionStore implements SessionStore {
  private s: Session | null = null;
  async load() {
    return this.s ? { ...this.s } : null;
  }
  async save(session: Session) {
    this.s = { ...session };
  }
  async clear() {
    this.s = null;
  }
}

/** A problem to show to the user as it is. `code` is stable and meant for code. */
export class CloudError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status = 0,
    public readonly details?: unknown,
  ) {
    super(message);
    this.name = 'CloudError';
  }
}

export interface CloudStatus {
  signedIn: boolean;
  email: string | null;
  vaultSetUp: boolean;
  vaultUnlocked: boolean;
  apiUrl: string;
  usesFirebase: boolean;
}

export interface SignInResult {
  signedIn: boolean;
  needsEmailVerification: boolean;
  vaultSetUp: boolean;
}

export interface VaultItem {
  itemId: string;
  parentId: string | null;
  type: 'file' | 'folder';
  name: string;
  nameUnreadable: boolean;
  size: number;
  currentVersionId: string | null;
  updatedAt: string;
  deletedAt: string | null;
  dedupHash: string | null;
}

export interface FileVersion {
  versionId: string;
  size: number;
  createdAt: string;
  createdByDeviceId: string;
  isCurrent: boolean;
}

export interface DeviceInfo {
  deviceId: string;
  name: string;
  platform: 'windows' | 'android';
  current: boolean;
  lastSeenAt: string;
}

export interface UploadedVersion {
  itemId: string;
  versionId: string;
  size: number;
  dedupHash: string;
}

export interface TransferProgress {
  itemId: string;
  chunksDone: number;
  chunkCount: number;
}

/** One version as stored: still encrypted. Kept on the phone for offline files. */
export interface SealedVersion {
  itemId: string;
  versionId: string;
  chunksVersionId: string;
  wrappedFileKey: string;
  size: number;
  chunks: Uint8Array[];
}

// ---- Activity, alerts and insights (Phase 6) ------------------------------------------------

export type AlertKind = 'anomaly' | 'ransomware' | 'new_device';
export type Severity = 'low' | 'medium' | 'high' | 'critical';

export interface ActivityEntry {
  activityId: string;
  type: string;
  at: string;
  deviceId?: string;
  deviceName?: string;
  itemId?: string;
  country?: string;
  count?: number;
  bytes?: number;
}

export interface SecurityAlert {
  alertId: string;
  kind: AlertKind;
  severity: Severity;
  score?: number;
  status: 'open' | 'confirmed' | 'dismissed';
  reasons: string[];
  deviceId?: string;
  startedAt: string;
  affectedItemIds?: string[];
  actionsTaken: string[];
  method?: string;
  createdAt: string;
}

export interface Recommendation {
  id: string;
  title: string;
  reason: string;
  impact: number;
  action: string;
}

export interface SecurityInsights {
  score: number;
  recommendations: Recommendation[];
  hiddenCount: number;
  openAlerts: number;
  computedAt: string;
}

export interface StorageInsights {
  usage: { quotaBytes: number; usedBytes: number; fileCount: number; versionBytes: number; trashBytes: number };
  duplicates: Array<{ itemIds: string[]; size: number; reclaimableBytes: number }>;
  largest: Array<{ itemId: string; size: number }>;
  stale: Array<{ itemId: string; size: number; lastUsedAt: string }>;
  oldVersionBytes: number;
  forecast: { fullAt: string | null; dailyGrowthBytes: number };
  computedAt: string;
}

export interface AiFeatures {
  anomalyDetection: boolean;
  recommendations: boolean;
  storageReport: boolean;
  organiser: boolean;
}

export interface AccountInfo {
  email: string;
  quotaBytes: number;
  usedBytes: number;
  latestSeq: number;
  aiFeatures: AiFeatures;
  posture: { recoveryKeyConfirmed?: boolean; passphraseStrength?: PassphraseStrength };
}

export type PassphraseStrength = 'weak' | 'fair' | 'strong';

/**
 * Coarse passphrase strength, measured on the device. Only this word is sent to the server for
 * the security score; the passphrase never leaves the device.
 */
export function passphraseStrength(p: string): PassphraseStrength {
  const words = p.trim().split(/\s+/).filter((w) => w.length >= 3).length;
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9\s]/].filter((r) => r.test(p)).length;
  const repeated = /(.)\1{3,}/.test(p) || /^(?:password|qwerty|123456|secapper)/i.test(p);
  if (repeated || p.length < 12) return 'weak';
  if (p.length >= 20 || (words >= 4 && p.length >= 16) || (p.length >= 14 && classes >= 3)) return 'strong';
  return 'fair';
}

export interface ClientOptions {
  settings: CloudSettings;
  store: SessionStore;
  deviceName: string;
  platform: 'windows' | 'android';
  appVersion: string;
  fetch?: typeof fetch;
}

type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any

const MAX_FILE_SIZE = 2 * 1024 * 1024 * 1024;
const BAD_NAME = /[\\/:*?"<>|\u0000-\u001f]/;

export function checkName(name: string): string {
  const n = name.trim();
  if (!n || sc.utf8(n).length > 255 || BAD_NAME.test(n)) {
    throw new CloudError('bad_name', 'Use a name of 1 to 255 characters without \\ / : * ? " < > |.');
  }
  return n;
}

function checkPassphrase(passphrase: string) {
  if (passphrase.length < 10) {
    throw new CloudError('weak_passphrase', 'Use a vault passphrase of at least 10 characters. A few random words work well.');
  }
}

// ---- The client ----------------------------------------------------------------------

export class SecapperClient {
  private readonly api: string;
  private readonly http: typeof fetch;
  private session: Session | null = null;
  private loaded = false;
  private masterKey: Uint8Array | null = null;
  private keys: sc.Subkeys | null = null;
  private vaultSetUp: boolean | null = null;
  private refreshing: Promise<string> | null = null;
  private readonly listeners = new Map<string, Set<() => void>>();

  constructor(private readonly opts: ClientOptions) {
    this.api = opts.settings.apiUrl.replace(/\/+$/, '');
    this.http = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  get usesFirebase() {
    return !!this.opts.settings.firebaseApiKey;
  }
  get apiUrl() {
    return this.api;
  }
  get isSignedIn() {
    return !!this.session?.deviceId;
  }
  get isUnlocked() {
    return this.keys !== null;
  }
  get userId() {
    return this.session?.userId ?? null;
  }
  get deviceId() {
    return this.session?.deviceId ?? null;
  }

  /** 'signedOut' (by the user or from another device), 'locked', 'unlocked'. */
  on(event: 'signedOut' | 'locked' | 'unlocked', fn: () => void): () => void {
    let set = this.listeners.get(event);
    if (!set) this.listeners.set(event, (set = new Set()));
    set.add(fn);
    return () => set!.delete(fn);
  }

  private emit(event: string) {
    this.listeners.get(event)?.forEach((fn) => {
      try {
        fn();
      } catch {
        /* a listener must not break the client */
      }
    });
  }

  /** Reads the saved session. Call once at start-up. */
  async init(): Promise<void> {
    if (this.loaded) return;
    this.session = await this.opts.store.load();
    this.loaded = true;
  }

  // ---- Status and sign-in ------------------------------------------------------------

  async status(): Promise<CloudStatus> {
    await this.init();
    if (this.isSignedIn && this.vaultSetUp === null) {
      try {
        const acc = await this.call('GET', '/v1/account');
        this.vaultSetUp = acc.vaultSetUp;
      } catch (e) {
        if (!(e instanceof CloudError && e.code === 'offline')) throw e;
      }
    }
    return {
      signedIn: this.isSignedIn,
      email: this.session?.email ?? null,
      vaultSetUp: this.vaultSetUp ?? false,
      vaultUnlocked: this.isUnlocked,
      apiUrl: this.api,
      usesFirebase: this.usesFirebase,
    };
  }

  async signUp(email: string, password: string): Promise<SignInResult> {
    if (password.length < 8) throw new CloudError('weak_password', 'Choose a password of at least 8 characters.');
    if (this.usesFirebase) {
      const auth = await this.firebase('signUp', { email, password, returnSecureToken: true });
      await this.firebase('sendOobCode', { requestType: 'VERIFY_EMAIL', idToken: auth.idToken });
      return { signedIn: false, needsEmailVerification: true, vaultSetUp: false };
    }
    return this.completeSignIn(await this.devSignIn(email));
  }

  async signIn(email: string, password: string): Promise<SignInResult> {
    if (this.usesFirebase) {
      const r = await this.firebase('signInWithPassword', { email, password, returnSecureToken: true });
      return this.completeSignIn({
        userId: r.localId,
        email: r.email,
        idToken: r.idToken,
        refreshToken: r.refreshToken,
        expiresAt: Date.now() + (Number(r.expiresIn) - 60) * 1000,
      });
    }
    return this.completeSignIn(await this.devSignIn(email));
  }

  async sendPasswordReset(email: string): Promise<void> {
    if (!this.usesFirebase) throw new CloudError('not_available', 'Password reset needs Firebase sign-in.');
    await this.firebase('sendOobCode', { requestType: 'PASSWORD_RESET', email });
  }

  private async completeSignIn(auth: AuthResult): Promise<SignInResult> {
    await this.init();
    const previous = await this.opts.store.load();
    const session: Session = {
      userId: auth.userId,
      email: auth.email,
      idToken: auth.idToken,
      refreshToken: auth.refreshToken,
      idTokenExpiresAt: auth.expiresAt,
      // Same account on this device again: keep its registration.
      deviceId: previous?.userId === auth.userId ? previous.deviceId : null,
    };
    this.lock();
    this.session = session;

    let account: Json;
    try {
      account = await this.call('POST', '/v1/account', {}, { needsDevice: false });
    } catch (e) {
      if (e instanceof CloudError && e.code === 'email_not_verified') {
        this.session = null;
        return { signedIn: false, needsEmailVerification: true, vaultSetUp: false };
      }
      throw e;
    }
    this.vaultSetUp = account.vaultSetUp;

    if (session.deviceId) {
      try {
        await this.call('PATCH', '/v1/devices/me', { appVersion: this.opts.appVersion }, { forgetIfRevoked: false });
      } catch (e) {
        if (e instanceof CloudError && e.code === 'device_revoked') session.deviceId = null;
        else throw e;
      }
    }
    if (!session.deviceId) {
      const device = await this.call(
        'POST',
        '/v1/devices',
        { name: this.opts.deviceName.slice(0, 80), platform: this.opts.platform, appVersion: this.opts.appVersion },
        { needsDevice: false },
      );
      session.deviceId = device.deviceId;
    }
    await this.opts.store.save(session);
    return { signedIn: true, needsEmailVerification: false, vaultSetUp: !!this.vaultSetUp };
  }

  async signOut(): Promise<void> {
    if (this.session?.deviceId) {
      try {
        await this.call('DELETE', `/v1/devices/${this.session.deviceId}`);
      } catch (e) {
        if (!(e instanceof CloudError)) throw e; // signing out works offline too
      }
    }
    await this.forget();
  }

  private async forget() {
    this.lock();
    this.session = null;
    this.vaultSetUp = null;
    await this.opts.store.clear();
    this.emit('signedOut');
  }

  // ---- Vault keys ----------------------------------------------------------------------

  /** Creates the vault keys. Returns the recovery key, shown once. */
  async setUpVault(passphrase: string): Promise<string> {
    const s = this.requireSignedIn();
    checkPassphrase(passphrase);
    const vault = await sc.createVault(s.userId, passphrase);
    await this.call('PUT', '/v1/account/keys', vault.bundle, { needsDevice: false });
    this.vaultSetUp = true;
    await this.setKeys(vault.masterKey);
    await this.reportPosture({ recoveryKeyConfirmed: false, passphraseStrength: passphraseStrength(passphrase) });
    return vault.recoveryKeyText;
  }

  async unlock(passphrase: string): Promise<void> {
    const bundle = await this.bundle();
    let mk: Uint8Array;
    try {
      mk = await sc.unlockWithPassphrase(this.session!.userId, bundle, passphrase);
    } catch (e) {
      if (e instanceof sc.DecryptError) {
        this.report('vault_open_failed');
        throw new CloudError('wrong_passphrase', 'Wrong vault passphrase.');
      }
      throw e;
    }
    await this.setKeys(mk);
    this.report('vault_open');
  }

  /** Opens the vault with the recovery key and sets a new passphrase. */
  async recover(recoveryKey: string, newPassphrase: string): Promise<void> {
    checkPassphrase(newPassphrase);
    const bundle = await this.bundle();
    let mk: Uint8Array;
    try {
      mk = await sc.unlockWithRecoveryKey(this.session!.userId, bundle, recoveryKey);
    } catch (e) {
      if (e instanceof sc.DecryptError) throw new CloudError('wrong_recovery_key', 'This recovery key does not belong to this vault.');
      throw new CloudError('bad_recovery_key', (e as Error).message);
    }
    await this.replacePassphrase(bundle, mk, newPassphrase);
    await this.setKeys(mk);
    this.report('recovery_used');
    await this.reportPosture({ passphraseStrength: passphraseStrength(newPassphrase) });
  }

  async changePassphrase(current: string, next: string): Promise<void> {
    checkPassphrase(next);
    const bundle = await this.bundle();
    let mk: Uint8Array;
    try {
      mk = await sc.unlockWithPassphrase(this.session!.userId, bundle, current);
    } catch (e) {
      if (e instanceof sc.DecryptError) throw new CloudError('wrong_passphrase', 'The current passphrase is wrong.');
      throw e;
    }
    await this.replacePassphrase(bundle, mk, next);
    await this.setKeys(mk);
    await this.reportPosture({ passphraseStrength: passphraseStrength(next) });
  }

  /**
   * The master key, for the app to keep in the phone's hardware-backed key store behind a
   * fingerprint (Android Keystore). Only while unlocked.
   */
  exportMasterKey(): Uint8Array {
    if (!this.masterKey) throw new CloudError('vault_locked', 'Unlock the vault first.');
    return this.masterKey.slice();
  }

  /** Opens the vault with a master key the app kept (fingerprint unlock). */
  async unlockWithMasterKey(masterKey: Uint8Array): Promise<void> {
    this.requireSignedIn();
    if (masterKey.length !== 32) throw new CloudError('bad_key', 'The saved key is damaged. Unlock with your passphrase.');
    await this.setKeys(masterKey.slice());
    this.report('vault_open');
  }

  /** Forgets the keys in memory. Cloud files stay as they are. */
  lock(): void {
    const was = this.keys !== null;
    this.masterKey?.fill(0);
    if (this.keys) {
      this.keys.fileKeyWrapKey.fill(0);
      this.keys.metadataKey.fill(0);
      this.keys.dedupKey.fill(0);
    }
    this.masterKey = null;
    this.keys = null;
    if (was) this.emit('locked');
  }

  private async setKeys(mk: Uint8Array) {
    const was = this.keys !== null;
    if (this.masterKey && this.masterKey !== mk) this.lock();
    this.masterKey = mk;
    this.keys = await sc.deriveSubkeys(mk);
    if (!was) this.emit('unlocked');
  }

  private async replacePassphrase(bundle: sc.KeyBundle, mk: Uint8Array, passphrase: string) {
    const { kdf, wrappedMasterKey } = await sc.rewrapMasterKey(this.session!.userId, mk, passphrase);
    await this.call(
      'PUT',
      '/v1/account/keys/passphrase',
      { kdf, wrappedMasterKey, expectedWrappedMasterKey: bundle.wrappedMasterKey },
      { needsDevice: false },
    );
  }

  private async bundle(): Promise<sc.KeyBundle> {
    this.requireSignedIn();
    try {
      return (await this.call('GET', '/v1/account/keys', undefined, { needsDevice: false })) as sc.KeyBundle;
    } catch (e) {
      if (e instanceof CloudError && e.code === 'vault_not_set_up') throw new CloudError('vault_not_set_up', 'Set up the vault first.');
      throw e;
    }
  }

  // ---- Files and folders ---------------------------------------------------------------

  async list(parentId: string | null, trashed = false): Promise<VaultItem[]> {
    const keys = this.requireUnlocked();
    const items: VaultItem[] = [];
    let cursor: string | null = null;
    do {
      const q = new URLSearchParams({ limit: '500' });
      if (trashed) q.set('trashed', 'true');
      else if (parentId) q.set('parentId', parentId);
      if (cursor) q.set('cursor', cursor);
      const page = await this.call('GET', `/v1/items?${q}`);
      for (const i of page.data) items.push(await toItem(i, keys));
      cursor = page.nextCursor;
    } while (cursor);
    return items.sort((a, b) =>
      a.type !== b.type ? (a.type === 'folder' ? -1 : 1) : a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }),
    );
  }

  async getItem(itemId: string): Promise<VaultItem> {
    return toItem(await this.call('GET', `/v1/items/${itemId}`), this.requireUnlocked());
  }

  async createFolder(parentId: string | null, name: string): Promise<VaultItem> {
    const keys = this.requireUnlocked();
    const itemId = crypto.randomUUID();
    const encName = await sc.encryptName(keys.metadataKey, itemId, checkName(name));
    return toItem(await this.call('POST', '/v1/items/folders', { itemId, parentId, encName }), keys);
  }

  async rename(itemId: string, name: string): Promise<VaultItem> {
    const keys = this.requireUnlocked();
    const encName = await sc.encryptName(keys.metadataKey, itemId, checkName(name));
    return toItem(await this.call('PATCH', `/v1/items/${itemId}`, { encName }), keys);
  }

  async move(itemId: string, parentId: string | null): Promise<VaultItem> {
    return toItem(await this.call('PATCH', `/v1/items/${itemId}`, { parentId }), this.requireUnlocked());
  }

  async trash(itemId: string): Promise<void> {
    this.requireUnlocked();
    await this.call('DELETE', `/v1/items/${itemId}`);
  }

  async restore(itemId: string): Promise<void> {
    this.requireUnlocked();
    await this.call('POST', `/v1/items/${itemId}/restore`);
  }

  async deleteForever(itemId: string): Promise<void> {
    this.requireUnlocked();
    await this.call('DELETE', `/v1/items/${itemId}?permanent=true`);
  }

  /** Encrypts a file (or photo) and uploads it as a new vault file. */
  async upload(file: Blob, parentId: string | null, name: string, onProgress?: (p: TransferProgress) => void): Promise<VaultItem> {
    const up = await this.uploadCore(file, crypto.randomUUID(), parentId, checkName(name), null, onProgress);
    return this.getItem(up.itemId);
  }

  /** Uploads the next version of a file. Fails with code `version_conflict` if it changed meanwhile. */
  uploadNewVersion(file: Blob, itemId: string, baseVersionId: string, onProgress?: (p: TransferProgress) => void) {
    return this.uploadCore(file, itemId, null, null, baseVersionId, onProgress);
  }

  /** The keyed duplicate hash of a file: equal to VaultItem.dedupHash for the same content. */
  async dedupHashOf(file: Blob): Promise<string> {
    const keys = this.requireUnlocked();
    const hmac = await createHMAC(createSHA256(), keys.dedupKey);
    hmac.init();
    for (let off = 0; off < file.size; off += sc.CHUNK_SIZE) {
      hmac.update(new Uint8Array(await file.slice(off, off + sc.CHUNK_SIZE).arrayBuffer()));
    }
    return sc.toBase64Url(hmac.digest('binary'));
  }

  private async uploadCore(
    file: Blob,
    itemId: string,
    parentId: string | null,
    name: string | null,
    baseVersionId: string | null,
    onProgress?: (p: TransferProgress) => void,
  ): Promise<UploadedVersion> {
    const keys = this.requireUnlocked();
    if (file.size > MAX_FILE_SIZE) throw new CloudError('file_too_large', 'Files can be up to 2 GB.');
    const versionId = crypto.randomUUID();
    const fileKey = sc.randomBytes(32);
    try {
      const size = file.size;
      const chunkCount = sc.chunkCountFor(size);
      const dedupHash = await this.dedupHashOf(file);
      const body: Record<string, unknown> = {
        itemId,
        versionId,
        size,
        chunkCount,
        wrappedFileKey: await sc.wrapFileKey(keys.fileKeyWrapKey, versionId, fileKey),
        dedupHash,
      };
      if (baseVersionId) body.baseVersionId = baseVersionId;
      else {
        body.parentId = parentId;
        body.encName = await sc.encryptName(keys.metadataKey, itemId, name!);
      }
      const start = await this.call('POST', '/v1/uploads', body);
      let links = linkMap(start);
      for (let i = 0; i < chunkCount; i++) {
        const plain = new Uint8Array(await file.slice(i * sc.CHUNK_SIZE, (i + 1) * sc.CHUNK_SIZE).arrayBuffer());
        const sealed = await sc.encryptChunk(fileKey, versionId, i, i === chunkCount - 1, plain);
        plain.fill(0);
        if (!links.has(i)) links = linkMap(await this.call('GET', `/v1/uploads/${start.uploadId}`)); // 100 links at a time
        await this.putChunk(links.get(i)!, sealed);
        onProgress?.({ itemId, chunksDone: i + 1, chunkCount });
      }
      await this.call('POST', `/v1/uploads/${start.uploadId}/complete`);
      return { itemId, versionId, size, dedupHash };
    } finally {
      fileKey.fill(0);
    }
  }

  /** Downloads one version, still encrypted (for offline files). */
  async fetchSealed(itemId: string, versionId: string, onProgress?: (p: TransferProgress) => void): Promise<SealedVersion> {
    this.requireUnlocked();
    const chunks: Uint8Array[] = [];
    let from = 0;
    let count = 1;
    let meta: Json = null;
    while (from < count) {
      const page = await this.call('GET', `/v1/items/${itemId}/versions/${versionId}/download?from=${from}`);
      meta ??= page;
      count = page.chunkCount;
      for (const link of page.chunks) {
        chunks[link.index] = await this.getChunk(link.url);
        from = link.index + 1;
        onProgress?.({ itemId, chunksDone: from, chunkCount: count });
      }
    }
    return {
      itemId,
      versionId,
      chunksVersionId: meta.chunksVersionId,
      wrappedFileKey: meta.wrappedFileKey,
      size: meta.size,
      chunks,
    };
  }

  /** Decrypts a stored version. Refuses missing, reordered or changed chunks. */
  async open(sealed: SealedVersion, type = 'application/octet-stream'): Promise<Blob> {
    const keys = this.requireUnlocked();
    const fileKey = await sc.unwrapFileKey(keys.fileKeyWrapKey, sealed.versionId, sealed.wrappedFileKey);
    try {
      const n = sealed.chunks.length;
      if (n !== sc.chunkCountFor(sealed.size)) throw new sc.DecryptError('The file is incomplete.');
      const parts: Uint8Array[] = [];
      let total = 0;
      for (let i = 0; i < n; i++) {
        const plain = await sc.decryptChunk(fileKey, sealed.chunksVersionId, i, i === n - 1, sealed.chunks[i]!);
        parts.push(plain);
        total += plain.length;
      }
      if (total !== sealed.size) throw new sc.DecryptError('The file size does not match.');
      return new Blob(parts as BlobPart[], { type });
    } finally {
      fileKey.fill(0);
    }
  }

  /** Downloads and decrypts a file (its current version, or `versionId`). */
  async download(itemId: string, versionId?: string, onProgress?: (p: TransferProgress) => void, type?: string): Promise<Blob> {
    const v = versionId ?? (await this.getItem(itemId)).currentVersionId;
    if (!v) throw new CloudError('not_a_file', 'This item is not a file.');
    return this.open(await this.fetchSealed(itemId, v, onProgress), type);
  }

  // ---- Versions, devices, commands ------------------------------------------------------

  async versions(itemId: string): Promise<FileVersion[]> {
    const item = await this.getItem(itemId);
    const page = await this.call('GET', `/v1/items/${itemId}/versions`);
    return page.data.map((v: Json) => ({
      versionId: v.versionId,
      size: v.size,
      createdAt: v.createdAt,
      createdByDeviceId: v.createdByDeviceId,
      isCurrent: v.versionId === item.currentVersionId,
    }));
  }

  /** Makes an old version current again, as a new version. Nothing is uploaded again. */
  async restoreVersion(itemId: string, versionId: string): Promise<string> {
    const keys = this.requireUnlocked();
    const page = await this.call('GET', `/v1/items/${itemId}/versions`);
    const old = page.data.find((v: Json) => v.versionId === versionId);
    if (!old) throw new CloudError('not_found', 'That version no longer exists.');
    const newVersionId = crypto.randomUUID();
    // The file key is bound to its version ID, so it is wrapped again for the new version.
    const fileKey = await sc.unwrapFileKey(keys.fileKeyWrapKey, versionId, old.wrappedFileKey);
    try {
      await this.call('POST', `/v1/items/${itemId}/versions/${versionId}/restore`, {
        newVersionId,
        wrappedFileKey: await sc.wrapFileKey(keys.fileKeyWrapKey, newVersionId, fileKey),
      });
      return newVersionId;
    } finally {
      fileKey.fill(0);
    }
  }

  async devices(): Promise<DeviceInfo[]> {
    const page = await this.call('GET', '/v1/devices');
    return page.data.map((d: Json) => ({
      deviceId: d.deviceId,
      name: d.name,
      platform: d.platform,
      current: d.current,
      lastSeenAt: d.lastSeenAt,
    }));
  }

  /** Locks another device's vault and folders (Panic Lock from the phone). */
  async sendPanicLock(deviceId: string): Promise<void> {
    await this.call('POST', `/v1/devices/${deviceId}/commands`, { type: 'panic_lock' });
  }

  async pendingCommands(): Promise<{ commandId: string; type: string }[]> {
    const page = await this.call('GET', '/v1/devices/me/commands');
    return page.data.map((c: Json) => ({ commandId: c.commandId, type: c.type }));
  }

  async acknowledgeCommand(commandId: string, done: boolean, detail?: string): Promise<void> {
    await this.call('POST', `/v1/devices/me/commands/${commandId}/ack`, {
      result: done ? 'done' : 'failed',
      ...(detail ? { detail } : {}),
    });
  }

  // ---- Activity, alerts and insights ---------------------------------------------------------

  async account(): Promise<AccountInfo> {
    const a = await this.call('GET', '/v1/account', undefined, { needsDevice: false });
    return { email: a.email, quotaBytes: a.quotaBytes, usedBytes: a.usedBytes, latestSeq: a.latestSeq, aiFeatures: a.aiFeatures, posture: a.posture ?? {} };
  }

  /** Turns individual AI features on or off (FR-AI-08). */
  async setAiFeatures(features: Partial<AiFeatures>): Promise<AccountInfo> {
    await this.call('PATCH', '/v1/account', { aiFeatures: features }, { needsDevice: false });
    return this.account();
  }

  /** What the app knows about the account's protection, for the security score. */
  async reportPosture(posture: AccountInfo['posture']): Promise<void> {
    try {
      await this.call('PATCH', '/v1/account', { posture }, { needsDevice: false });
    } catch {
      // Not important enough to fail the action that triggered it.
    }
  }

  /** Reports an event that only this device sees (failed unlocks, vault opens). Fire and forget. */
  report(type: string, extra: { itemId?: string; count?: number } = {}): void {
    if (!this.session?.deviceId) return;
    void this.call('POST', '/v1/activity', { events: [{ type, at: new Date().toISOString(), ...extra }] }).catch(() => {});
  }

  async activity(q: { type?: string; deviceId?: string; cursor?: string; limit?: number } = {}): Promise<{ data: ActivityEntry[]; nextCursor: string | null }> {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(q)) if (v !== undefined) p.set(k, String(v));
    return this.call('GET', `/v1/activity${p.size ? '?' + p : ''}`);
  }

  /** The activity log as CSV text (FR-ACT-02). */
  async exportActivity(): Promise<string> {
    const res = await this.http(this.api + '/v1/activity/export', {
      headers: { Authorization: `Bearer ${await this.token()}`, ...(this.session?.deviceId ? { 'X-Device-Id': this.session.deviceId } : {}) },
    });
    if (!res.ok) throw new CloudError('error', `The server answered ${res.status}.`, res.status);
    return res.text();
  }

  async alerts(status?: 'open' | 'confirmed' | 'dismissed'): Promise<SecurityAlert[]> {
    return (await this.call('GET', `/v1/alerts${status ? '?status=' + status : ''}`)).data;
  }

  /** "This wasn't me" = confirmed (signs that device out); "This was me" = dismissed. */
  async resolveAlert(alertId: string, status: 'confirmed' | 'dismissed'): Promise<SecurityAlert> {
    return this.call('PATCH', `/v1/alerts/${alertId}`, { status });
  }

  async securityInsights(): Promise<SecurityInsights> {
    return this.call('GET', '/v1/insights/security');
  }

  async dismissRecommendation(id: string): Promise<void> {
    await this.call('POST', `/v1/insights/recommendations/${id}/dismiss`);
  }

  async storageInsights(): Promise<StorageInsights> {
    return this.call('GET', '/v1/insights/storage');
  }

  /** Facts about this device for the security score (organiser results, protection). */
  async reportDevice(facts: { ransomwareProtection?: boolean; sensitiveUnlocked?: number }): Promise<void> {
    await this.call('PATCH', '/v1/devices/me', facts);
  }

  /** Decrypted names for item IDs (the storage report sends IDs only). Unknown or deleted IDs are left out. */
  async names(itemIds: string[]): Promise<Map<string, VaultItem>> {
    const out = new Map<string, VaultItem>();
    const queue = [...new Set(itemIds)];
    const worker = async () => {
      for (let id = queue.shift(); id; id = queue.shift()) {
        try {
          out.set(id, await this.getItem(id));
        } catch {
          // Gone since the report was made.
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(6, queue.length) }, worker));
    return out;
  }

  async latestSeq(): Promise<number> {
    return (await this.call('GET', '/v1/account')).latestSeq;
  }

  /** A current ID token (for the realtime channel). */
  idToken(): Promise<string> {
    return this.token();
  }

  // ---- HTTP --------------------------------------------------------------------------------

  private requireSignedIn(): Session {
    if (!this.session) throw new CloudError('unauthenticated', 'Sign in first.');
    return this.session;
  }

  private requireUnlocked(): sc.Subkeys {
    this.requireSignedIn();
    if (!this.keys) throw new CloudError('vault_locked', 'Unlock the vault first.');
    return this.keys;
  }

  private token(): Promise<string> {
    const s = this.requireSignedIn();
    if (s.idToken && s.idTokenExpiresAt > Date.now()) return Promise.resolve(s.idToken);
    // One refresh at a time.
    this.refreshing ??= (async () => {
      try {
        const fresh = this.usesFirebase ? await this.firebaseRefresh(s) : await this.devSignIn(s.email);
        s.idToken = fresh.idToken;
        s.refreshToken = fresh.refreshToken ?? s.refreshToken;
        s.idTokenExpiresAt = fresh.expiresAt;
        await this.opts.store.save(s);
        return fresh.idToken;
      } finally {
        this.refreshing = null;
      }
    })();
    return this.refreshing;
  }

  private async call(
    method: string,
    path: string,
    body?: unknown,
    o: { needsDevice?: boolean; forgetIfRevoked?: boolean } = {},
  ): Promise<Json> {
    const needsDevice = o.needsDevice ?? true;
    const send = async () =>
      this.send(method, path, await this.token(), needsDevice ? this.session!.deviceId : null, body);
    try {
      try {
        return await send();
      } catch (e) {
        if (e instanceof CloudError && e.status === 401 && e.code === 'unauthenticated') {
          // The token was revoked or expired early: refresh once and retry.
          this.session!.idToken = null;
          return await send();
        }
        throw e;
      }
    } catch (e) {
      if (e instanceof CloudError && e.code === 'device_revoked' && (o.forgetIfRevoked ?? true)) {
        // Signed out from another device (FR-DEV-02): forget everything here.
        await this.forget();
        throw new CloudError('device_revoked', 'This device was signed out of Secapper. Sign in again.');
      }
      throw e;
    }
  }

  private async send(method: string, path: string, token: string, deviceId: string | null, body?: unknown): Promise<Json> {
    const headers: Record<string, string> = { Authorization: `Bearer ${token}` };
    if (deviceId) headers['X-Device-Id'] = deviceId;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    let res: Response;
    try {
      res = await this.http(this.api + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    } catch {
      throw new CloudError('offline', `Cannot reach the Secapper server at ${this.api}.`);
    }
    const text = await res.text();
    const json = text ? JSON.parse(text) : null;
    if (res.ok) return json;
    const err = json?.error;
    if (err) throw new CloudError(err.code ?? 'error', err.message ?? 'The server refused the request.', res.status, err.details);
    throw new CloudError('error', `The server answered ${res.status}.`, res.status);
  }

  private async putChunk(url: string, data: Uint8Array) {
    let res: Response;
    try {
      res = await this.http(url, {
        method: 'PUT',
        headers: { 'x-ms-blob-type': 'BlockBlob', 'Content-Type': 'application/octet-stream' },
        body: data as BodyInit,
      });
    } catch {
      throw new CloudError('offline', 'The connection was lost while uploading.');
    }
    // 409 = already stored by an earlier attempt; the server checks sizes on completion.
    if (!res.ok && res.status !== 409) throw new CloudError('upload_failed', `Uploading a piece of the file failed (${res.status}).`, res.status);
  }

  private async getChunk(url: string): Promise<Uint8Array> {
    let res: Response;
    try {
      res = await this.http(url);
    } catch {
      throw new CloudError('offline', 'The connection was lost while downloading.');
    }
    if (!res.ok) throw new CloudError('download_failed', `Downloading a piece of the file failed (${res.status}).`, res.status);
    return new Uint8Array(await res.arrayBuffer());
  }

  // ---- Sign-in providers ------------------------------------------------------------------

  private async devSignIn(email: string): Promise<AuthResult> {
    let res: Response;
    try {
      res = await this.http(`${this.api}/v1/dev/sign-in`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      });
    } catch {
      throw new CloudError('offline', `Cannot reach the Secapper server at ${this.api}.`);
    }
    if (res.status === 404) throw new CloudError('firebase_required', 'This server needs Firebase sign-in. Add the Firebase API key in settings.');
    if (!res.ok) throw new CloudError('invalid_email', 'Enter a valid email address.');
    const b = await res.json();
    return { userId: b.uid, email: b.email, idToken: b.idToken, refreshToken: null, expiresAt: Date.now() + (b.expiresIn - 60) * 1000 };
  }

  private async firebase(op: string, body: unknown): Promise<Json> {
    let res: Response;
    try {
      res = await this.http(`https://identitytoolkit.googleapis.com/v1/accounts:${op}?key=${this.opts.settings.firebaseApiKey}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
    } catch {
      throw new CloudError('offline', 'Cannot reach the sign-in service.');
    }
    return firebaseResult(res);
  }

  private async firebaseRefresh(s: Session): Promise<AuthResult> {
    if (!s.refreshToken) throw new CloudError('unauthenticated', 'Sign in again.');
    let res: Response;
    try {
      res = await this.http(`https://securetoken.googleapis.com/v1/token?key=${this.opts.settings.firebaseApiKey}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: s.refreshToken }).toString(),
      });
    } catch {
      throw new CloudError('offline', 'Cannot reach the sign-in service.');
    }
    const b = await firebaseResult(res);
    return {
      userId: b.user_id,
      email: s.email,
      idToken: b.id_token,
      refreshToken: b.refresh_token,
      expiresAt: Date.now() + (Number(b.expires_in) - 60) * 1000,
    };
  }
}

interface AuthResult {
  userId: string;
  email: string;
  idToken: string;
  refreshToken: string | null;
  expiresAt: number;
}

async function firebaseResult(res: Response): Promise<Json> {
  const body = await res.json().catch(() => ({}));
  if (res.ok) return body;
  const code = String(body?.error?.message ?? '').split(' ')[0]!;
  const messages: Record<string, string> = {
    EMAIL_EXISTS: 'An account with this email already exists. Sign in instead.',
    EMAIL_NOT_FOUND: 'Wrong email or password.',
    INVALID_PASSWORD: 'Wrong email or password.',
    INVALID_LOGIN_CREDENTIALS: 'Wrong email or password.',
    USER_DISABLED: 'This account has been disabled.',
    TOO_MANY_ATTEMPTS_TRY_LATER: 'Too many attempts. Wait a few minutes and try again.',
    WEAK_PASSWORD: 'Choose a longer password (at least 8 characters).',
    INVALID_EMAIL: 'Enter a valid email address.',
    TOKEN_EXPIRED: 'Sign in again.',
    INVALID_REFRESH_TOKEN: 'Sign in again.',
    USER_NOT_FOUND: 'Sign in again.',
  };
  throw new CloudError(code || 'auth_failed', messages[code] ?? 'Sign-in failed. Try again.', res.status);
}

function linkMap(upload: Json): Map<number, string> {
  return new Map(upload.links.map((l: Json) => [l.index, l.url] as [number, string]));
}

async function toItem(i: Json, keys: sc.Subkeys): Promise<VaultItem> {
  let name: string;
  let nameUnreadable = false;
  try {
    name = await sc.decryptName(keys.metadataKey, i.itemId, i.encName);
  } catch {
    name = '(name cannot be decrypted)';
    nameUnreadable = true;
  }
  const v = i.currentVersion ?? null;
  return {
    itemId: i.itemId,
    parentId: i.parentId ?? null,
    type: i.type,
    name,
    nameUnreadable,
    size: v?.size ?? 0,
    currentVersionId: v?.versionId ?? null,
    updatedAt: i.updatedAt,
    deletedAt: i.deletedAt ?? null,
    dedupHash: v?.dedupHash ?? null,
  };
}

// ---- Realtime ------------------------------------------------------------------------------

export interface RealtimeHandlers {
  onChanges?: (latestSeq: number) => void;
  onCommand?: (commandId: string, command: string) => void;
  /** A new or updated security alert on the account. */
  onAlert?: (alert: { alertId: string; kind: AlertKind; severity: Severity; summary: string }) => void;
  onSignedOut?: () => void;
  onConnection?: (connected: boolean) => void;
}

/**
 * The realtime channel (`/v1/realtime`): tells this device at once when something changed or a
 * command arrived. Reconnects with back-off; while disconnected the app refreshes on its own.
 */
export class RealtimeConnection {
  private ws: WebSocket | null = null;
  private stopped = true;
  private delay = 2000;
  private timer: ReturnType<typeof setTimeout> | null = null;
  connected = false;

  constructor(
    private readonly client: SecapperClient,
    private readonly handlers: RealtimeHandlers,
    private readonly WS: typeof WebSocket = globalThis.WebSocket,
  ) {}

  start() {
    if (!this.stopped) return;
    this.stopped = false;
    void this.connect();
  }

  stop() {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.ws?.close(1000);
    this.ws = null;
    this.setConnected(false);
  }

  private setConnected(v: boolean) {
    if (this.connected === v) return;
    this.connected = v;
    this.handlers.onConnection?.(v);
  }

  private async connect() {
    if (this.stopped) return;
    let token: string;
    try {
      token = await this.client.idToken();
    } catch {
      return this.retry();
    }
    const deviceId = this.client.deviceId;
    if (!deviceId || this.stopped) return;
    const url = this.client.apiUrl.replace(/^http/, 'ws') + '/v1/realtime';
    const ws = new this.WS(url);
    this.ws = ws;
    ws.onopen = () => ws.send(JSON.stringify({ type: 'auth', token, deviceId }));
    ws.onmessage = (ev) => {
      let msg: Json;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      switch (msg.type) {
        case 'ready':
          this.delay = 2000;
          this.setConnected(true);
          this.handlers.onChanges?.(msg.latestSeq);
          break;
        case 'changes':
          this.handlers.onChanges?.(msg.latestSeq);
          break;
        case 'command':
          if (msg.deviceId === deviceId) this.handlers.onCommand?.(msg.commandId, msg.command);
          break;
        case 'alert':
          this.handlers.onAlert?.({ alertId: msg.alertId, kind: msg.kind, severity: msg.severity, summary: msg.summary });
          break;
        case 'device_revoked':
          if (msg.deviceId === deviceId) this.handlers.onSignedOut?.();
          break;
      }
    };
    ws.onclose = (ev) => {
      if (this.ws === ws) this.ws = null;
      this.setConnected(false);
      if (ev.code === 4003) {
        this.stopped = true;
        this.handlers.onSignedOut?.();
        return;
      }
      this.retry();
    };
  }

  private retry() {
    if (this.stopped) return;
    this.timer = setTimeout(() => void this.connect(), this.delay);
    this.delay = Math.min(this.delay * 2, 60000);
  }
}
