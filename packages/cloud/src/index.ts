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
  /** Google OAuth client ID: turns on Sign in with Google (FR-ACC-02). Needs Firebase too. */
  googleClientId?: string | null;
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
  /** The password was right; the code from the authenticator app is needed next (completeMfaSignIn). */
  mfaRequired?: boolean;
}

/** Shown to the user to add Secapper to an authenticator app (FR-ACC-04). */
export interface MfaEnrollment {
  /** Base32 key to type into the app. */
  secretKey: string;
  /** otpauth:// link with the same key, for a QR code or a tap on the phone. */
  otpauthUrl: string;
  codeLength: number;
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
  /** The locked folder whose key encrypts this item, or null for the vault keys. */
  lockId: string | null;
  /** This folder has its own password (FR-LCK-02). */
  locked: boolean;
  /** In a locked folder that is not open: the name cannot be shown. */
  sealed: boolean;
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
  appVersion?: string;
  /** Approximate location: the country of the last request, when the host reports it. */
  lastCountry?: string;
  createdAt?: string;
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
  /** Locked folder the file belongs to (older offline copies: absent, meaning none). */
  lockId?: string | null;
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

/** Plain-language labels for activity types, shared by the desktop and phone screens. */
export const ACTIVITY_LABELS: Record<string, string> = {
  sign_in: 'Signed in',
  vault_open: 'Opened the vault',
  vault_open_failed: 'Wrong vault passphrase',
  upload: 'Uploaded a file',
  download: 'Downloaded a file',
  rename: 'Renamed an item',
  move: 'Moved an item',
  trash: 'Moved to trash',
  restore: 'Restored from trash',
  purge: 'Deleted for good',
  version_restore: 'Restored an older version',
  folder_lock: 'Locked a folder',
  folder_unlock: 'Unlocked a folder',
  folder_unlock_failed: 'Wrong folder password',
  local_lock: 'Locked a folder on the PC',
  local_unlock: 'Unlocked a folder on the PC',
  local_unlock_failed: 'Wrong password for a PC folder',
  threat_detected: 'Ransomware activity stopped',
  device_added: 'New device added',
  device_revoked: 'Device signed out',
  passphrase_changed: 'Changed the vault passphrase',
  recovery_used: 'Used the recovery key',
  mfa_changed: 'Changed two-step sign-in',
};

/** Activity types worth a warning colour in lists. */
export const WARNING_ACTIVITY = new Set(['vault_open_failed', 'folder_unlock_failed', 'local_unlock_failed', 'threat_detected', 'device_revoked', 'recovery_used']);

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
  mfaEnabled: boolean;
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

/** How long an opened locked folder stays open without use (FR-LCK-03). */
export const FOLDER_IDLE_MS = 5 * 60 * 1000;

function checkFolderPassword(password: string) {
  if (password.length < 8) throw new CloudError('weak_password', 'Use a folder password of at least 8 characters.');
}

interface OpenFolder {
  folderKey: Uint8Array;
  keys: sc.Subkeys;
  timer: ReturnType<typeof setTimeout> | null;
}

/** Base words of the most common passwords (FR-VLT-01). Same list as CommonPassphrases in SecApper.Cloud. */
const COMMON_WORDS = new Set(["password", "passw0rd", "qwerty", "qwertyuiop", "asdfghjkl", "zxcvbnm", "qazwsx", "1q2w3e4r", "iloveyou", "sunshine", "princess", "football", "baseball", "cricket", "welcome", "letmein", "monkey", "dragon", "master", "superman", "batman", "trustno1", "trustno", "admin", "administrator", "secapper", "secret", "pakistan", "lahore", "karachi", "islamabad", "starwars", "whatever", "computer", "internet", "freedom", "shadow", "abc", "abcdef", "abcdefghij", "hello", "hellohello", "loveyou", "mypassword", "changeme", "default", "vault", "myvault", "passphrase", "mypassphrase"]);

/**
 * True for a passphrase built on a well-known password: a common word with digits or symbols
 * added ("Password@2026"), a keyboard run, one repeated character, or a counting sequence.
 */
export function isCommonPassphrase(p: string): boolean {
  const lower = p.toLowerCase().replace(/\s+/g, '');
  const whole = lower.replace(/[^a-z0-9]/g, '');
  const core = lower.replace(/[^a-z0-9]+$/, '').replace(/[0-9]+$/, '').replace(/[^a-z0-9]/g, '');
  if (core.length === 0 || COMMON_WORDS.has(core) || COMMON_WORDS.has(whole)) return true;
  if (/^(.)\1+$/.test(lower)) return true;
  const digits = lower.replace(/[^0-9]/g, '');
  if (digits === lower && ('01234567890123456789'.includes(lower) || '98765432109876543210'.includes(lower))) return true;
  return false;
}

function checkPassphrase(passphrase: string) {
  if (passphrase.length < 10) {
    throw new CloudError('weak_passphrase', 'Use a vault passphrase of at least 10 characters. A few random words work well.');
  }
  if (isCommonPassphrase(passphrase)) {
    throw new CloudError('weak_passphrase', 'That passphrase is too common and easy to guess. A few random words work well.');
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
  private readonly openFolders = new Map<string, OpenFolder>();
  /** Wrong folder passwords on this device: attempts and when the next is allowed (FR-LCK-04). */
  private readonly folderFailures = new Map<string, { count: number; until: number }>();
  private vaultSetUp: boolean | null = null;
  private refreshing: Promise<string> | null = null;
  /** Password step passed, waiting for the authenticator code. */
  private pendingMfa: PendingMfa | null = null;
  /** Enrolment started, waiting for the first code. */
  private enrolling: string | null = null;
  private readonly listeners = new Map<string, Set<() => void>>();

  constructor(private readonly opts: ClientOptions) {
    this.api = opts.settings.apiUrl.replace(/\/+$/, '');
    this.http = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  get usesFirebase() {
    return !!this.opts.settings.firebaseApiKey;
  }
  get usesGoogle() {
    return this.usesFirebase && !!this.opts.settings.googleClientId;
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

  /** 'signedOut' (by the user or from another device), 'locked', 'unlocked', 'transfersPaused', 'transfersResumed'. */
  on(event: 'signedOut' | 'locked' | 'unlocked' | 'transfersPaused' | 'transfersResumed', fn: () => void): () => void {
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
    const first = await this.passwordStep(email, password);
    if ('pending' in first) {
      this.pendingMfa = first.pending;
      return { signedIn: false, needsEmailVerification: false, vaultSetUp: false, mfaRequired: true };
    }
    return this.completeSignIn(first);
  }

  /**
   * Sign in with Google (FR-ACC-02), given the ID token Google returned to the app. A new Google
   * user gets a Secapper account like with email; two-step sign-in applies as usual.
   */
  async signInWithGoogle(googleIdToken: string): Promise<SignInResult> {
    const first = await this.googleStep(googleIdToken);
    if ('pending' in first) {
      this.pendingMfa = first.pending;
      return { signedIn: false, needsEmailVerification: false, vaultSetUp: false, mfaRequired: true };
    }
    return this.completeSignIn(first);
  }

  private async googleStep(googleIdToken: string): Promise<AuthResult | { pending: PendingMfa }> {
    if (!this.usesFirebase) throw new CloudError('not_available', 'Google sign-in needs Firebase sign-in to be set up.');
    const r = await this.firebase('signInWithIdp', {
      postBody: `id_token=${encodeURIComponent(googleIdToken)}&providerId=google.com`,
      requestUri: 'http://localhost',
      returnSecureToken: true,
      returnIdpCredential: true,
    });
    if (r.mfaPendingCredential) {
      const totp = (r.mfaInfo ?? []).find((m: Json) => m.totpInfo !== undefined);
      if (!totp) throw new CloudError('mfa_unsupported', 'This account uses a second step this app does not support.');
      return { pending: { credential: String(r.mfaPendingCredential), enrollmentId: String(totp.mfaEnrollmentId), email: String(r.email ?? '') } };
    }
    return { userId: r.localId, email: r.email, idToken: r.idToken, refreshToken: r.refreshToken, expiresAt: Date.now() + (Number(r.expiresIn) - 60) * 1000 };
  }

  /**
   * Deletes the account (FR-ACC-06). Every device is signed out now; the server deletes all data
   * and stored files within 30 days. Needs a fresh sign-in: the password, or a Google ID token,
   * and a code when two-step sign-in is on.
   */
  async deleteAccount(proof: { password: string } | { googleIdToken: string }, code?: string): Promise<void> {
    const s = this.requireSignedIn();
    let step = 'password' in proof ? await this.passwordStep(s.email, proof.password) : await this.googleStep(proof.googleIdToken);
    if ('pending' in step) {
      if (!code) throw new CloudError('mfa_required', 'Enter the code from your authenticator app too.');
      step = await this.mfaStep(step.pending, code);
    }
    if (step.userId !== s.userId) throw new CloudError('wrong_account', 'That is a different account.');
    await this.adoptTokens({ idToken: step.idToken, refreshToken: step.refreshToken });
    await this.call('DELETE', '/v1/account', undefined, { needsDevice: false });
    await this.forget();
  }

  /** Second sign-in step: the 6-digit code from the authenticator app. */
  async completeMfaSignIn(code: string): Promise<SignInResult> {
    const p = this.pendingMfa;
    if (!p) throw new CloudError('mfa_expired', 'Sign in with your password again.');
    const auth = await this.mfaStep(p, code);
    this.pendingMfa = null;
    return this.completeSignIn(auth);
  }

  /** Starts turning on two-step sign-in. Show the key, then call finishMfaEnrollment with a code. */
  async startMfaEnrollment(): Promise<MfaEnrollment> {
    const s = this.requireSignedIn();
    const r = this.usesFirebase
      ? await this.firebaseV2('mfaEnrollment:start', { idToken: await this.token(), totpEnrollmentInfo: {} })
      : await this.devAuth('/mfa/enroll/start', {}, await this.token());
    const info = r.totpSessionInfo;
    this.enrolling = String(info.sessionInfo);
    const secretKey = String(info.sharedSecretKey);
    return {
      secretKey,
      otpauthUrl: `otpauth://totp/Secapper:${encodeURIComponent(s.email)}?secret=${secretKey}&issuer=Secapper&digits=${info.verificationCodeLength ?? 6}&period=${info.periodSec ?? 30}`,
      codeLength: Number(info.verificationCodeLength ?? 6),
    };
  }

  async finishMfaEnrollment(code: string): Promise<void> {
    if (!this.enrolling) throw new CloudError('mfa_expired', 'Start setting up two-step sign-in again.');
    const verify = { sessionInfo: this.enrolling, verificationCode: code.trim() };
    const r = this.usesFirebase
      ? await this.firebaseV2('mfaEnrollment:finalize', { idToken: await this.token(), displayName: 'Authenticator app', totpVerificationInfo: verify })
      : await this.devAuth('/mfa/enroll/finalize', verify, await this.token());
    this.enrolling = null;
    await this.adoptTokens(r);
    await this.call('GET', '/v1/account', undefined, { needsDevice: false }); // records mfa_changed
  }

  /** Turns two-step sign-in off. Needs the password and a current code again (FR-ACC-04). */
  async disableMfa(password: string, code: string): Promise<void> {
    const s = this.requireSignedIn();
    const first = await this.passwordStep(s.email, password);
    if (!('pending' in first)) throw new CloudError('mfa_off', 'Two-step sign-in is already off.');
    const fresh = await this.mfaStep(first.pending, code);
    const r = this.usesFirebase
      ? await this.firebaseV2('mfaEnrollment:withdraw', { idToken: fresh.idToken, mfaEnrollmentId: first.pending.enrollmentId })
      : await this.devAuth('/mfa/withdraw', { mfaEnrollmentId: first.pending.enrollmentId }, fresh.idToken);
    await this.adoptTokens(r);
    await this.call('GET', '/v1/account', undefined, { needsDevice: false });
  }

  private async passwordStep(email: string, password: string): Promise<AuthResult | { pending: PendingMfa }> {
    const r = this.usesFirebase
      ? await this.firebase('signInWithPassword', { email, password, returnSecureToken: true })
      : await this.devSignInRaw(email);
    if (r.mfaPendingCredential) {
      const totp = (r.mfaInfo ?? []).find((m: Json) => m.totpInfo !== undefined) ?? r.mfaInfo?.[0];
      if (!totp) throw new CloudError('mfa_unsupported', 'This account uses a second step this app does not support.');
      return { pending: { credential: String(r.mfaPendingCredential), enrollmentId: String(totp.mfaEnrollmentId), email } };
    }
    return this.usesFirebase
      ? { userId: r.localId, email: r.email, idToken: r.idToken, refreshToken: r.refreshToken, expiresAt: Date.now() + (Number(r.expiresIn) - 60) * 1000 }
      : devAuthResult(r);
  }

  private async mfaStep(p: PendingMfa, code: string): Promise<AuthResult> {
    const c = code.replace(/\s/g, '');
    if (!/^\d{6,8}$/.test(c)) throw new CloudError('invalid_code', 'Enter the 6-digit code from your authenticator app.');
    if (this.usesFirebase) {
      const r = await this.firebaseV2('mfaSignIn:finalize', {
        mfaPendingCredential: p.credential,
        mfaEnrollmentId: p.enrollmentId,
        totpVerificationInfo: { verificationCode: c },
      });
      const claims = jwtClaims(r.idToken);
      return { userId: String(claims.user_id ?? claims.sub), email: String(claims.email ?? p.email), idToken: r.idToken, refreshToken: r.refreshToken, expiresAt: Number(claims.exp) * 1000 - 60_000 };
    }
    return devAuthResult(await this.devAuth('/mfa/sign-in', { mfaPendingCredential: p.credential, mfaEnrollmentId: p.enrollmentId, verificationCode: c }));
  }

  /** New tokens after a change to the account's sign-in factors. */
  private async adoptTokens(r: Json) {
    const s = this.requireSignedIn();
    if (!r?.idToken) return;
    s.idToken = r.idToken;
    s.refreshToken = r.refreshToken ?? s.refreshToken;
    const exp = Number(jwtClaims(r.idToken).exp);
    s.idTokenExpiresAt = Number.isFinite(exp) ? exp * 1000 - 60_000 : Date.now() + 50 * 60_000;
    await this.opts.store.save(s);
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
    this.closeAllFolders();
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
      for (const i of page.data) items.push(await toItem(i, this.keysOrNull(i.lockId) ?? (i.lockId ? null : keys)));
      cursor = page.nextCursor;
    } while (cursor);
    return items.sort((a, b) =>
      a.type !== b.type ? (a.type === 'folder' ? -1 : 1) : a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }),
    );
  }

  async getItem(itemId: string): Promise<VaultItem> {
    this.requireUnlocked();
    return this.itemFrom(await this.call('GET', `/v1/items/${itemId}`));
  }

  async createFolder(parentId: string | null, name: string): Promise<VaultItem> {
    const keys = this.keysFor(await this.contextOf(parentId));
    const itemId = crypto.randomUUID();
    const encName = await sc.encryptName(keys.metadataKey, itemId, checkName(name));
    return this.itemFrom(await this.call('POST', '/v1/items/folders', { itemId, parentId, encName }));
  }

  async rename(itemId: string, name: string): Promise<VaultItem> {
    const raw = await this.call('GET', `/v1/items/${itemId}`);
    const keys = this.keysFor(raw.lockId);
    const encName = await sc.encryptName(keys.metadataKey, itemId, checkName(name));
    return this.itemFrom(await this.call('PATCH', `/v1/items/${itemId}`, { encName }));
  }

  /** Moves within the vault or within one locked folder; not across a lock (code `lock_boundary`). */
  async move(itemId: string, parentId: string | null): Promise<VaultItem> {
    this.requireUnlocked();
    return this.itemFrom(await this.call('PATCH', `/v1/items/${itemId}`, { parentId }));
  }

  // ---- Locked folders (spec 6, FR-LCK-02..06) ---------------------------------------------

  /** Puts a password on a folder. Everything inside is re-encrypted with the folder's own key. */
  async lockFolder(folderId: string, password: string): Promise<VaultItem> {
    checkFolderPassword(password);
    const vaultKeys = this.requireUnlocked();
    const raw = await this.call('GET', `/v1/items/${folderId}`);
    if (raw.type !== 'folder') throw new CloudError('not_a_folder', 'Only folders can be locked.');
    if (raw.lock) throw new CloudError('already_locked', 'This folder is already locked.');
    if (raw.lockId) throw new CloudError('inside_locked', 'This folder is inside a locked folder already.');
    const bundle = await this.bundle();
    const { lock, folderKey } = await sc.createFolderLock(folderId, password, bundle.recoveryPublicKey);
    const folderKeys = await sc.deriveSubkeys(folderKey);
    const rewrap = await this.rewrap(folderId, vaultKeys, folderKeys);
    const item = await this.call('PUT', `/v1/items/${folderId}/lock`, { lock, rewrap });
    this.keepOpen(folderId, folderKey, folderKeys);
    return this.itemFrom(item);
  }

  /** Opens a locked folder on this device (FR-LCK-02). After 5 wrong passwords, waits grow from 30 s to 15 min. */
  async openFolder(folderId: string, password: string): Promise<void> {
    this.requireUnlocked();
    const f = this.folderFailures.get(folderId);
    if (f && f.until > Date.now()) {
      throw new CloudError('too_many_attempts', `Too many wrong passwords. Try again in ${Math.ceil((f.until - Date.now()) / 1000)} seconds.`);
    }
    const raw = await this.call('GET', `/v1/items/${folderId}`);
    if (!raw.lock) throw new CloudError('not_locked', 'This folder is not locked.');
    let folderKey: Uint8Array;
    try {
      folderKey = await sc.openFolderLock(folderId, raw.lock, password);
    } catch (e) {
      if (!(e instanceof sc.DecryptError)) throw e;
      const count = (f?.count ?? 0) + 1;
      const wait = count < 5 ? 0 : Math.min(15 * 60_000, 30_000 * 2 ** (count - 5));
      this.folderFailures.set(folderId, { count, until: Date.now() + wait });
      this.report('folder_unlock_failed', { itemId: folderId });
      throw new CloudError('wrong_folder_password', 'Wrong folder password.');
    }
    this.folderFailures.delete(folderId);
    this.keepOpen(folderId, folderKey, await sc.deriveSubkeys(folderKey));
    this.report('folder_unlock', { itemId: folderId });
  }

  /** Opens a locked folder with the recovery key and sets a new folder password (FR-LCK-05). */
  async recoverFolder(folderId: string, recoveryKey: string, newPassword: string): Promise<void> {
    checkFolderPassword(newPassword);
    this.requireUnlocked();
    const raw = await this.call('GET', `/v1/items/${folderId}`);
    if (!raw.lock) throw new CloudError('not_locked', 'This folder is not locked.');
    let folderKey: Uint8Array;
    try {
      const pair = await sc.openRecoveryKeyPair(this.session!.userId, await this.bundle(), recoveryKey);
      folderKey = await sc.openFolderWithRecovery(folderId, raw.lock, pair);
      pair.privateRaw.fill(0);
    } catch (e) {
      if (e instanceof sc.DecryptError) throw new CloudError('wrong_recovery_key', 'This recovery key does not belong to this vault.');
      throw new CloudError('bad_recovery_key', (e as Error).message);
    }
    const lock = await sc.relockFolder(folderId, folderKey, newPassword, raw.lock.sealedFolderKey);
    await this.call('PUT', `/v1/items/${folderId}/lock`, { lock });
    this.folderFailures.delete(folderId);
    this.keepOpen(folderId, folderKey, await sc.deriveSubkeys(folderKey));
    this.report('recovery_used', { itemId: folderId });
  }

  /** New password for an open locked folder. */
  async changeFolderPassword(folderId: string, newPassword: string): Promise<void> {
    checkFolderPassword(newPassword);
    const open = this.requireOpen(folderId);
    const raw = await this.call('GET', `/v1/items/${folderId}`);
    const lock = await sc.relockFolder(folderId, open.folderKey, newPassword, raw.lock.sealedFolderKey);
    await this.call('PUT', `/v1/items/${folderId}/lock`, { lock });
  }

  /** Removes the password from an open locked folder (FR-LCK-06). */
  async removeFolderLock(folderId: string): Promise<VaultItem> {
    const open = this.requireOpen(folderId);
    const rewrap = await this.rewrap(folderId, open.keys, this.requireUnlocked());
    const item = await this.call('DELETE', `/v1/items/${folderId}/lock`, { rewrap });
    this.closeFolder(folderId);
    return this.itemFrom(item);
  }

  isFolderOpen(folderId: string): boolean {
    return this.openFolders.has(folderId);
  }

  /** Closes a locked folder on this device; its key is wiped. */
  closeFolder(folderId: string): void {
    const f = this.openFolders.get(folderId);
    if (!f) return;
    if (f.timer) clearTimeout(f.timer);
    f.folderKey.fill(0);
    f.keys.fileKeyWrapKey.fill(0);
    f.keys.metadataKey.fill(0);
    f.keys.dedupKey.fill(0);
    this.openFolders.delete(folderId);
  }

  closeAllFolders(): void {
    for (const id of [...this.openFolders.keys()]) this.closeFolder(id);
  }

  /**
   * A new recovery key (FR-VLT-07). The old one stops working. Every locked folder must be open,
   * because its key is sealed again for the new recovery key. Returns the new key, shown once.
   */
  async replaceRecoveryKey(): Promise<string> {
    this.requireUnlocked();
    const locked = await this.lockedFolders();
    const closed = locked.filter((id) => !this.openFolders.has(id));
    if (closed.length) {
      throw new CloudError('folders_closed', `Open your locked folders first (${closed.length} still closed): their keys are sealed again for the new recovery key.`);
    }
    const fresh = await sc.replaceRecoveryKey(
      this.session!.userId,
      this.masterKey!,
      locked.map((id) => ({ itemId: id, folderKey: this.openFolders.get(id)!.folderKey })),
    );
    await this.call('PUT', '/v1/account/keys/recovery', fresh.request, { needsDevice: false });
    await this.reportPosture({ recoveryKeyConfirmed: false });
    return fresh.recoveryKeyText;
  }

  /** IDs of every locked folder (trash included). */
  private async lockedFolders(): Promise<string[]> {
    const ids: string[] = [];
    const walk = async (parentId: string | null, trashed: boolean) => {
      let cursor: string | null = null;
      do {
        const q = new URLSearchParams({ limit: '500' });
        if (trashed) q.set('trashed', 'true');
        else if (parentId) q.set('parentId', parentId);
        if (cursor) q.set('cursor', cursor);
        const page = await this.call('GET', `/v1/items?${q}`);
        for (const i of page.data) {
          if (i.lock) ids.push(i.itemId);
          // Locks are not nested, so there is no need to look inside a locked folder.
          else if (i.type === 'folder' && !trashed) await walk(i.itemId, false);
        }
        cursor = page.nextCursor;
      } while (cursor);
    };
    await walk(null, false);
    await walk(null, true);
    return [...new Set(ids)];
  }

  /** Every name and file key inside a folder, decrypted with `from` and encrypted again with `to`. */
  private async rewrap(folderId: string, from: sc.Subkeys, to: sc.Subkeys) {
    const keys = await this.call('GET', `/v1/items/${folderId}/subtree-keys`);
    const items = [];
    for (const i of keys.items as { itemId: string; encName: string }[]) {
      let name: string;
      try {
        name = await sc.decryptName(from.metadataKey, i.itemId, i.encName);
      } catch {
        throw new CloudError('unreadable', 'An item inside cannot be decrypted, so the folder was not changed.');
      }
      items.push({ itemId: i.itemId, encName: await sc.encryptName(to.metadataKey, i.itemId, name) });
    }
    const versions = [];
    for (const v of keys.versions as { versionId: string; wrappedFileKey: string }[]) {
      const fk = await sc.unwrapFileKey(from.fileKeyWrapKey, v.versionId, v.wrappedFileKey);
      versions.push({ versionId: v.versionId, wrappedFileKey: await sc.wrapFileKey(to.fileKeyWrapKey, v.versionId, fk) });
      fk.fill(0);
    }
    return { items, versions };
  }

  private keepOpen(folderId: string, folderKey: Uint8Array, keys: sc.Subkeys) {
    this.closeFolder(folderId);
    this.openFolders.set(folderId, { folderKey, keys, timer: null });
    this.touchFolder(folderId);
  }

  /** Each use keeps an open folder open for another FOLDER_IDLE_MS. */
  private touchFolder(folderId: string) {
    const f = this.openFolders.get(folderId);
    if (!f) return;
    if (f.timer) clearTimeout(f.timer);
    f.timer = setTimeout(() => this.closeFolder(folderId), FOLDER_IDLE_MS);
    (f.timer as { unref?: () => void }).unref?.();
  }

  private requireOpen(folderId: string): OpenFolder {
    this.requireUnlocked();
    const f = this.openFolders.get(folderId);
    if (!f) throw new CloudError('folder_locked', 'Open the locked folder first.');
    this.touchFolder(folderId);
    return f;
  }

  /** Keys for items of a lock context (null: the vault). Throws if that locked folder is not open. */
  private keysFor(lockId: string | null): sc.Subkeys {
    return lockId ? this.requireOpen(lockId).keys : this.requireUnlocked();
  }

  private keysOrNull(lockId: string | null | undefined): sc.Subkeys | null {
    if (!lockId) return this.keys;
    const f = this.openFolders.get(lockId);
    if (f) this.touchFolder(lockId);
    return f?.keys ?? null;
  }

  /** The lock context for new items in a folder. */
  private async contextOf(parentId: string | null): Promise<string | null> {
    if (!parentId) return null;
    const p = await this.call('GET', `/v1/items/${parentId}`);
    return p.lock ? p.itemId : (p.lockId ?? null);
  }

  private itemFrom(raw: Json): Promise<VaultItem> {
    return toItem(raw, this.keysOrNull(raw.lockId));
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
  async dedupHashOf(file: Blob, keys: sc.Subkeys = this.requireUnlocked()): Promise<string> {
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
    const keys = this.keysFor(
      baseVersionId ? ((await this.call('GET', `/v1/items/${itemId}`)).lockId ?? null) : await this.contextOf(parentId),
    );
    if (file.size > MAX_FILE_SIZE) throw new CloudError('file_too_large', 'Files can be up to 2 GB.');
    const versionId = crypto.randomUUID();
    const fileKey = sc.randomBytes(32);
    try {
      const size = file.size;
      const chunkCount = sc.chunkCountFor(size);
      const dedupHash = await this.dedupHashOf(file, keys);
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
        await this.piece(() => this.putChunk(links.get(i)!, sealed));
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
    const lockId: string | null = (await this.call('GET', `/v1/items/${itemId}`)).lockId ?? null;
    this.keysFor(lockId); // a closed locked folder: stop before downloading anything
    const chunks: Uint8Array[] = [];
    let from = 0;
    let count = 1;
    let meta: Json = null;
    while (from < count) {
      const page = await this.call('GET', `/v1/items/${itemId}/versions/${versionId}/download?from=${from}`);
      meta ??= page;
      count = page.chunkCount;
      for (const link of page.chunks) {
        chunks[link.index] = await this.piece(() => this.getChunk(link.url));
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
      lockId,
    };
  }

  /** Decrypts a stored version. Refuses missing, reordered or changed chunks. */
  async open(sealed: SealedVersion, type = 'application/octet-stream'): Promise<Blob> {
    const keys = this.keysFor(sealed.lockId ?? null);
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
    this.requireUnlocked();
    const keys = this.keysFor((await this.call('GET', `/v1/items/${itemId}`)).lockId ?? null);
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
      appVersion: d.appVersion,
      lastCountry: d.lastCountry,
      createdAt: d.createdAt,
    }));
  }

  /** Renames one of the user's devices (FR-DEV-04). */
  async renameDevice(deviceId: string, name: string): Promise<void> {
    const n = name.trim();
    if (!n || n.length > 80) throw new CloudError('bad_name', 'Use a device name of 1 to 80 characters.');
    await this.call('PATCH', `/v1/devices/${encodeURIComponent(deviceId)}`, { name: n });
  }

  /**
   * Signs another device out (FR-DEV-02): it deletes its stored keys the next time it connects.
   * Signing out this device itself is signOut().
   */
  async signOutDevice(deviceId: string): Promise<void> {
    await this.call('DELETE', `/v1/devices/${encodeURIComponent(deviceId)}`);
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
    return {
      email: a.email,
      quotaBytes: a.quotaBytes,
      usedBytes: a.usedBytes,
      latestSeq: a.latestSeq,
      aiFeatures: a.aiFeatures,
      posture: a.posture ?? {},
      mfaEnabled: a.mfaEnabled === true,
    };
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
        const fresh = this.usesFirebase ? await this.firebaseRefresh(s) : await this.devRefresh(s);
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

  // ---- Pausing and resuming transfers (FR-FIL-06) ------------------------------------------
  // Files move in 4 MB pieces. Pausing holds every running upload and download before its next
  // piece; a lost connection is retried piece by piece, so nothing starts again from the beginning.

  private paused = false;
  private resumeWaiters: (() => void)[] = [];

  get transfersPaused() {
    return this.paused;
  }

  pauseTransfers() {
    if (this.paused) return;
    this.paused = true;
    this.emit('transfersPaused');
  }

  resumeTransfers() {
    if (!this.paused) return;
    this.paused = false;
    const waiting = this.resumeWaiters.splice(0);
    waiting.forEach((w) => w());
    this.emit('transfersResumed');
  }

  private async whileNotPaused() {
    while (this.paused) await new Promise<void>((r) => this.resumeWaiters.push(r));
  }

  /** Waits between retries of one piece; the test suite shortens it. */
  static retryDelaysMs = [1000, 2000, 4000, 8000, 15000, 30000, 30000, 30000, 30000];

  /** One piece of a transfer: waits while paused, and retries a lost connection or a server hiccup. */
  private async piece<T>(fn: () => Promise<T>): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      await this.whileNotPaused();
      try {
        return await fn();
      } catch (e) {
        const retriable = e instanceof CloudError && (e.code === 'offline' || (e.status ?? 0) >= 500 || e.status === 429);
        const delay = SecapperClient.retryDelaysMs[attempt];
        if (!retriable || delay === undefined) throw e;
        await new Promise((r) => setTimeout(r, delay));
      }
    }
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
    const r = await this.devSignInRaw(email);
    if (r.mfaPendingCredential) throw new CloudError('mfa_required', 'Enter the code from your authenticator app.');
    return devAuthResult(r);
  }

  private async devSignInRaw(email: string): Promise<Json> {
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
    if (res.status === 429) throw new CloudError('rate_limited', 'Too many sign-in attempts. Wait a minute and try again.', 429);
    if (!res.ok) throw new CloudError('invalid_email', 'Enter a valid email address.');
    return res.json();
  }

  /** The development server's copy of the Firebase sign-in steps (AUTH_MODE=dev). */
  private async devAuth(path: string, body: unknown, idToken?: string): Promise<Json> {
    let res: Response;
    try {
      res = await this.http(`${this.api}/v1/dev${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...(idToken ? { Authorization: `Bearer ${idToken}` } : {}) },
        body: JSON.stringify(body),
      });
    } catch {
      throw new CloudError('offline', `Cannot reach the Secapper server at ${this.api}.`);
    }
    const b = await res.json().catch(() => ({}));
    if (!res.ok) throw new CloudError(b?.error?.code ?? 'auth_failed', b?.error?.message ?? 'Sign-in failed. Try again.', res.status);
    return b;
  }

  private async devRefresh(s: Session): Promise<AuthResult> {
    if (!s.refreshToken) return this.devSignIn(s.email);
    return devAuthResult(await this.devAuth('/refresh', { refreshToken: s.refreshToken }));
  }

  private async firebaseV2(op: string, body: unknown): Promise<Json> {
    let res: Response;
    try {
      res = await this.http(`https://identitytoolkit.googleapis.com/v2/accounts/${op}?key=${this.opts.settings.firebaseApiKey}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
    } catch {
      throw new CloudError('offline', 'Cannot reach the sign-in service.');
    }
    return firebaseResult(res);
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

interface PendingMfa {
  credential: string;
  enrollmentId: string;
  email: string;
}

function devAuthResult(b: Json): AuthResult {
  return { userId: b.uid, email: b.email, idToken: b.idToken, refreshToken: b.refreshToken ?? null, expiresAt: Date.now() + (b.expiresIn - 60) * 1000 };
}

/** Claims of a JWT, read without checking it (the server checks it). */
function jwtClaims(token: string): Json {
  try {
    const part = token.split('.')[1]!.replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(atob(part + '='.repeat((4 - (part.length % 4)) % 4)));
  } catch {
    return {};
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
    INVALID_MFA_PENDING_CREDENTIAL: 'This sign-in took too long. Sign in with your password again.',
    INVALID_CODE: 'That code is not right. Enter the current code from your authenticator app.',
    MISSING_CODE: 'Enter the code from your authenticator app.',
    UNVERIFIED_EMAIL: 'Verify your email address before turning on two-step sign-in.',
    CREDENTIAL_TOO_OLD_LOGIN_AGAIN: 'Sign in again to change two-step sign-in.',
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

/** `keys` is null for an item of a locked folder that is not open: its name stays hidden. */
async function toItem(i: Json, keys: sc.Subkeys | null): Promise<VaultItem> {
  let name: string;
  let nameUnreadable = false;
  if (!keys) {
    name = 'Locked';
  } else {
    try {
      name = await sc.decryptName(keys.metadataKey, i.itemId, i.encName);
    } catch {
      name = '(name cannot be decrypted)';
      nameUnreadable = true;
    }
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
    lockId: i.lockId ?? null,
    locked: !!i.lock,
    sealed: !keys,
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
