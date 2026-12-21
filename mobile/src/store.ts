// App state and the actions the screens call.
import { reactive } from 'vue';
import { googleIdToken } from './lib/google';
import { CloudError, RealtimeConnection, SecapperClient, type VaultItem } from '@secapper/cloud';
import * as offline from './lib/offline';
import {
  type AppSettings,
  appVersion,
  biometry,
  clearSharedCopies,
  confirmWithBiometrics,
  deviceName,
  firebaseApiKey,
  forgetVaultKey,
  loadSettings,
  onAppActive,
  recallVaultKey,
  rememberVaultKey,
  saveSettings,
  secureSessionStore,
} from './lib/platform';

export type Screen = 'loading' | 'signIn' | 'setUp' | 'unlock' | 'vault';
export type Tab = 'files' | 'activity' | 'insights' | 'settings' | 'offline' | 'trash';

export interface Toast {
  id: number;
  kind: 'info' | 'success' | 'error';
  text: string;
}

export const state = reactive({
  screen: 'loading' as Screen,
  tab: 'files' as Tab,
  email: null as string | null,
  settings: null as AppSettings | null,
  biometryLabel: 'Fingerprint',
  biometryAvailable: false,
  live: false,
  /** Bumped when the cloud says something changed: open lists reload. */
  changeCount: 0,
  toasts: [] as Toast[],
  /** Shown once after vault setup; the user must confirm they saved it. */
  recoveryKey: null as string | null,
  /** Bumped when a security alert arrives: the Activity and Insights screens reload. */
  alertCount: 0,
  /** FR-FIL-06: uploads and downloads wait before their next piece. */
  transfersPaused: false,
});

let client: SecapperClient | null = null;
let realtime: RealtimeConnection | null = null;
let leftAt: number | null = null;
let toastId = 0;

export function cloud(): SecapperClient {
  if (!client) throw new Error('Not started');
  return client;
}

export function toast(text: string, kind: Toast['kind'] = 'info') {
  const t = { id: ++toastId, kind, text };
  state.toasts.push(t);
  setTimeout(() => {
    const i = state.toasts.indexOf(t);
    if (i >= 0) state.toasts.splice(i, 1);
  }, kind === 'error' ? 6000 : 3500);
}

/** Runs an action and shows its error as a message. Returns undefined if it failed. */
export async function attempt<T>(fn: () => Promise<T>): Promise<T | undefined> {
  try {
    return await fn();
  } catch (e) {
    toast(e instanceof Error ? e.message : String(e), 'error');
    return undefined;
  }
}

/** Runs an action and says whether it worked (errors are shown as a toast). Use this when the action returns nothing. */
export async function succeeded(fn: () => Promise<unknown>): Promise<boolean> {
  try {
    await fn();
    return true;
  } catch (e) {
    toast(e instanceof Error ? e.message : String(e), 'error');
    return false;
  }
}

async function makeClient(settings: AppSettings) {
  client = new SecapperClient({
    settings: { apiUrl: settings.apiUrl, firebaseApiKey },
    store: secureSessionStore,
    deviceName: await deviceName(),
    platform: 'android',
    appVersion,
  });
  await client.init();
  client.on('signedOut', () => {
    stopRealtime();
    state.email = null;
    state.screen = 'signIn';
  });
  client.on('locked', () => {
    stopRealtime();
    if (state.screen === 'vault') state.screen = 'unlock';
  });
  state.transfersPaused = client.transfersPaused;
  client.on('transfersPaused', () => (state.transfersPaused = true));
  client.on('transfersResumed', () => (state.transfersPaused = false));
  client.on('unlocked', () => {
    startRealtime();
    void runPendingCommands();
  });
}

// ---- Start-up ------------------------------------------------------------------------

export async function start() {
  state.settings = await loadSettings();
  const b = await biometry().catch(() => null);
  state.biometryAvailable = !!b?.available || !!b?.deviceSecure;
  state.biometryLabel = b?.label ?? 'Fingerprint';
  await clearSharedCopies();
  await makeClient(state.settings);
  onAppActive(onActive);
  await route();
}

async function route() {
  const c = cloud();
  if (!c.isSignedIn) {
    state.screen = 'signIn';
    return;
  }
  let status;
  try {
    status = await c.status();
  } catch (e) {
    toast((e as Error).message, 'error');
    status = { vaultSetUp: true, email: null };
  }
  state.email = status.email;
  if (state.recoveryKey) state.screen = 'setUp';
  else state.screen = !status.vaultSetUp ? 'setUp' : c.isUnlocked ? 'vault' : 'unlock';
}

// ---- Auto-lock (architecture.md 5.4) ---------------------------------------------------

function onActive(active: boolean) {
  const c = client;
  if (!c) return;
  if (!active) {
    leftAt = Date.now();
    stopRealtime();
    if (state.settings?.lockAfterSeconds === 0) c.lock();
    return;
  }
  const away = leftAt ? (Date.now() - leftAt) / 1000 : 0;
  leftAt = null;
  if (c.isUnlocked && away >= (state.settings?.lockAfterSeconds ?? 60)) c.lock();
  if (c.isUnlocked) {
    startRealtime();
    state.changeCount++; // catch up on what happened while away
    void runPendingCommands();
  }
}

// ---- Realtime and commands from other devices --------------------------------------------

function startRealtime() {
  if (!client || realtime) return;
  realtime = new RealtimeConnection(client, {
    onChanges: () => state.changeCount++,
    onCommand: (id, command) => void runCommand(id, command),
    onAlert: (a) => {
      state.alertCount++;
      toast(`Security alert: ${a.summary}`, a.severity === 'high' || a.severity === 'critical' ? 'error' : 'info');
    },
    // Signed out from another device: the next call is refused and the client forgets the session.
    onSignedOut: () => void cloud().pendingCommands().catch(() => undefined),
    onConnection: (live) => (state.live = live),
  });
  realtime.start();
}

function stopRealtime() {
  realtime?.stop();
  realtime = null;
  state.live = false;
}

const handled = new Set<string>();

async function runCommand(commandId: string, command: string) {
  if (handled.has(commandId)) return;
  handled.add(commandId);
  const c = cloud();
  if (command === 'panic_lock') {
    await c.acknowledgeCommand(commandId, true).catch(() => undefined);
    await panicLock();
    toast('Another of your devices locked this phone. Unlock with your passphrase.', 'info');
  } else if (command === 'require_passphrase') {
    // Unusual activity on the account (FR-AI-03): fingerprint unlock stays off until the passphrase is used.
    await c.acknowledgeCommand(commandId, true).catch(() => undefined);
    await panicLock();
    toast('Secapper saw unusual activity on your account. Enter your vault passphrase to continue.', 'error');
  } else {
    await c.acknowledgeCommand(commandId, false, `This app version does not know "${command}".`).catch(() => undefined);
  }
}

async function runPendingCommands() {
  try {
    for (const cmd of await cloud().pendingCommands()) await runCommand(cmd.commandId, cmd.type);
  } catch {
    /* checked again on the next start */
  }
}

/** Locks now and forgets the fingerprint key: only the passphrase opens the vault again. */
export async function panicLock() {
  await forgetVaultKey();
  if (state.settings?.biometricUnlock) await updateSettings({ biometricUnlock: false });
  cloud().lock();
}

// ---- Account -----------------------------------------------------------------------------

export async function changeServer(apiUrl: string) {
  const url = apiUrl.trim().replace(/\/+$/, '');
  if (!/^https?:\/\/[^\s/]+/.test(url)) throw new CloudError('bad_url', 'Enter the server address, starting with https://');
  if (url === state.settings!.apiUrl) return;
  if (client?.isSignedIn) await client.signOut();
  await offline.clearOffline();
  await updateSettings({ apiUrl: url });
  await makeClient(state.settings!);
}

/** Returns 'mfa' when the authenticator code is needed next (completeMfaSignIn). */
export async function signIn(email: string, password: string, create: boolean): Promise<'mfa' | void> {
  const c = cloud();
  const r = create ? await c.signUp(email, password) : await c.signIn(email, password);
  if (r.mfaRequired) return 'mfa';
  if (r.needsEmailVerification) {
    toast('Check your email and open the link to verify your address, then sign in.', 'info');
    return;
  }
  await route();
}

export async function signInWithGoogle(): Promise<'mfa' | void> {
  const r = await cloud().signInWithGoogle(await googleIdToken());
  if (r.mfaRequired) return 'mfa';
  await route();
}

/** FR-ACC-06: the password or Google again, and a code when two-step sign-in is on. */
export async function deleteAccount(password: string | null, code?: string) {
  const c = cloud();
  await c.deleteAccount(password !== null ? { password } : { googleIdToken: await googleIdToken() }, code || undefined);
  // Nothing of the account stays on the phone.
  await offline.clearOffline();
  await forgetVaultKey();
  await updateSettings({ biometricUnlock: false });
}

export async function completeMfaSignIn(code: string) {
  await cloud().completeMfaSignIn(code);
  await route();
}

export async function setUpVault(passphrase: string) {
  state.recoveryKey = await cloud().setUpVault(passphrase);
  state.screen = 'setUp';
}

export function recoveryKeySaved() {
  state.recoveryKey = null;
  void cloud().reportPosture({ recoveryKeyConfirmed: true }).catch(() => undefined);
  state.screen = 'vault';
}

export async function unlock(passphrase: string, useBiometrics: boolean) {
  const c = cloud();
  await c.unlock(passphrase);
  if (useBiometrics) await enableBiometricUnlock();
  state.screen = 'vault';
}

export async function unlockWithBiometrics(): Promise<boolean> {
  const key = await recallVaultKey();
  if (!key) {
    await updateSettings({ biometricUnlock: false });
    return false;
  }
  if (!(await confirmWithBiometrics('Confirm it is you to open the vault'))) return false;
  await cloud().unlockWithMasterKey(key);
  key.fill(0);
  state.screen = 'vault';
  return true;
}

export async function recover(recoveryKey: string, newPassphrase: string) {
  await cloud().recover(recoveryKey, newPassphrase);
  await forgetVaultKey();
  await updateSettings({ biometricUnlock: false });
  state.screen = 'vault';
  toast('Your new passphrase is set. Use it on your other devices too.', 'success');
}

export async function enableBiometricUnlock() {
  if (!(await confirmWithBiometrics(`Turn on ${state.biometryLabel.toLowerCase()} for Secapper`))) {
    throw new CloudError('cancelled', `${state.biometryLabel} was not turned on.`);
  }
  await rememberVaultKey(cloud().exportMasterKey());
  await updateSettings({ biometricUnlock: true });
}

export async function disableBiometricUnlock() {
  await forgetVaultKey();
  await updateSettings({ biometricUnlock: false });
}

export function lockNow() {
  cloud().lock();
}

export async function signOut() {
  await offline.clearOffline();
  await forgetVaultKey();
  await updateSettings({ biometricUnlock: false });
  await cloud().signOut();
}

export async function updateSettings(patch: Partial<AppSettings>) {
  state.settings = { ...state.settings!, ...patch };
  await saveSettings(state.settings);
}

export type { VaultItem };
