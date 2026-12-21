<script setup lang="ts">
// Cloud vault (Phase 3): sign in, set up the vault passphrase and recovery key, unlock, and
// manage encrypted files. Encryption happens in the desktop app before anything is uploaded.
import { computed, onMounted, onUnmounted, ref } from 'vue';
import PageHeader from '../components/layout/PageHeader.vue';
import Button from '../components/common/Button.vue';
import EmptyState from '../components/common/EmptyState.vue';
import { nativeBridge } from '../services/nativeBridge';
import { useToast } from '../composables/useToast';
import type { CloudStatus, CloudTransferEvent, FileVersion, FolderRecord, SyncFolderInfo, SyncStatus, VaultItem } from '../types';
import {
  Cloud,
  Folder,
  FileText,
  FolderPlus,
  Upload,
  Download,
  Trash2,
  RotateCcw,
  Lock,
  LogOut,
  KeyRound,
  ChevronRight,
  Pencil,
  ShieldCheck,
  Copy,
  RefreshCw,
  Pause,
  Play,
  FolderOpen,
  History,
  HardDriveUpload,
  X,
  Wifi,
  WifiOff,
} from 'lucide-vue-next';

const toast = useToast();

const status = ref<CloudStatus | null>(null);
const loading = ref(true);
const busy = ref(false);

// Sign-in form
const authMode = ref<'signIn' | 'signUp'>('signIn');
const email = ref('');
const password = ref('');
const verifyNotice = ref(false);

// Vault setup and unlock
const passphrase = ref('');
const passphraseConfirm = ref('');
const remember = ref(false);
const recoveryKey = ref<string | null>(null);
const recoverySaved = ref(false);
const useRecovery = ref(false);
const recoveryInput = ref('');

// File browser
const items = ref<VaultItem[]>([]);
const path = ref<Array<{ id: string | null; name: string }>>([{ id: null, name: 'Vault' }]);
const showTrash = ref(false);
const transfer = ref<CloudTransferEvent | null>(null);

// Sync (Phase 4)
const sync = ref<SyncStatus | null>(null);
const protectedFolders = ref<FolderRecord[]>([]);
const showBackupMenu = ref(false);
const versionsFor = ref<VaultItem | null>(null);
const versions = ref<FileVersion[]>([]);
const versionsLoading = ref(false);

const syncLabels: Record<SyncStatus['state'], string> = {
  idle: 'Up to date',
  syncing: 'Syncing…',
  paused: 'Sync paused',
  offline: 'Offline',
  error: 'Sync problem',
  locked: 'Vault locked',
  stopped: 'Sync not running',
};
const syncDots: Record<SyncStatus['state'], string> = {
  idle: 'bg-[#12B76A]',
  syncing: 'bg-[#2E90FA] animate-pulse',
  paused: 'bg-[#F79009]',
  offline: 'bg-[#98A2B3]',
  error: 'bg-[#F04438]',
  locked: 'bg-[#98A2B3]',
  stopped: 'bg-[#98A2B3]',
};
const syncState = computed<SyncStatus['state']>(() => sync.value?.state ?? 'stopped');
const syncRunning = computed(() => !!sync.value && sync.value.state !== 'stopped' && sync.value.state !== 'locked');
const vaultFolder = computed(() => sync.value?.folders.find((f) => f.kind === 'vault'));
const backups = computed(() => sync.value?.folders.filter((f) => f.kind === 'backup') ?? []);

const currentFolderId = computed(() => path.value[path.value.length - 1]!.id);
const screen = computed(() => {
  const s = status.value;
  if (!s || !s.signedIn) return 'signIn';
  if (!s.vaultSetUp || recoveryKey.value) return 'setup';
  if (!s.vaultUnlocked) return 'unlock';
  return 'files';
});

async function run<T>(fn: () => Promise<T>, failTitle: string): Promise<T | undefined> {
  busy.value = true;
  try {
    return await fn();
  } catch (err: any) {
    toast.error(failTitle, err?.message ?? String(err));
    return undefined;
  } finally {
    busy.value = false;
  }
}

async function refreshStatus() {
  try {
    status.value = await nativeBridge.cloud.status();
    if (screen.value === 'files') {
      await loadItems();
      await loadSync();
    }
  } catch (err: any) {
    toast.error('Cloud vault unavailable', err?.message ?? String(err));
  } finally {
    loading.value = false;
  }
}

// ---- Sign-in ----

async function submitAuth() {
  verifyNotice.value = false;
  const res = await run(
    () => (authMode.value === 'signUp'
      ? nativeBridge.cloud.signUp(email.value.trim(), password.value)
      : nativeBridge.cloud.signIn(email.value.trim(), password.value)),
    authMode.value === 'signUp' ? 'Sign-up failed' : 'Sign-in failed',
  );
  if (!res) return;
  password.value = '';
  if (res.needsEmailVerification) {
    verifyNotice.value = true;
    authMode.value = 'signIn';
    return;
  }
  await refreshStatus();
}

async function resetPassword() {
  if (!email.value.trim()) return toast.warning('Enter your email first');
  if (await run(() => nativeBridge.cloud.resetPassword(email.value.trim()), 'Could not send the email')) {
    toast.success('Check your email', 'We sent a link to reset your password.');
  }
}

async function signOut() {
  await run(() => nativeBridge.cloud.signOut(), 'Sign-out failed');
  items.value = [];
  path.value = [{ id: null, name: 'Vault' }];
  await refreshStatus();
}

// ---- Vault keys ----

async function setUpVault() {
  if (passphrase.value !== passphraseConfirm.value) return toast.warning('The passphrases do not match');
  const res = await run(() => nativeBridge.cloud.setupVault(passphrase.value), 'Vault setup failed');
  if (!res) return;
  passphrase.value = passphraseConfirm.value = '';
  recoveryKey.value = res.recoveryKey;
}

async function finishSetup() {
  recoveryKey.value = null;
  recoverySaved.value = false;
  await refreshStatus();
}

async function copyRecoveryKey() {
  if (!recoveryKey.value) return;
  await navigator.clipboard.writeText(recoveryKey.value);
  toast.info('Copied', 'Paste it into your password manager, then clear the clipboard.');
}

async function unlock() {
  const ok = useRecovery.value
    ? await run(() => nativeBridge.cloud.recover(recoveryInput.value, passphrase.value), 'Recovery failed')
    : await run(() => nativeBridge.cloud.unlock(passphrase.value, remember.value), 'Could not unlock');
  if (!ok) return;
  if (useRecovery.value) toast.success('Vault recovered', 'Your new passphrase is set. Use it from now on.');
  passphrase.value = recoveryInput.value = '';
  useRecovery.value = false;
  await refreshStatus();
}

async function lockVault() {
  await run(() => nativeBridge.cloud.lock(), 'Could not lock');
  items.value = [];
  await refreshStatus();
}

// ---- Files ----

async function loadItems() {
  const list = await run(() => nativeBridge.cloud.list(showTrash.value ? null : currentFolderId.value, showTrash.value), 'Could not load the vault');
  if (list) items.value = list;
}

function openFolder(item: VaultItem) {
  if (item.type !== 'folder' || showTrash.value) return;
  path.value.push({ id: item.itemId, name: item.name });
  loadItems();
}

function goTo(index: number) {
  path.value = path.value.slice(0, index + 1);
  showTrash.value = false;
  loadItems();
}

function toggleTrash() {
  showTrash.value = !showTrash.value;
  loadItems();
}

async function newFolder() {
  const name = window.prompt('Folder name');
  if (!name) return;
  if (await run(() => nativeBridge.cloud.createFolder(currentFolderId.value, name), 'Could not create the folder')) await loadItems();
}

async function upload() {
  const res = await run(() => nativeBridge.cloud.upload(currentFolderId.value), 'Upload failed');
  transfer.value = null;
  if (!res || res.cancelled) return;
  if (res.uploaded.length) toast.success('Uploaded', `${res.uploaded.length} file(s) encrypted and uploaded.`);
  for (const f of res.failed) toast.error(`Could not upload ${f.name}`, f.error);
  await loadItems();
}

async function download(item: VaultItem) {
  const res = await run(() => nativeBridge.cloud.download(item.itemId, item.name), 'Download failed');
  transfer.value = null;
  if (res && !res.cancelled) toast.success('Downloaded', `Decrypted to ${res.path}`);
}

async function rename(item: VaultItem) {
  const name = window.prompt('New name', item.name);
  if (!name || name === item.name) return;
  if (await run(() => nativeBridge.cloud.rename(item.itemId, name), 'Rename failed')) await loadItems();
}

async function trash(item: VaultItem) {
  if (await run(() => nativeBridge.cloud.trash(item.itemId), 'Could not move to trash')) {
    toast.info('Moved to trash', `${item.name} can be restored for 30 days.`);
    await loadItems();
  }
}

async function restore(item: VaultItem) {
  if (await run(() => nativeBridge.cloud.restore(item.itemId), 'Restore failed')) await loadItems();
}

async function deleteForever(item: VaultItem) {
  if (!window.confirm(`Delete "${item.name}" forever? This cannot be undone.`)) return;
  if (await run(() => nativeBridge.cloud.deleteForever(item.itemId), 'Delete failed')) await loadItems();
}

// ---- Sync, backups and versions ----

async function loadSync() {
  try {
    sync.value = await nativeBridge.cloud.syncStatus();
  } catch {
    sync.value = null;
  }
}

let reloadTimer: number | undefined;
function onSyncStatus(next: SyncStatus) {
  const wasSyncing = sync.value?.state === 'syncing';
  sync.value = next;
  // Files changed by sync: show them.
  if (wasSyncing && next.state !== 'syncing' && screen.value === 'files') {
    window.clearTimeout(reloadTimer);
    reloadTimer = window.setTimeout(() => void loadItems(), 300);
  }
}

async function syncNow() {
  await run(() => nativeBridge.cloud.syncNow(), 'Could not start sync');
}

async function togglePause() {
  const paused = sync.value?.paused;
  await run(() => (paused ? nativeBridge.cloud.syncResume() : nativeBridge.cloud.syncPause()), paused ? 'Could not resume' : 'Could not pause');
  await loadSync();
}

async function openVaultFolder() {
  await run(() => nativeBridge.cloud.openVaultFolder(), 'Could not open the folder');
}

async function toggleBackupMenu() {
  showBackupMenu.value = !showBackupMenu.value;
  if (!showBackupMenu.value) return;
  try {
    protectedFolders.value = await nativeBridge.folders.list();
  } catch {
    protectedFolders.value = [];
  }
}

async function addBackup(path?: string) {
  showBackupMenu.value = false;
  const res = await run(() => nativeBridge.cloud.addBackup(path), 'Could not back up the folder');
  if (!res || res.cancelled) return;
  toast.success('Backup turned on', `${res.folder!.localPath} is backed up, encrypted, to "PC Backups" in your vault.`);
  await loadSync();
}

async function removeBackup(folder: SyncFolderInfo) {
  if (!window.confirm(`Stop backing up ${folder.localPath}? Its copy in the cloud stays.`)) return;
  if (await run(() => nativeBridge.cloud.removeBackup(folder.rootId), 'Could not stop the backup')) await loadSync();
}

async function showVersions(item: VaultItem) {
  versionsFor.value = item;
  versions.value = [];
  versionsLoading.value = true;
  try {
    versions.value = await nativeBridge.cloud.versions(item.itemId);
  } catch (err: any) {
    toast.error('Could not load versions', err?.message ?? String(err));
    versionsFor.value = null;
  } finally {
    versionsLoading.value = false;
  }
}

async function restoreVersion(v: FileVersion) {
  const item = versionsFor.value;
  if (!item) return;
  if (!(await run(() => nativeBridge.cloud.restoreVersion(item.itemId, v.versionId), 'Restore failed'))) return;
  toast.success('Version restored', `${item.name} is back to the version from ${new Date(v.createdAt).toLocaleString()}. Your other devices get it on their next sync.`);
  await showVersions(item);
  await loadItems();
}

function formatSize(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let v = bytes / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

const transferPercent = computed(() => {
  const t = transfer.value;
  return t?.chunkCount ? Math.round(((t.chunksDone ?? 0) / t.chunkCount) * 100) : 0;
});

const offs: Array<() => void> = [];
onMounted(() => {
  offs.push(
    nativeBridge.on('cloudTransfer', (e: CloudTransferEvent) => {
      transfer.value = e.done ? null : e;
    }),
    nativeBridge.on('syncStatus', onSyncStatus),
    nativeBridge.on('cloudSignedOut', () => {
      toast.warning('Signed out', 'This PC was signed out of Secapper from another of your devices.');
      void refreshStatus();
    }),
    nativeBridge.on('cloudCommand', (e: { type: string; done: boolean }) => {
      if (e.type === 'panic_lock') toast.warning('Panic Lock', 'Another of your devices locked this PC.');
      void refreshStatus();
    }),
  );
  refreshStatus();
});
onUnmounted(() => {
  offs.forEach((off) => off());
  window.clearTimeout(reloadTimer);
});

const input =
  'w-full rounded-md border border-[#D0D5DD] dark:border-[#1E293B] bg-white dark:bg-[#0B1626] px-3 py-2 text-sm text-[#101828] dark:text-[#F8FAFC] focus:outline-none focus:ring-2 focus:ring-[#122D55]/30';
const label = 'block text-xs font-medium text-[#344054] dark:text-[#CBD5E1] mb-1';
</script>

<template>
  <div class="space-y-6">
    <PageHeader title="Cloud Vault" subtitle="End-to-end encrypted storage. Files are encrypted on this PC before upload.">
      <template v-if="screen === 'files'" #actions>
        <Button variant="secondary" size="md" :disabled="busy" @click="lockVault">
          <template #icon><Lock class="w-4 h-4" /></template>
          Lock vault
        </Button>
        <Button variant="ghost" size="md" :disabled="busy" @click="signOut">
          <template #icon><LogOut class="w-4 h-4" /></template>
          Sign out
        </Button>
      </template>
    </PageHeader>

    <div v-if="loading" class="text-sm text-[#667085]">Loading…</div>

    <!-- Sign in / sign up -->
    <div v-else-if="screen === 'signIn'" class="sec-card p-6 bg-white dark:bg-[#0F1E30] max-w-md">
      <div class="flex items-center gap-2 mb-4">
        <Cloud class="w-5 h-5 text-[#122D55] dark:text-[#93C5FD]" />
        <h2 class="text-lg font-semibold text-[#101828] dark:text-[#F8FAFC]">
          {{ authMode === 'signIn' ? 'Sign in to Secapper' : 'Create your Secapper account' }}
        </h2>
      </div>
      <p v-if="verifyNotice" class="mb-4 rounded-md bg-[#ECFDF3] px-3 py-2 text-sm text-[#027A48]">
        We sent a verification link to {{ email }}. Open it, then sign in.
      </p>
      <form class="space-y-4" @submit.prevent="submitAuth">
        <div>
          <label :class="label" for="cloud-email">Email</label>
          <input id="cloud-email" v-model="email" :class="input" type="email" autocomplete="username" required />
        </div>
        <div>
          <label :class="label" for="cloud-password">Account password</label>
          <input
            id="cloud-password"
            v-model="password"
            :class="input"
            type="password"
            :autocomplete="authMode === 'signUp' ? 'new-password' : 'current-password'"
            minlength="8"
            required
          />
        </div>
        <Button type="submit" variant="navy" size="md" :loading="busy" class="w-full">
          {{ authMode === 'signIn' ? 'Sign in' : 'Create account' }}
        </Button>
      </form>
      <div class="mt-4 flex justify-between text-xs">
        <button class="text-[#122D55] dark:text-[#93C5FD] hover:underline" @click="authMode = authMode === 'signIn' ? 'signUp' : 'signIn'">
          {{ authMode === 'signIn' ? 'New here? Create an account' : 'Have an account? Sign in' }}
        </button>
        <button v-if="authMode === 'signIn' && status?.usesFirebase" class="text-[#667085] hover:underline" @click="resetPassword">
          Forgot password?
        </button>
      </div>
      <p v-if="status && !status.usesFirebase" class="mt-4 text-[11px] text-[#98A2B3]">
        Development server ({{ status.apiUrl }}): any email signs in, the password is not checked.
      </p>
    </div>

    <!-- Vault setup and recovery key -->
    <div v-else-if="screen === 'setup'" class="sec-card p-6 bg-white dark:bg-[#0F1E30] max-w-xl">
      <template v-if="!recoveryKey">
        <div class="flex items-center gap-2 mb-2">
          <ShieldCheck class="w-5 h-5 text-[#122D55] dark:text-[#93C5FD]" />
          <h2 class="text-lg font-semibold text-[#101828] dark:text-[#F8FAFC]">Choose your vault passphrase</h2>
        </div>
        <p class="text-sm text-[#667085] dark:text-[#94A3B8] mb-4">
          This passphrase encrypts your files. It never leaves your devices, so Secapper cannot reset it.
          Use at least 10 characters; a few random words work well.
        </p>
        <form class="space-y-4" @submit.prevent="setUpVault">
          <div>
            <label :class="label" for="vault-pass">Vault passphrase</label>
            <input id="vault-pass" v-model="passphrase" :class="input" type="password" autocomplete="new-password" minlength="10" required />
          </div>
          <div>
            <label :class="label" for="vault-pass2">Type it again</label>
            <input id="vault-pass2" v-model="passphraseConfirm" :class="input" type="password" autocomplete="new-password" required />
          </div>
          <Button type="submit" variant="navy" :loading="busy">Create vault</Button>
        </form>
      </template>
      <template v-else>
        <div class="flex items-center gap-2 mb-2">
          <KeyRound class="w-5 h-5 text-[#C5202B]" />
          <h2 class="text-lg font-semibold text-[#101828] dark:text-[#F8FAFC]">Save your recovery key</h2>
        </div>
        <p class="text-sm text-[#667085] dark:text-[#94A3B8] mb-4">
          If you forget your passphrase, this key is the only way back into your vault. Print it or write it
          down and keep it somewhere safe. It is shown only once.
        </p>
        <div class="rounded-md border-2 border-dashed border-[#C5202B]/40 bg-[#FEF3F2] dark:bg-[#2A1215] p-4 font-mono text-sm tracking-wider text-[#101828] dark:text-[#F8FAFC] break-all select-all">
          {{ recoveryKey }}
        </div>
        <div class="mt-3 flex gap-2">
          <Button variant="secondary" size="sm" @click="copyRecoveryKey">
            <template #icon><Copy class="w-3.5 h-3.5" /></template>
            Copy
          </Button>
        </div>
        <label class="mt-4 flex items-center gap-2 text-sm text-[#344054] dark:text-[#CBD5E1]">
          <input v-model="recoverySaved" type="checkbox" />
          I have saved my recovery key somewhere safe
        </label>
        <Button class="mt-4" variant="navy" :disabled="!recoverySaved" @click="finishSetup">Open my vault</Button>
      </template>
    </div>

    <!-- Unlock or recover -->
    <div v-else-if="screen === 'unlock'" class="sec-card p-6 bg-white dark:bg-[#0F1E30] max-w-md">
      <div class="flex items-center gap-2 mb-2">
        <Lock class="w-5 h-5 text-[#122D55] dark:text-[#93C5FD]" />
        <h2 class="text-lg font-semibold text-[#101828] dark:text-[#F8FAFC]">
          {{ useRecovery ? 'Recover your vault' : 'Unlock your vault' }}
        </h2>
      </div>
      <p class="text-sm text-[#667085] dark:text-[#94A3B8] mb-4">Signed in as {{ status?.email }}.</p>
      <form class="space-y-4" @submit.prevent="unlock">
        <div v-if="useRecovery">
          <label :class="label" for="recovery-key">Recovery key</label>
          <textarea id="recovery-key" v-model="recoveryInput" :class="input + ' font-mono'" rows="3" required />
        </div>
        <div>
          <label :class="label" for="unlock-pass">{{ useRecovery ? 'New vault passphrase' : 'Vault passphrase' }}</label>
          <input
            id="unlock-pass"
            v-model="passphrase"
            :class="input"
            type="password"
            :autocomplete="useRecovery ? 'new-password' : 'current-password'"
            required
          />
        </div>
        <label v-if="!useRecovery" class="flex items-center gap-2 text-sm text-[#344054] dark:text-[#CBD5E1]">
          <input v-model="remember" type="checkbox" />
          Keep the vault unlocked on this PC (protected by your Windows account)
        </label>
        <Button type="submit" variant="navy" :loading="busy">{{ useRecovery ? 'Recover and set passphrase' : 'Unlock' }}</Button>
      </form>
      <div class="mt-4 flex justify-between text-xs">
        <button class="text-[#122D55] dark:text-[#93C5FD] hover:underline" @click="useRecovery = !useRecovery">
          {{ useRecovery ? 'Use my passphrase instead' : 'Forgot your passphrase? Use your recovery key' }}
        </button>
        <button class="text-[#667085] hover:underline" @click="signOut">Sign out</button>
      </div>
    </div>

    <!-- Files -->
    <template v-else>
      <!-- Sync status, Vault folder and backups -->
      <div class="sec-card p-4 bg-white dark:bg-[#0F1E30]">
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div class="flex items-center gap-3 min-w-0">
            <span class="w-2.5 h-2.5 rounded-full shrink-0" :class="syncDots[syncState]" />
            <div class="min-w-0">
              <div class="text-sm font-semibold text-[#101828] dark:text-[#F8FAFC] truncate">
                {{ syncLabels[syncState] }}
                <span v-if="syncState === 'syncing' && sync?.currentFile" class="font-normal text-[#667085]"> · {{ sync.currentFile }}</span>
              </div>
              <div class="text-xs text-[#667085] dark:text-[#94A3B8]">
                <template v-if="sync?.message">{{ sync.message }}</template>
                <template v-else-if="vaultFolder">
                  Files in <span class="font-medium">{{ vaultFolder.localPath }}</span> sync with all your devices.
                  <template v-if="sync?.lastSyncedAt">Last checked {{ new Date(sync.lastSyncedAt).toLocaleTimeString() }}.</template>
                </template>
              </div>
            </div>
          </div>
          <div class="flex items-center gap-2">
            <span :title="sync?.realtimeConnected ? 'Live updates on' : 'Live updates off: checking once a minute'">
              <Wifi v-if="sync?.realtimeConnected" class="w-4 h-4 text-[#12B76A]" />
              <WifiOff v-else class="w-4 h-4 text-[#98A2B3]" />
            </span>
            <Button variant="secondary" size="sm" :disabled="busy || !syncRunning" @click="openVaultFolder">
              <template #icon><FolderOpen class="w-4 h-4" /></template>
              Open folder
            </Button>
            <Button variant="secondary" size="sm" :disabled="busy || !syncRunning || sync?.paused" @click="syncNow">
              <template #icon><RefreshCw class="w-4 h-4" /></template>
              Sync now
            </Button>
            <Button variant="ghost" size="sm" :disabled="busy || !syncRunning" @click="togglePause">
              <template #icon>
                <Play v-if="sync?.paused" class="w-4 h-4" />
                <Pause v-else class="w-4 h-4" />
              </template>
              {{ sync?.paused ? 'Resume' : 'Pause' }}
            </Button>
          </div>
        </div>

        <details v-if="sync?.problems.length" class="mt-3">
          <summary class="text-xs font-medium text-[#B42318] cursor-pointer">{{ sync.problems.length }} item(s) could not sync</summary>
          <ul class="mt-2 space-y-1 text-xs text-[#344054] dark:text-[#CBD5E1]">
            <li v-for="p in sync.problems" :key="p.path"><span class="font-medium">{{ p.path }}</span>: {{ p.message }}</li>
          </ul>
        </details>

        <div class="mt-4 pt-3 border-t border-[#EAECF0] dark:border-[#1E293B]">
          <div class="flex items-center justify-between">
            <div class="text-xs font-semibold text-[#344054] dark:text-[#CBD5E1]">Backed-up folders</div>
            <div class="relative">
              <Button variant="ghost" size="sm" :disabled="busy || !syncRunning" @click="toggleBackupMenu">
                <template #icon><HardDriveUpload class="w-4 h-4" /></template>
                Back up a folder
              </Button>
              <div v-if="showBackupMenu" class="absolute right-0 mt-1 w-96 z-20 sec-card bg-white dark:bg-[#0F1E30] p-1 shadow-lg">
                <div v-if="protectedFolders.length" class="px-2 pt-1 pb-1 text-[11px] uppercase tracking-wide text-[#98A2B3]">Protected folders</div>
                <button
                  v-for="f in protectedFolders"
                  :key="f.id"
                  class="w-full text-left px-2 py-1.5 rounded hover:bg-black/5 dark:hover:bg-white/5"
                  @click="addBackup(f.folderPath)"
                >
                  <div class="text-sm text-[#101828] dark:text-[#F8FAFC]">{{ f.folderName }}</div>
                  <div class="text-[11px] text-[#667085] truncate">{{ f.folderPath }}</div>
                </button>
                <button class="w-full text-left px-2 py-1.5 rounded text-sm text-[#122D55] dark:text-[#93C5FD] hover:bg-black/5 dark:hover:bg-white/5" @click="addBackup()">
                  Choose another folder…
                </button>
              </div>
            </div>
          </div>
          <p v-if="!backups.length" class="mt-1 text-xs text-[#667085] dark:text-[#94A3B8]">
            Back up any folder on this PC, such as a protected folder. It is encrypted and kept in "PC Backups" in your vault, with version history.
          </p>
          <ul v-else class="mt-1">
            <li v-for="f in backups" :key="f.rootId" class="flex items-center justify-between gap-2 py-1 text-xs">
              <span class="truncate text-[#344054] dark:text-[#CBD5E1]">
                {{ f.localPath }}
                <span v-if="!f.available" class="text-[#B54708]"> (waiting: locked or not found)</span>
              </span>
              <button class="p-1 rounded text-[#667085] hover:bg-black/5 dark:hover:bg-white/5" title="Stop backing up" @click="removeBackup(f)">
                <X class="w-3.5 h-3.5" />
              </button>
            </li>
          </ul>
        </div>
      </div>

      <div class="flex flex-wrap items-center justify-between gap-3">
        <nav class="flex items-center gap-1 text-sm">
          <template v-if="!showTrash">
            <template v-for="(p, i) in path" :key="p.id ?? 'root'">
              <ChevronRight v-if="i > 0" class="w-4 h-4 text-[#98A2B3]" />
              <button
                class="px-1 rounded hover:bg-black/5 dark:hover:bg-white/5"
                :class="i === path.length - 1 ? 'font-semibold text-[#101828] dark:text-[#F8FAFC]' : 'text-[#667085]'"
                @click="goTo(i)"
              >
                {{ p.name }}
              </button>
            </template>
          </template>
          <span v-else class="font-semibold text-[#101828] dark:text-[#F8FAFC]">Trash</span>
        </nav>
        <div class="flex gap-2">
          <template v-if="!showTrash">
            <Button variant="secondary" size="sm" :disabled="busy" @click="newFolder">
              <template #icon><FolderPlus class="w-4 h-4" /></template>
              New folder
            </Button>
            <Button variant="primary" size="sm" :disabled="busy" @click="upload">
              <template #icon><Upload class="w-4 h-4" /></template>
              Upload files
            </Button>
          </template>
          <Button variant="ghost" size="sm" :disabled="busy" @click="toggleTrash">
            <template #icon><Trash2 class="w-4 h-4" /></template>
            {{ showTrash ? 'Back to vault' : 'Trash' }}
          </Button>
        </div>
      </div>

      <div v-if="transfer" class="sec-card p-4 bg-white dark:bg-[#0F1E30]">
        <div class="flex justify-between text-xs text-[#344054] dark:text-[#CBD5E1] mb-2">
          <span>{{ transfer.direction === 'upload' ? 'Encrypting and uploading' : 'Downloading and decrypting' }} {{ transfer.name }}</span>
          <span>{{ transferPercent }}%</span>
        </div>
        <div class="h-2 rounded bg-[#EAECF0] dark:bg-[#1E293B] overflow-hidden">
          <div class="h-full bg-[#122D55] transition-all" :style="{ width: transferPercent + '%' }" />
        </div>
      </div>

      <div class="sec-card bg-white dark:bg-[#0F1E30] overflow-hidden">
        <EmptyState
          v-if="!items.length && !busy"
          :title="showTrash ? 'Trash is empty' : 'This folder is empty'"
          :description="showTrash ? 'Deleted items stay here for 30 days.' : 'Upload files to encrypt them and keep them in your vault.'"
        />
        <table v-else class="w-full text-sm">
          <thead class="text-left text-xs text-[#667085] border-b border-[#EAECF0] dark:border-[#1E293B]">
            <tr>
              <th class="px-4 py-2 font-medium">Name</th>
              <th class="px-4 py-2 font-medium w-28">Size</th>
              <th class="px-4 py-2 font-medium w-44">{{ showTrash ? 'Deleted' : 'Modified' }}</th>
              <th class="px-4 py-2 w-40" />
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="item in items"
              :key="item.itemId"
              class="border-b last:border-0 border-[#F2F4F7] dark:border-[#1E293B] hover:bg-[#F9FAFB] dark:hover:bg-[#13243A]"
            >
              <td class="px-4 py-2">
                <button class="flex items-center gap-2 text-left" :class="{ 'cursor-default': item.type !== 'folder' }" @click="openFolder(item)">
                  <Folder v-if="item.type === 'folder'" class="w-4 h-4 text-[#F79009]" />
                  <FileText v-else class="w-4 h-4 text-[#667085]" />
                  <span :class="item.nameUnreadable ? 'italic text-[#D92D20]' : 'text-[#101828] dark:text-[#F8FAFC]'">{{ item.name }}</span>
                </button>
              </td>
              <td class="px-4 py-2 text-[#667085]">{{ item.type === 'file' ? formatSize(item.size) : '—' }}</td>
              <td class="px-4 py-2 text-[#667085]">{{ new Date(item.deletedAt ?? item.updatedAt).toLocaleString() }}</td>
              <td class="px-4 py-2">
                <div class="flex justify-end gap-1">
                  <template v-if="!showTrash">
                    <Button v-if="item.type === 'file'" variant="ghost" size="sm" title="Download" :disabled="busy" @click="download(item)">
                      <Download class="w-4 h-4" />
                    </Button>
                    <Button v-if="item.type === 'file'" variant="ghost" size="sm" title="Versions" :disabled="busy" @click="showVersions(item)">
                      <History class="w-4 h-4" />
                    </Button>
                    <Button variant="ghost" size="sm" title="Rename" :disabled="busy || item.nameUnreadable" @click="rename(item)">
                      <Pencil class="w-4 h-4" />
                    </Button>
                    <Button variant="ghost" size="sm" title="Move to trash" :disabled="busy" @click="trash(item)">
                      <Trash2 class="w-4 h-4" />
                    </Button>
                  </template>
                  <template v-else>
                    <Button variant="ghost" size="sm" title="Restore" :disabled="busy" @click="restore(item)">
                      <RotateCcw class="w-4 h-4" />
                    </Button>
                    <Button variant="ghost" size="sm" title="Delete forever" :disabled="busy" @click="deleteForever(item)">
                      <Trash2 class="w-4 h-4 text-[#D92D20]" />
                    </Button>
                  </template>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
    <!-- Version history (FR-SYNC-06, FR-SYNC-07) -->
    <div v-if="versionsFor" class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" @click.self="versionsFor = null">
      <div class="sec-card bg-white dark:bg-[#0F1E30] w-full max-w-lg p-5" role="dialog" aria-modal="true">
        <div class="flex items-center justify-between mb-2">
          <h3 class="text-base font-semibold text-[#101828] dark:text-[#F8FAFC] truncate">Versions of {{ versionsFor.name }}</h3>
          <button class="p-1 rounded text-[#667085] hover:bg-black/5 dark:hover:bg-white/5" title="Close" @click="versionsFor = null">
            <X class="w-4 h-4" />
          </button>
        </div>
        <p class="text-xs text-[#667085] dark:text-[#94A3B8] mb-3">
          Secapper keeps the last 10 versions of a file, and every version from the last 30 days. Restoring makes that version the newest one again.
        </p>
        <div v-if="versionsLoading" class="text-sm text-[#667085] py-4">Loading…</div>
        <ul v-else class="divide-y divide-[#F2F4F7] dark:divide-[#1E293B] max-h-80 overflow-auto">
          <li v-for="v in versions" :key="v.versionId" class="flex items-center justify-between gap-3 py-2">
            <div>
              <div class="text-sm text-[#101828] dark:text-[#F8FAFC]">
                {{ new Date(v.createdAt).toLocaleString() }}
                <span v-if="v.isCurrent" class="ml-1 rounded bg-[#ECFDF3] px-1.5 py-0.5 text-[11px] font-medium text-[#027A48]">Current</span>
              </div>
              <div class="text-xs text-[#667085]">{{ formatSize(v.size) }} · {{ v.deviceName }}</div>
            </div>
            <Button v-if="!v.isCurrent" variant="secondary" size="sm" :disabled="busy" @click="restoreVersion(v)">
              <template #icon><RotateCcw class="w-3.5 h-3.5" /></template>
              Restore
            </Button>
          </li>
        </ul>
      </div>
    </div>
  </div>
</template>
