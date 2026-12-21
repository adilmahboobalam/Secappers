<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { ChevronRight, CloudOff, RefreshCw, Wifi, Trash2, Fingerprint, KeyRound, ShieldCheck, Laptop, Lock, LogOut, Pause, Pencil, Server, ShieldAlert, Smartphone, Timer } from 'lucide-vue-next';
import type { DeviceInfo, MfaEnrollment } from '@secapper/cloud';
import Sheet from '../components/Sheet.vue';
import { appVersion, formatDate, isNative, networkKind } from '../lib/platform';
import { googleAvailable } from '../lib/google';
import {
  attempt,
  cloud,
  deleteAccount,
  disableBiometricUnlock,
  enableBiometricUnlock,
  lockNow,
  signOut,
  state,
  toast,
  updateSettings,
  succeeded,
} from '../store';

const devices = ref<DeviceInfo[]>([]);
const changing = ref(false);
const current = ref('');
const next = ref('');
const repeat = ref('');
const passError = ref('');
const busy = ref(false);

const lockChoices = [
  { s: 0, label: 'Right away' },
  { s: 60, label: 'After 1 minute' },
  { s: 300, label: 'After 5 minutes' },
  { s: 900, label: 'After 15 minutes' },
];

// Two-step sign-in (FR-ACC-04).
const mfaOn = ref<boolean | null>(null);
const mfaSheet = ref<'on' | 'off' | null>(null);
const mfaSetup = ref<MfaEnrollment | null>(null);
const mfaCode = ref('');
const mfaPassword = ref('');

onMounted(async () => {
  devices.value = (await attempt(() => cloud().devices())) ?? [];
  mfaOn.value = (await attempt(() => cloud().account()))?.mfaEnabled ?? null;
});

async function openMfa() {
  mfaCode.value = mfaPassword.value = '';
  if (mfaOn.value) {
    mfaSheet.value = 'off';
    return;
  }
  const s = await attempt(() => cloud().startMfaEnrollment());
  if (s) {
    mfaSetup.value = s;
    mfaSheet.value = 'on';
  }
}

async function finishMfa() {
  busy.value = true;
  if (await succeeded(() => cloud().finishMfaEnrollment(mfaCode.value))) {
    mfaOn.value = true;
    mfaSheet.value = null;
    toast('Two-step sign-in is on. New sign-ins need a code from your authenticator app.', 'success');
  }
  busy.value = false;
}

async function disableMfa() {
  busy.value = true;
  if (await succeeded(() => cloud().disableMfa(mfaPassword.value, mfaCode.value))) {
    mfaOn.value = false;
    mfaSheet.value = null;
    toast('Two-step sign-in is off.', 'info');
  }
  busy.value = false;
}

async function copyMfaKey() {
  if (mfaSetup.value) await navigator.clipboard?.writeText(mfaSetup.value.secretKey).catch(() => undefined);
  toast('Key copied.', 'info');
}

async function toggleBiometrics() {
  if (state.settings?.biometricUnlock) await attempt(() => disableBiometricUnlock());
  else if (await succeeded(() => enableBiometricUnlock())) toast(`${state.biometryLabel} unlock is on.`, 'success');
}

async function panic(d: DeviceInfo) {
  if (!confirm(`Panic Lock ${d.name}? Its protected folders lock and its vault closes at once. It needs the passphrase to open again.`)) return;
  if (await succeeded(() => cloud().sendPanicLock(d.deviceId))) toast(`Panic Lock sent to ${d.name}.`, 'success');
}

/** A new recovery key (FR-VLT-07), shown once on the same screen as the first one. */
async function newRecoveryKey() {
  if (!confirm('Make a new recovery key? The current one stops working. Open your locked folders first.')) return;
  busy.value = true;
  const key = await attempt(() => cloud().replaceRecoveryKey());
  busy.value = false;
  if (key) {
    state.recoveryKey = key;
    state.screen = 'setUp';
  }
}

function openChangePassphrase() {
  current.value = next.value = repeat.value = passError.value = '';
  changing.value = true;
}

async function changePassphrase() {
  passError.value = '';
  if (next.value !== repeat.value) {
    passError.value = 'The two new passphrases are different.';
    return;
  }
  busy.value = true;
  try {
    // The client refuses weak or common passphrases with a message to show as it is.
    await cloud().changePassphrase(current.value, next.value);
    toast('Passphrase changed. Use the new one on all your devices.', 'success');
    changing.value = false;
    current.value = next.value = repeat.value = '';
  } catch (e) {
    passError.value = e instanceof Error ? e.message : String(e);
  } finally {
    busy.value = false;
  }
}

// ---- Your devices (FR-DEV-01, 02, 04) ----
const device = ref<DeviceInfo | null>(null);
const deviceName = ref('');

function platformLabel(d: DeviceInfo) {
  return d.platform === 'windows' ? 'Windows PC' : 'Android phone';
}

function regionName(code: string) {
  try {
    return new Intl.DisplayNames([], { type: 'region' }).of(code.toUpperCase()) ?? code;
  } catch {
    return code;
  }
}

function deviceDetails(d: DeviceInfo) {
  return [platformLabel(d), d.appVersion ? `Secapper ${d.appVersion}` : null, d.lastCountry ? `near ${regionName(d.lastCountry)}` : null]
    .filter(Boolean)
    .join(' · ');
}

function openDevice(d: DeviceInfo) {
  device.value = d;
  deviceName.value = d.name;
}

async function reloadDevices() {
  devices.value = (await attempt(() => cloud().devices())) ?? devices.value;
}

async function renameDevice() {
  const d = device.value;
  if (!d) return;
  busy.value = true;
  if (await succeeded(() => cloud().renameDevice(d.deviceId, deviceName.value))) {
    toast('Device renamed.', 'success');
    device.value = null;
    await reloadDevices();
  }
  busy.value = false;
}

async function signOutDevice() {
  const d = device.value;
  if (!d || d.current) return;
  if (!confirm(`Sign out ${d.name}? It must sign in and open the vault again. Its files are not deleted.`)) return;
  busy.value = true;
  if (await succeeded(() => cloud().signOutDevice(d.deviceId))) {
    toast(`${d.name} is signed out.`, 'success');
    device.value = null;
    await reloadDevices();
  }
  busy.value = false;
}

/** FR-FIL-06: holds running uploads and downloads before their next piece. */
function toggleTransfers() {
  if (state.transfersPaused) cloud().resumeTransfers();
  else cloud().pauseTransfers();
}

// ---- Delete the account (FR-ACC-06) ----
const deleting = ref(false);
const delWithGoogle = ref(false);
const delPassword = ref('');
const delCode = ref('');
const delTyped = ref('');
const canUseGoogle = googleAvailable() && cloud().usesFirebase;

async function confirmDelete() {
  if (delTyped.value.trim().toLowerCase() !== 'delete') return toast('Type DELETE to confirm.', 'error');
  busy.value = true;
  if (await succeeded(() => deleteAccount(delWithGoogle.value ? null : delPassword.value, delCode.value.trim()))) {
    deleting.value = false;
    toast('Account deleted. All your data is removed from Secapper within 30 days.', 'success');
  }
  delPassword.value = '';
  delCode.value = '';
  busy.value = false;
}

/** FR-SYNC-09: on this phone, sync is keeping offline copies up to date in the background. */
const onMobileData = ref(networkKind() === 'mobile');
async function toggleSync(key: 'syncPaused' | 'wifiOnly') {
  await updateSettings({ [key]: !state.settings?.[key] });
  onMobileData.value = networkKind() === 'mobile';
}

async function leave() {
  if (confirm('Sign out of Secapper on this phone? Files kept offline are removed from the phone; your cloud files stay.')) {
    await attempt(() => signOut());
  }
}
</script>

<template>
  <div class="px-4 py-4 pb-24 space-y-5">
    <section>
      <h2 class="px-1 mb-2 text-[12px] font-semibold uppercase tracking-wide muted">Security</h2>
      <div class="card divide-y divide-brand-border dark:divide-brand-darkBorder">
        <div v-if="state.biometryAvailable" class="flex items-center gap-3 p-4">
          <Fingerprint class="w-5 h-5 muted" />
          <div class="flex-1">
            <div class="text-[15px] heading">{{ state.biometryLabel }} unlock</div>
            <div class="text-[12.5px] muted">Or the phone's PIN. The vault key stays in the phone's secure key store.</div>
          </div>
          <button
            role="switch"
            :aria-checked="!!state.settings?.biometricUnlock"
            class="w-12 h-7 rounded-full p-0.5 transition"
            :class="state.settings?.biometricUnlock ? 'bg-brand-navy dark:bg-[#2E5AA0]' : 'bg-brand-border dark:bg-brand-darkBorder'"
            @click="toggleBiometrics"
          >
            <span class="block w-6 h-6 rounded-full bg-white shadow transition" :class="state.settings?.biometricUnlock && 'translate-x-5'" />
          </button>
        </div>
        <label class="flex items-center gap-3 p-4">
          <Timer class="w-5 h-5 muted" />
          <span class="flex-1 text-[15px] heading">Lock when I leave the app</span>
          <select
            class="bg-transparent text-[14px] muted text-right"
            :value="state.settings?.lockAfterSeconds"
            @change="updateSettings({ lockAfterSeconds: Number(($event.target as HTMLSelectElement).value) })"
          >
            <option v-for="c in lockChoices" :key="c.s" :value="c.s">{{ c.label }}</option>
          </select>
        </label>
        <button class="w-full flex items-center gap-3 p-4 text-left" @click="openMfa">
          <ShieldCheck class="w-5 h-5 muted" />
          <span class="flex-1">
            <span class="block text-[15px] heading">Two-step sign-in</span>
            <span class="block text-[12.5px] muted">A code from an authenticator app on every new sign-in</span>
          </span>
          <span class="text-[13px]" :class="mfaOn ? 'text-brand-success' : 'muted'">{{ mfaOn === null ? '' : mfaOn ? 'On' : 'Off' }}</span>
        </button>
        <button class="w-full flex items-center gap-3 p-4 text-left" @click="openChangePassphrase">
          <KeyRound class="w-5 h-5 muted" /><span class="text-[15px] heading">Change vault passphrase</span>
        </button>
        <button class="w-full flex items-center gap-3 p-4 text-left" :disabled="busy" @click="newRecoveryKey">
          <KeyRound class="w-5 h-5 muted" />
          <span class="flex-1">
            <span class="block text-[15px] heading">New recovery key</span>
            <span class="block text-[12.5px] muted">If the old one may be lost or seen by someone</span>
          </span>
        </button>
        <button class="w-full flex items-center gap-3 p-4 text-left" @click="lockNow">
          <Lock class="w-5 h-5 muted" /><span class="text-[15px] heading">Lock now</span>
        </button>
      </div>
      <p v-if="isNative" class="px-1 mt-2 text-[12px] muted">Screenshots and screen recording are blocked while Secapper is open.</p>
    </section>

    <section>
      <h2 class="px-1 mb-2 text-[12px] font-semibold uppercase tracking-wide muted">Your files</h2>
      <div class="card divide-y divide-brand-border dark:divide-brand-darkBorder">
        <button class="w-full flex items-center gap-3 p-4 text-left" @click="state.tab = 'offline'">
          <CloudOff class="w-5 h-5 muted" /><span class="flex-1 text-[15px] heading">Kept offline on this phone</span><ChevronRight class="w-4 h-4 muted" />
        </button>
        <div class="flex items-center gap-3 p-4">
          <RefreshCw class="w-5 h-5 muted" />
          <div class="flex-1">
            <div class="text-[15px] heading">Update offline copies</div>
            <div class="text-[12.5px] muted">{{ state.settings?.syncPaused ? 'Paused: offline copies keep the version they have.' : 'Newer versions from your other devices replace them.' }}</div>
          </div>
          <button
            role="switch"
            aria-label="Update offline copies"
            :aria-checked="!state.settings?.syncPaused"
            class="w-12 h-7 rounded-full p-0.5 transition"
            :class="!state.settings?.syncPaused ? 'bg-brand-navy dark:bg-[#2E5AA0]' : 'bg-brand-border dark:bg-brand-darkBorder'"
            @click="toggleSync('syncPaused')"
          >
            <span class="block w-6 h-6 rounded-full bg-white shadow transition" :class="!state.settings?.syncPaused && 'translate-x-5'" />
          </button>
        </div>
        <div class="flex items-center gap-3 p-4" :class="state.settings?.syncPaused && 'opacity-50'">
          <Wifi class="w-5 h-5 muted" />
          <div class="flex-1">
            <div class="text-[15px] heading">Only on Wi-Fi</div>
            <div class="text-[12.5px] muted">{{ state.settings?.wifiOnly && onMobileData ? 'On mobile data now: waiting for Wi-Fi.' : 'Save mobile data. Files you upload or open still use it.' }}</div>
          </div>
          <button
            role="switch"
            aria-label="Only on Wi-Fi"
            :aria-checked="!!state.settings?.wifiOnly"
            :disabled="state.settings?.syncPaused"
            class="w-12 h-7 rounded-full p-0.5 transition"
            :class="state.settings?.wifiOnly ? 'bg-brand-navy dark:bg-[#2E5AA0]' : 'bg-brand-border dark:bg-brand-darkBorder'"
            @click="toggleSync('wifiOnly')"
          >
            <span class="block w-6 h-6 rounded-full bg-white shadow transition" :class="state.settings?.wifiOnly && 'translate-x-5'" />
          </button>
        </div>
        <div class="flex items-center gap-3 p-4">
          <Pause class="w-5 h-5 muted" />
          <div class="flex-1">
            <div class="text-[15px] heading">Pause transfers</div>
            <div class="text-[12.5px] muted">{{ state.transfersPaused ? 'Paused. It continues from where it stopped.' : 'Uploads and downloads wait until you resume.' }}</div>
          </div>
          <button
            role="switch"
            aria-label="Pause transfers"
            :aria-checked="state.transfersPaused"
            class="w-12 h-7 rounded-full p-0.5 transition"
            :class="state.transfersPaused ? 'bg-brand-navy dark:bg-[#2E5AA0]' : 'bg-brand-border dark:bg-brand-darkBorder'"
            @click="toggleTransfers"
          >
            <span class="block w-6 h-6 rounded-full bg-white shadow transition" :class="state.transfersPaused && 'translate-x-5'" />
          </button>
        </div>
        <button class="w-full flex items-center gap-3 p-4 text-left" @click="state.tab = 'trash'">
          <Trash2 class="w-5 h-5 muted" /><span class="flex-1 text-[15px] heading">Trash</span><ChevronRight class="w-4 h-4 muted" />
        </button>
      </div>
    </section>

    <section>
      <h2 class="px-1 mb-2 text-[12px] font-semibold uppercase tracking-wide muted">Your devices</h2>
      <div class="card divide-y divide-brand-border dark:divide-brand-darkBorder">
        <button v-for="d in devices" :key="d.deviceId" class="w-full flex items-center gap-3 p-4 text-left" @click="openDevice(d)">
          <component :is="d.platform === 'windows' ? Laptop : Smartphone" class="w-5 h-5 muted shrink-0" />
          <span class="flex-1 min-w-0">
            <span class="block text-[15px] heading truncate">{{ d.name }}<span v-if="d.current" class="muted"> (this phone)</span></span>
            <span class="block text-[12.5px] muted truncate">{{ deviceDetails(d) }}</span>
            <span class="block text-[12.5px] muted">{{ d.current ? 'Active now' : `Last active ${formatDate(d.lastSeenAt)}` }}</span>
          </span>
          <ChevronRight class="w-4 h-4 muted shrink-0" />
        </button>
      </div>
    </section>

    <section>
      <h2 class="px-1 mb-2 text-[12px] font-semibold uppercase tracking-wide muted">Account</h2>
      <div class="card divide-y divide-brand-border dark:divide-brand-darkBorder">
        <div class="flex items-center gap-3 p-4">
          <Server class="w-5 h-5 muted" />
          <div class="min-w-0">
            <div class="text-[15px] heading truncate">{{ state.email }}</div>
            <div class="text-[12.5px] muted truncate">{{ state.settings?.apiUrl }}</div>
          </div>
        </div>
        <button class="w-full flex items-center gap-3 p-4 text-left text-brand-danger" @click="leave">
          <LogOut class="w-5 h-5" /><span class="text-[15px]">Sign out of this phone</span>
        </button>
        <button class="w-full flex items-center gap-3 p-4 text-left text-brand-danger" @click="deleting = true">
          <Trash2 class="w-5 h-5" /><span class="text-[15px]">Delete account</span>
        </button>
      </div>
      <p class="px-1 mt-3 text-[12px] muted text-center">Secapper {{ appVersion }} · end-to-end encrypted</p>
    </section>

    <Sheet v-if="changing" title="Change vault passphrase" @close="changing = false">
      <form class="space-y-4" @submit.prevent="changePassphrase">
        <div>
          <label class="label" for="cur">Current passphrase</label>
          <input id="cur" v-model="current" class="field" type="password" autocomplete="current-password" required />
        </div>
        <div>
          <label class="label" for="new">New passphrase</label>
          <input id="new" v-model="next" class="field" type="password" autocomplete="new-password" minlength="10" required />
        </div>
        <div>
          <label class="label" for="new2">Type the new passphrase again</label>
          <input id="new2" v-model="repeat" class="field" type="password" autocomplete="new-password" required />
        </div>
        <p v-if="passError" class="text-[13px] text-brand-danger" role="alert">{{ passError }}</p>
        <p class="text-[12.5px] muted">Your files are not encrypted again: only the key that protects them changes. Your recovery key still works.</p>
        <button class="btn-primary w-full" type="submit" :disabled="busy">Change passphrase</button>
      </form>
    </Sheet>

    <Sheet v-if="device" :title="device.name" @close="device = null">
      <div class="space-y-1 text-[13.5px] mb-4">
        <p class="heading">{{ platformLabel(device) }}<span v-if="device.current" class="muted"> (this phone)</span></p>
        <p v-if="device.appVersion" class="muted">Secapper {{ device.appVersion }}</p>
        <p class="muted">{{ device.current ? 'Active now' : `Last active ${new Date(device.lastSeenAt).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}` }}</p>
        <p v-if="device.lastCountry" class="muted">Approximate location: {{ regionName(device.lastCountry) }}</p>
        <p v-if="device.createdAt" class="muted">Added {{ formatDate(device.createdAt) }}</p>
      </div>
      <form class="space-y-3 mb-5" @submit.prevent="renameDevice">
        <label class="label" for="dev-name">Name</label>
        <div class="flex gap-2">
          <input id="dev-name" v-model="deviceName" class="field" maxlength="80" required />
          <button class="btn-secondary shrink-0" type="submit" :disabled="busy || deviceName.trim() === device.name"><Pencil class="w-4 h-4" /> Rename</button>
        </div>
      </form>
      <div v-if="!device.current" class="space-y-3">
        <button class="btn w-full text-brand-danger bg-brand-lightRed dark:bg-[#43110D]" :disabled="busy" @click="panic(device)">
          <ShieldAlert class="w-4 h-4" /> Panic Lock
        </button>
        <button class="btn-secondary w-full !text-brand-danger" :disabled="busy" @click="signOutDevice"><LogOut class="w-4 h-4" /> Sign out this device</button>
      </div>
      <p v-else class="text-[12.5px] muted">To sign out this phone, use "Sign out of this phone" under Account.</p>
    </Sheet>

    <Sheet v-if="mfaSheet === 'on' && mfaSetup" title="Turn on two-step sign-in" @close="mfaSheet = null">
      <form class="space-y-4" @submit.prevent="finishMfa">
        <p class="text-[14px]">Add Secapper to an authenticator app (Google Authenticator, Microsoft Authenticator, Authy).</p>
        <a :href="mfaSetup.otpauthUrl" class="btn-primary w-full">Open in authenticator app</a>
        <div>
          <p class="text-[12.5px] muted mb-1">Or type this setup key (time-based):</p>
          <button type="button" class="w-full rounded-lg bg-brand-bg dark:bg-white/10 px-3 py-2.5 font-mono text-[14px] tracking-wider break-all text-left" @click="copyMfaKey">
            {{ mfaSetup.secretKey.match(/.{1,4}/g)?.join(' ') }}
          </button>
        </div>
        <div>
          <label class="label" for="mfa-code">Code from the app</label>
          <input id="mfa-code" v-model="mfaCode" class="field tracking-widest text-center text-[20px]" inputmode="numeric" autocomplete="one-time-code" maxlength="9" required />
        </div>
        <button class="btn-primary w-full" type="submit" :disabled="busy">Turn on</button>
      </form>
    </Sheet>

    <Sheet v-if="mfaSheet === 'off'" title="Turn off two-step sign-in" @close="mfaSheet = null">
      <form class="space-y-4" @submit.prevent="disableMfa">
        <p class="text-[14px]">Confirm it is you. Without two-step sign-in, anyone with your password can sign in.</p>
        <div>
          <label class="label" for="mfa-pw">Account password</label>
          <input id="mfa-pw" v-model="mfaPassword" class="field" type="password" autocomplete="current-password" required />
        </div>
        <div>
          <label class="label" for="mfa-code-off">Code from the app</label>
          <input id="mfa-code-off" v-model="mfaCode" class="field tracking-widest text-center text-[20px]" inputmode="numeric" autocomplete="one-time-code" maxlength="9" required />
        </div>
        <button class="btn-primary w-full !bg-brand-danger" type="submit" :disabled="busy">Turn off</button>
      </form>
    </Sheet>

    <Sheet v-if="deleting" title="Delete account" @close="deleting = false">
      <form class="space-y-4" @submit.prevent="confirmDelete">
        <div class="rounded-lg bg-brand-danger/10 p-3 text-[13.5px] space-y-1.5">
          <p><b>This cannot be undone.</b></p>
          <p>{{ state.email }} is signed out on every phone and PC straight away and cannot be used again.</p>
          <p>All encrypted files, versions, the trash and history are deleted from Secapper's servers <b>within 30 days</b>.</p>
          <p>Files kept offline on this phone are removed too. Save anything you want to keep first.</p>
        </div>
        <div v-if="canUseGoogle" class="flex gap-4 text-[14px]">
          <label class="flex items-center gap-1.5"><input v-model="delWithGoogle" type="radio" :value="false" /> Password</label>
          <label class="flex items-center gap-1.5"><input v-model="delWithGoogle" type="radio" :value="true" /> Google</label>
        </div>
        <div v-if="!delWithGoogle">
          <label class="label" for="del-pw">Account password</label>
          <input id="del-pw" v-model="delPassword" class="field" type="password" autocomplete="current-password" required />
        </div>
        <div v-if="mfaOn">
          <label class="label" for="del-code">Code from the authenticator app</label>
          <input id="del-code" v-model="delCode" class="field tracking-widest text-center text-[20px]" inputmode="numeric" autocomplete="one-time-code" maxlength="9" required />
        </div>
        <div>
          <label class="label" for="del-typed">Type DELETE to confirm</label>
          <input id="del-typed" v-model="delTyped" class="field" autocapitalize="characters" required />
        </div>
        <button class="btn-primary w-full !bg-brand-danger" type="submit" :disabled="busy">Delete my account</button>
      </form>
    </Sheet>
  </div>
</template>
