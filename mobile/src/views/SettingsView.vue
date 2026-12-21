<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { Fingerprint, KeyRound, Laptop, Lock, LogOut, Server, ShieldAlert, Smartphone, Timer } from 'lucide-vue-next';
import type { DeviceInfo } from '@secapper/cloud';
import Sheet from '../components/Sheet.vue';
import { appVersion, formatDate, isNative } from '../lib/platform';
import {
  attempt,
  cloud,
  disableBiometricUnlock,
  enableBiometricUnlock,
  lockNow,
  signOut,
  state,
  toast,
  updateSettings,
} from '../store';

const devices = ref<DeviceInfo[]>([]);
const changing = ref(false);
const current = ref('');
const next = ref('');
const busy = ref(false);

const lockChoices = [
  { s: 0, label: 'Right away' },
  { s: 60, label: 'After 1 minute' },
  { s: 300, label: 'After 5 minutes' },
  { s: 900, label: 'After 15 minutes' },
];

onMounted(async () => {
  devices.value = (await attempt(() => cloud().devices())) ?? [];
});

async function toggleBiometrics() {
  if (state.settings?.biometricUnlock) await attempt(() => disableBiometricUnlock());
  else if ((await attempt(() => enableBiometricUnlock())) !== undefined) toast(`${state.biometryLabel} unlock is on.`, 'success');
}

async function panic(d: DeviceInfo) {
  if (!confirm(`Panic Lock ${d.name}? Its protected folders lock and its vault closes at once. It needs the passphrase to open again.`)) return;
  if ((await attempt(() => cloud().sendPanicLock(d.deviceId))) !== undefined) toast(`Panic Lock sent to ${d.name}.`, 'success');
}

async function changePassphrase() {
  busy.value = true;
  if ((await attempt(() => cloud().changePassphrase(current.value, next.value))) !== undefined) {
    toast('Passphrase changed. Use the new one on all your devices.', 'success');
    changing.value = false;
    current.value = next.value = '';
  }
  busy.value = false;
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
        <button class="w-full flex items-center gap-3 p-4 text-left" @click="changing = true">
          <KeyRound class="w-5 h-5 muted" /><span class="text-[15px] heading">Change vault passphrase</span>
        </button>
        <button class="w-full flex items-center gap-3 p-4 text-left" @click="lockNow">
          <Lock class="w-5 h-5 muted" /><span class="text-[15px] heading">Lock now</span>
        </button>
      </div>
      <p v-if="isNative" class="px-1 mt-2 text-[12px] muted">Screenshots and screen recording are blocked while Secapper is open.</p>
    </section>

    <section>
      <h2 class="px-1 mb-2 text-[12px] font-semibold uppercase tracking-wide muted">Your devices</h2>
      <div class="card divide-y divide-brand-border dark:divide-brand-darkBorder">
        <div v-for="d in devices" :key="d.deviceId" class="flex items-center gap-3 p-4">
          <component :is="d.platform === 'windows' ? Laptop : Smartphone" class="w-5 h-5 muted" />
          <div class="flex-1 min-w-0">
            <div class="text-[15px] heading truncate">{{ d.name }}<span v-if="d.current" class="muted"> (this phone)</span></div>
            <div class="text-[12.5px] muted">Last seen {{ formatDate(d.lastSeenAt) }}</div>
          </div>
          <button v-if="!d.current" class="flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[12.5px] font-semibold text-brand-danger bg-brand-lightRed dark:bg-[#43110D]" @click="panic(d)">
            <ShieldAlert class="w-4 h-4" /> Panic Lock
          </button>
        </div>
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
        <p class="text-[12.5px] muted">Your files are not encrypted again: only the key that protects them changes. Your recovery key still works.</p>
        <button class="btn-primary w-full" type="submit" :disabled="busy">Change passphrase</button>
      </form>
    </Sheet>
  </div>
</template>
