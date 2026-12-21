<script setup lang="ts">
// Two-step sign-in (FR-ACC-04): turn on with an authenticator app, turn off with password and code.
import { computed, onMounted, ref } from 'vue';
import { KeyRound, ShieldCheck } from 'lucide-vue-next';
import Button from '../common/Button.vue';
import { nativeBridge } from '../../services/nativeBridge';
import { useToast } from '../../composables/useToast';
import type { MfaSetup } from '../../types';

const emit = defineEmits<{ changed: [] }>();
const toast = useToast();
const enabled = ref<boolean | null>(null);
const setup = ref<MfaSetup | null>(null);
const turningOff = ref(false);
const code = ref('');
const password = ref('');
const busy = ref(false);

/** The key in groups of four, easier to type into an authenticator app. */
const grouped = computed(() => setup.value?.secretKey.match(/.{1,4}/g)?.join(' ') ?? '');

const input =
  'w-full rounded-md border border-[#D0D5DD] dark:border-[#1E293B] bg-white dark:bg-[#0B1626] px-3 py-2 text-sm text-[#101828] dark:text-[#F8FAFC] focus:outline-none focus:ring-2 focus:ring-[#122D55]/30';

async function load() {
  try {
    enabled.value = (await nativeBridge.cloud.account()).mfaEnabled;
  } catch {
    enabled.value = null;
  }
}

async function act(fn: () => Promise<unknown>, fail: string) {
  busy.value = true;
  try {
    await fn();
    return true;
  } catch (e) {
    toast.error(fail, e instanceof Error ? e.message : String(e));
    return false;
  } finally {
    busy.value = false;
  }
}

async function start() {
  await act(async () => {
    setup.value = await nativeBridge.cloud.mfaStart();
  }, 'Could not start');
}

async function finish() {
  if (await act(() => nativeBridge.cloud.mfaFinish(code.value.trim()), 'Not turned on')) {
    toast.success('Two-step sign-in is on', 'New sign-ins on any device now need a code from your authenticator app.');
    setup.value = null;
    code.value = '';
    await load();
    emit('changed');
  }
}

async function turnOff() {
  if (await act(() => nativeBridge.cloud.mfaDisable(password.value, code.value.trim()), 'Not turned off')) {
    toast.warning('Two-step sign-in is off', 'Anyone with your password can now sign in.');
    turningOff.value = false;
    password.value = code.value = '';
    await load();
    emit('changed');
  }
}

async function copyKey() {
  if (setup.value) await navigator.clipboard.writeText(setup.value.secretKey);
  toast.info('Key copied');
}

onMounted(load);
defineExpose({ start });
</script>

<template>
  <div class="rounded-xl border border-[#E4E7EC] dark:border-[#1E293B] bg-white dark:bg-[#0F1E30] shadow-subtle p-5">
    <div class="flex items-center gap-3">
      <component :is="enabled ? ShieldCheck : KeyRound" class="w-5 h-5" :class="enabled ? 'text-[#12B76A]' : 'text-[#667085]'" />
      <div class="flex-1">
        <div class="font-semibold text-[#101828] dark:text-white">Two-step sign-in {{ enabled === null ? '' : enabled ? 'is on' : 'is off' }}</div>
        <div class="text-sm text-[#667085] dark:text-[#94A3B8]">
          {{ enabled ? 'Signing in on a new device needs your password and a code from your authenticator app.' : 'Add a code from an authenticator app (Google Authenticator, Microsoft Authenticator, Authy) to every new sign-in.' }}
        </div>
      </div>
      <Button v-if="enabled === false && !setup" variant="navy" size="sm" :loading="busy" @click="start">Turn on</Button>
      <Button v-if="enabled && !turningOff" variant="secondary" size="sm" @click="turningOff = true">Turn off</Button>
    </div>

    <form v-if="setup" class="mt-4 space-y-3 border-t border-[#E4E7EC] dark:border-[#1E293B] pt-4" @submit.prevent="finish">
      <p class="text-sm text-[#344054] dark:text-[#CBD5E1]">
        1. In your authenticator app, add an account and choose <b>enter a setup key</b>. Type this key (time-based):
      </p>
      <div class="flex items-center gap-2">
        <code class="flex-1 rounded-md bg-[#F2F4F7] dark:bg-[#0B1626] px-3 py-2 font-mono text-sm tracking-wider select-all">{{ grouped }}</code>
        <Button type="button" variant="secondary" size="sm" @click="copyKey">Copy</Button>
      </div>
      <p class="text-sm text-[#344054] dark:text-[#CBD5E1]">2. Enter the {{ setup.codeLength }}-digit code the app shows:</p>
      <div class="flex gap-2">
        <input v-model="code" :class="input" inputmode="numeric" autocomplete="one-time-code" maxlength="9" required aria-label="Code from the authenticator app" />
        <Button type="submit" variant="navy" size="md" :loading="busy">Turn on</Button>
        <Button type="button" variant="ghost" size="md" @click="setup = null">Cancel</Button>
      </div>
      <p class="text-xs text-[#667085]">Keep your recovery key too: it opens the vault, but the code is needed to sign in.</p>
    </form>

    <form v-if="turningOff" class="mt-4 space-y-3 border-t border-[#E4E7EC] dark:border-[#1E293B] pt-4" @submit.prevent="turnOff">
      <p class="text-sm text-[#344054] dark:text-[#CBD5E1]">Confirm it is you: enter your account password and a current code.</p>
      <input v-model="password" :class="input" type="password" autocomplete="current-password" required aria-label="Account password" placeholder="Account password" />
      <div class="flex gap-2">
        <input v-model="code" :class="input" inputmode="numeric" autocomplete="one-time-code" maxlength="9" required aria-label="Code from the authenticator app" placeholder="6-digit code" />
        <Button type="submit" variant="danger" size="md" :loading="busy">Turn off</Button>
        <Button type="button" variant="ghost" size="md" @click="turningOff = false">Cancel</Button>
      </div>
    </form>
  </div>
</template>
