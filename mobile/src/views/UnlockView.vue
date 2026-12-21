<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { Fingerprint, Loader2, LogOut } from 'lucide-vue-next';
import Brand from '../components/Brand.vue';
import { attempt, recover, signOut, state, unlock, unlockWithBiometrics } from '../store';

const mode = ref<'passphrase' | 'recover'>('passphrase');
const passphrase = ref('');
const useBiometrics = ref(false);
const recoveryKey = ref('');
const newPassphrase = ref('');
const busy = ref(false);

async function tryBiometrics() {
  busy.value = true;
  await attempt(() => unlockWithBiometrics());
  busy.value = false;
}

onMounted(() => {
  if (state.settings?.biometricUnlock) void tryBiometrics();
});

async function submit() {
  busy.value = true;
  await attempt(() => unlock(passphrase.value, useBiometrics.value));
  busy.value = false;
  passphrase.value = '';
}

async function submitRecovery() {
  busy.value = true;
  await attempt(() => recover(recoveryKey.value, newPassphrase.value));
  busy.value = false;
}

async function leave() {
  if (confirm('Sign out of Secapper on this phone? Files kept offline are removed from the phone; your cloud files stay.')) {
    await attempt(() => signOut());
  }
}
</script>

<template>
  <main class="flex-1 overflow-y-auto safe-top">
    <div class="max-w-md mx-auto px-6 py-10">
      <template v-if="mode === 'passphrase'">
        <Brand title="Your vault is locked" :subtitle="state.email ?? undefined" />

        <button v-if="state.settings?.biometricUnlock" class="btn-primary w-full mb-6" :disabled="busy" @click="tryBiometrics">
          <Fingerprint class="w-5 h-5" /> Unlock with {{ state.biometryLabel.toLowerCase() }}
        </button>

        <form class="space-y-4" @submit.prevent="submit">
          <div>
            <label class="label" for="pass">Vault passphrase</label>
            <input id="pass" v-model="passphrase" class="field" type="password" autocomplete="current-password" required />
          </div>
          <label v-if="state.biometryAvailable && !state.settings?.biometricUnlock" class="flex items-center gap-3 text-[14px] heading">
            <input v-model="useBiometrics" type="checkbox" class="w-5 h-5 accent-brand-navy" />
            Use {{ state.biometryLabel.toLowerCase() }} next time
          </label>
          <button class="btn-primary w-full" type="submit" :disabled="busy || !passphrase">
            <Loader2 v-if="busy" class="w-4 h-4 animate-spin" />
            {{ busy ? 'Opening…' : 'Unlock' }}
          </button>
        </form>
        <button class="btn-link mt-6 w-full text-center" @click="mode = 'recover'">Forgot your passphrase?</button>
      </template>

      <template v-else>
        <Brand title="Use your recovery key" subtitle="Type the recovery key you saved when you created the vault, then choose a new passphrase." />
        <form class="space-y-4" @submit.prevent="submitRecovery">
          <div>
            <label class="label" for="rk">Recovery key</label>
            <textarea id="rk" v-model="recoveryKey" class="field font-mono" rows="3" autocapitalize="characters" spellcheck="false" required />
          </div>
          <div>
            <label class="label" for="np">New vault passphrase</label>
            <input id="np" v-model="newPassphrase" class="field" type="password" autocomplete="new-password" minlength="10" required />
          </div>
          <button class="btn-primary w-full" type="submit" :disabled="busy">
            <Loader2 v-if="busy" class="w-4 h-4 animate-spin" /> Recover my vault
          </button>
        </form>
        <button class="btn-link mt-6 w-full text-center" @click="mode = 'passphrase'">Back</button>
      </template>

      <button class="mt-10 mx-auto flex items-center gap-2 text-[13px] muted" @click="leave"><LogOut class="w-4 h-4" /> Sign out</button>
    </div>
  </main>
</template>
