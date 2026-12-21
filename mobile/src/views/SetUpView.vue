<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { Check, Copy, KeyRound, Loader2, Share2 } from 'lucide-vue-next';
import Brand from '../components/Brand.vue';
import { shareFile } from '../lib/platform';
import { attempt, cloud, recoveryKeySaved, setUpVault, state, toast } from '../store';

const passphrase = ref('');
const confirm = ref('');
const busy = ref(false);
const saved = ref(false);

const problem = computed(() => {
  if (passphrase.value.length > 0 && passphrase.value.length < 10) return 'At least 10 characters. A few random words work well.';
  if (confirm.value && confirm.value !== passphrase.value) return 'The two passphrases are different.';
  return null;
});

async function submit() {
  if (problem.value || confirm.value !== passphrase.value) return;
  busy.value = true;
  // Argon2id takes a few seconds on a phone, by design.
  await attempt(() => setUpVault(passphrase.value));
  busy.value = false;
}

// FR-VLT-02: type back two groups of the key, chosen at random, to show it was written down.
const groups = computed(() => (state.recoveryKey ?? '').split('-'));
const asked = ref<number[]>([]);
const answers = ref(['', '']);
watch(
  () => state.recoveryKey,
  (key) => {
    answers.value = ['', ''];
    saved.value = false;
    const n = key ? key.split('-').length : 0;
    if (n < 2) return void (asked.value = []);
    const a = Math.floor(Math.random() * n);
    let b = Math.floor(Math.random() * (n - 1));
    if (b >= a) b++;
    asked.value = [a, b].sort((x, y) => x - y);
  },
  { immediate: true },
);
const clean = (s: string) => s.replace(/[\s-]/g, '').toUpperCase();
const typedBack = computed(() => asked.value.every((g, i) => clean(answers.value[i] ?? '') === clean(groups.value[g] ?? '')));

async function saveFile() {
  await attempt(() => shareFile(new Blob([`Secapper recovery key\n\n${state.recoveryKey ?? ''}\n`], { type: 'text/plain' }), 'Secapper recovery key.txt'));
}

async function copy() {
  await navigator.clipboard.writeText(state.recoveryKey ?? '');
  toast('Copied. Paste it somewhere safe, then clear your clipboard.', 'info');
}

async function signOutInstead() {
  await attempt(() => cloud().signOut());
}
</script>

<template>
  <main class="flex-1 overflow-y-auto safe-top">
    <div class="max-w-md mx-auto px-6 py-10">
      <!-- Step 2: the recovery key, shown once -->
      <template v-if="state.recoveryKey">
        <Brand title="Save your recovery key" subtitle="If you forget your vault passphrase, this key is the only way back into your files." />
        <div class="card p-5">
          <div class="flex items-center gap-2 text-[13px] font-semibold heading"><KeyRound class="w-4 h-4" /> Recovery key</div>
          <p class="mt-3 font-mono text-[15px] leading-7 tracking-wide break-words heading select-all">{{ state.recoveryKey }}</p>
          <div class="mt-4 grid grid-cols-2 gap-3">
            <button class="btn-secondary" @click="copy"><Copy class="w-4 h-4" /> Copy</button>
            <button class="btn-secondary" @click="saveFile"><Share2 class="w-4 h-4" /> Save or share</button>
          </div>
        </div>
        <ul class="mt-5 space-y-2 text-[13.5px] muted list-disc pl-5">
          <li>Write it on paper or keep it in a password manager.</li>
          <li>Secapper cannot show it again or reset it for you. Nobody, including us, can open your files without it or your passphrase.</li>
        </ul>
        <div v-if="asked.length" class="mt-6 card p-5 space-y-3">
          <p class="text-[13.5px] heading">To check you have it, type these two groups of your key.</p>
          <div v-for="(g, i) in asked" :key="g">
            <label class="label" :for="`group-${i}`">Group {{ g + 1 }} of {{ groups.length }}</label>
            <input
              :id="`group-${i}`"
              v-model="answers[i]"
              class="field font-mono uppercase tracking-widest"
              autocomplete="off"
              autocapitalize="characters"
              spellcheck="false"
              maxlength="6"
            />
          </div>
          <p v-if="answers.every((a) => a.trim().length >= 4) && !typedBack" class="text-[13px] text-brand-danger">
            That does not match your key. Check what you wrote down.
          </p>
        </div>
        <label class="mt-6 flex items-start gap-3 text-[14px] heading">
          <input v-model="saved" type="checkbox" class="mt-0.5 w-5 h-5 accent-brand-navy" />
          I have saved my recovery key somewhere safe.
        </label>
        <button class="btn-primary w-full mt-5" :disabled="!saved || !typedBack" @click="recoveryKeySaved"><Check class="w-4 h-4" /> Open my vault</button>
      </template>

      <!-- Step 1: the vault passphrase -->
      <template v-else>
        <Brand title="Create your vault passphrase" subtitle="It encrypts your vault on this phone. It never leaves your devices, and it is different from your account password." />
        <form class="space-y-4" @submit.prevent="submit">
          <div>
            <label class="label" for="pass">Vault passphrase</label>
            <input id="pass" v-model="passphrase" class="field" type="password" autocomplete="new-password" required />
          </div>
          <div>
            <label class="label" for="confirm">Type it again</label>
            <input id="confirm" v-model="confirm" class="field" type="password" autocomplete="new-password" required />
          </div>
          <p v-if="problem" class="text-[13px] text-brand-danger">{{ problem }}</p>
          <button class="btn-primary w-full" type="submit" :disabled="busy || !!problem || !passphrase || confirm !== passphrase">
            <Loader2 v-if="busy" class="w-4 h-4 animate-spin" />
            {{ busy ? 'Creating your keys…' : 'Create vault' }}
          </button>
        </form>
        <button class="btn-link mt-6 w-full text-center" @click="signOutInstead">Sign out</button>
      </template>
    </div>
  </main>
</template>
