<script setup lang="ts">
// Change the vault passphrase (FR-VLT-05). Only the key wrapping changes: files are not
// encrypted again. Deriving the keys (Argon2) takes a few seconds.
import { ref, watch } from 'vue';
import Button from '../common/Button.vue';
import { nativeBridge } from '../../services/nativeBridge';
import { useToast } from '../../composables/useToast';
import { KeyRound, X } from 'lucide-vue-next';

const props = defineProps<{ open: boolean }>();
const emit = defineEmits<{ close: [] }>();
const toast = useToast();

const current = ref('');
const next = ref('');
const repeat = ref('');
const error = ref('');
const busy = ref(false);

watch(
  () => props.open,
  () => {
    current.value = next.value = repeat.value = error.value = '';
  },
);

async function submit() {
  error.value = '';
  if (next.value.length < 10) {
    error.value = 'Use at least 10 characters for the new passphrase.';
    return;
  }
  if (next.value !== repeat.value) {
    error.value = 'The new passphrases do not match.';
    return;
  }
  if (next.value === current.value) {
    error.value = 'The new passphrase is the same as the current one.';
    return;
  }
  busy.value = true;
  try {
    await nativeBridge.cloud.changePassphrase(current.value, next.value);
    toast.success('Passphrase changed', 'Use the new passphrase from now on, on all your devices.');
    emit('close');
  } catch (err: any) {
    error.value = err?.message ?? String(err);
  } finally {
    busy.value = false;
  }
}

const input =
  'w-full rounded-md border border-[#D0D5DD] dark:border-[#1E293B] bg-white dark:bg-[#0B1626] px-3 py-2 text-sm text-[#101828] dark:text-[#F8FAFC] focus:outline-none focus:ring-2 focus:ring-[#122D55]/30';
const label = 'block text-xs font-medium text-[#344054] dark:text-[#CBD5E1] mb-1';
</script>

<template>
  <div v-if="open" class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" @click.self="!busy && emit('close')">
    <div class="sec-card bg-white dark:bg-[#0F1E30] w-full max-w-md p-5" role="dialog" aria-modal="true" aria-label="Change vault passphrase">
      <div class="flex items-center justify-between mb-2">
        <h3 class="flex items-center gap-2 text-base font-semibold text-[#101828] dark:text-[#F8FAFC]">
          <KeyRound class="w-4 h-4 text-[#122D55] dark:text-[#93C5FD]" />
          Change vault passphrase
        </h3>
        <button class="p-1 rounded text-[#667085] hover:bg-black/5 dark:hover:bg-white/5" title="Close" :disabled="busy" @click="emit('close')">
          <X class="w-4 h-4" />
        </button>
      </div>
      <p class="text-sm text-[#667085] dark:text-[#94A3B8] mb-4">
        Your files stay as they are; only the passphrase that opens the vault changes. Your recovery key keeps working.
      </p>
      <form class="space-y-3" @submit.prevent="submit">
        <div>
          <label :class="label" for="pass-current">Current passphrase</label>
          <input id="pass-current" v-model="current" :class="input" type="password" autocomplete="current-password" required autofocus />
        </div>
        <div>
          <label :class="label" for="pass-new">New passphrase</label>
          <input id="pass-new" v-model="next" :class="input" type="password" autocomplete="new-password" required />
        </div>
        <div>
          <label :class="label" for="pass-repeat">Type the new passphrase again</label>
          <input id="pass-repeat" v-model="repeat" :class="input" type="password" autocomplete="new-password" required />
        </div>
        <p v-if="error" class="text-sm text-[#B42318]" role="alert">{{ error }}</p>
        <p v-else-if="busy" class="text-xs text-[#667085]">This takes a few seconds…</p>
        <div class="flex justify-end gap-2 pt-1">
          <Button type="button" variant="ghost" size="md" :disabled="busy" @click="emit('close')">Cancel</Button>
          <Button type="submit" variant="navy" size="md" :loading="busy">Change passphrase</Button>
        </div>
        <p class="text-[11px] text-[#98A2B3]">Use at least 10 characters; a few random words work well.</p>
      </form>
    </div>
  </div>
</template>
