<script setup lang="ts">
// Locked vault folders (FR-LCK-02..06): put a password on a folder, open it, change the
// password, or set a new one with the recovery key. The folder key is opened on this PC only.
import { computed, ref, watch } from 'vue';
import Button from '../common/Button.vue';
import { nativeBridge } from '../../services/nativeBridge';
import { Lock, KeyRound, X } from 'lucide-vue-next';
import type { VaultItem } from '../../types';

export type FolderLockMode = 'lock' | 'open' | 'change' | 'recover';

const props = defineProps<{ item: VaultItem | null; mode: FolderLockMode }>();
const emit = defineEmits<{ close: []; done: [mode: FolderLockMode] }>();

const password = ref('');
const confirm = ref('');
const recoveryKey = ref('');
const error = ref('');
const busy = ref(false);
const mode = ref<FolderLockMode>(props.mode);

watch(
  () => [props.item, props.mode] as const,
  () => {
    mode.value = props.mode;
    password.value = confirm.value = recoveryKey.value = error.value = '';
  },
);

const titles: Record<FolderLockMode, string> = {
  lock: 'Lock this folder',
  open: 'Open locked folder',
  change: 'Change folder password',
  recover: 'Set a new folder password',
};
const needsConfirm = computed(() => mode.value !== 'open');

async function submit() {
  const item = props.item;
  if (!item) return;
  error.value = '';
  if (needsConfirm.value && password.value !== confirm.value) {
    error.value = 'The passwords do not match.';
    return;
  }
  busy.value = true;
  try {
    if (mode.value === 'lock') await nativeBridge.cloud.lockFolder(item.itemId, password.value);
    else if (mode.value === 'open') await nativeBridge.cloud.openLockedFolder(item.itemId, password.value);
    else if (mode.value === 'change') await nativeBridge.cloud.changeFolderPassword(item.itemId, password.value);
    else await nativeBridge.cloud.recoverFolder(item.itemId, recoveryKey.value, password.value);
    emit('done', mode.value);
  } catch (err: any) {
    error.value = err?.message ?? String(err);
  } finally {
    busy.value = false;
    password.value = confirm.value = '';
  }
}

const input =
  'w-full rounded-md border border-[#D0D5DD] dark:border-[#1E293B] bg-white dark:bg-[#0B1626] px-3 py-2 text-sm text-[#101828] dark:text-[#F8FAFC] focus:outline-none focus:ring-2 focus:ring-[#122D55]/30';
const label = 'block text-xs font-medium text-[#344054] dark:text-[#CBD5E1] mb-1';
</script>

<template>
  <div v-if="item" class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" @click.self="emit('close')">
    <div class="sec-card bg-white dark:bg-[#0F1E30] w-full max-w-md p-5" role="dialog" aria-modal="true" :aria-label="titles[mode]">
      <div class="flex items-center justify-between mb-2">
        <h3 class="flex items-center gap-2 text-base font-semibold text-[#101828] dark:text-[#F8FAFC]">
          <KeyRound v-if="mode === 'recover'" class="w-4 h-4 text-[#C5202B]" />
          <Lock v-else class="w-4 h-4 text-[#122D55] dark:text-[#93C5FD]" />
          {{ titles[mode] }}
        </h3>
        <button class="p-1 rounded text-[#667085] hover:bg-black/5 dark:hover:bg-white/5" title="Close" @click="emit('close')">
          <X class="w-4 h-4" />
        </button>
      </div>

      <p class="text-sm text-[#667085] dark:text-[#94A3B8] mb-4">
        <template v-if="mode === 'lock'">
          "{{ item.name }}" gets its own password, on top of your vault passphrase. Everything inside is encrypted again with
          the folder's own key. Its contents are not kept in the Vault folder on your PCs while it is locked.
        </template>
        <template v-else-if="mode === 'open'">
          Enter the password of "{{ item.name }}". It stays open on this PC for 5 minutes after you last use it.
        </template>
        <template v-else-if="mode === 'change'">The new password works on all your devices.</template>
        <template v-else>Your recovery key opens "{{ item.name }}" when its password is forgotten.</template>
      </p>

      <form class="space-y-3" @submit.prevent="submit">
        <div v-if="mode === 'recover'">
          <label :class="label" for="folder-recovery">Recovery key</label>
          <textarea id="folder-recovery" v-model="recoveryKey" :class="input + ' font-mono'" rows="3" required />
        </div>
        <div>
          <label :class="label" for="folder-pass">{{ mode === 'open' ? 'Folder password' : 'New folder password' }}</label>
          <input
            id="folder-pass"
            v-model="password"
            :class="input"
            type="password"
            :autocomplete="mode === 'open' ? 'current-password' : 'new-password'"
            :minlength="mode === 'open' ? 1 : 8"
            required
            autofocus
          />
        </div>
        <div v-if="needsConfirm">
          <label :class="label" for="folder-pass2">Type it again</label>
          <input id="folder-pass2" v-model="confirm" :class="input" type="password" autocomplete="new-password" required />
        </div>
        <p v-if="error" class="text-sm text-[#B42318]" role="alert">{{ error }}</p>
        <div class="flex items-center justify-between pt-1">
          <button
            v-if="mode === 'open'"
            type="button"
            class="text-xs text-[#122D55] dark:text-[#93C5FD] hover:underline"
            @click="mode = 'recover'"
          >
            Forgot it? Use your recovery key
          </button>
          <span v-else />
          <Button type="submit" variant="navy" size="md" :loading="busy">
            {{ mode === 'lock' ? 'Lock folder' : mode === 'open' ? 'Open' : 'Save password' }}
          </Button>
        </div>
        <p v-if="mode === 'lock'" class="text-[11px] text-[#98A2B3]">
          Use at least 8 characters. If you forget it, your recovery key can set a new one.
        </p>
      </form>
    </div>
  </div>
</template>
