<script setup lang="ts">
// Locked vault folders (FR-LCK-02..06) on the phone: lock, open, change the password, or set a
// new one with the recovery key. The folder key never leaves the phone.
import { computed, ref } from 'vue';
import { KeyRound, Loader2, Lock } from 'lucide-vue-next';
import Sheet from './Sheet.vue';
import { cloud, toast, type VaultItem } from '../store';

export type FolderLockMode = 'lock' | 'open' | 'change' | 'recover';

const props = defineProps<{ item: VaultItem; mode: FolderLockMode }>();
const emit = defineEmits<{ close: []; done: [mode: FolderLockMode] }>();

const mode = ref<FolderLockMode>(props.mode);
const password = ref('');
const confirmPassword = ref('');
const recoveryKey = ref('');
const error = ref('');
const busy = ref(false);

const titles: Record<FolderLockMode, string> = {
  lock: 'Lock this folder',
  open: 'Open locked folder',
  change: 'Change folder password',
  recover: 'Set a new folder password',
};
const needsConfirm = computed(() => mode.value !== 'open');

async function submit() {
  error.value = '';
  if (needsConfirm.value && password.value !== confirmPassword.value) {
    error.value = 'The passwords do not match.';
    return;
  }
  busy.value = true;
  try {
    const c = cloud();
    if (mode.value === 'lock') await c.lockFolder(props.item.itemId, password.value);
    else if (mode.value === 'open') await c.openFolder(props.item.itemId, password.value);
    else if (mode.value === 'change') await c.changeFolderPassword(props.item.itemId, password.value);
    else await c.recoverFolder(props.item.itemId, recoveryKey.value, password.value);
    if (mode.value === 'lock') toast(`${props.item.name} is locked with its own password.`, 'success');
    if (mode.value === 'change') toast('Folder password changed on all your devices.', 'success');
    if (mode.value === 'recover') toast('New folder password set. Use it from now on.', 'success');
    emit('done', mode.value);
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    busy.value = false;
    password.value = confirmPassword.value = '';
  }
}
</script>

<template>
  <Sheet :title="titles[mode]" @close="emit('close')">
    <p class="text-[13.5px] muted mb-4">
      <template v-if="mode === 'lock'">
        "{{ item.name }}" gets its own password on top of your vault passphrase. Everything inside is encrypted again with the
        folder's own key.
      </template>
      <template v-else-if="mode === 'open'">Enter the password of "{{ item.name }}". It closes after 5 minutes without use.</template>
      <template v-else-if="mode === 'change'">The new password works on all your devices.</template>
      <template v-else>Your recovery key opens "{{ item.name }}" when its password is forgotten.</template>
    </p>
    <form class="space-y-3" @submit.prevent="submit">
      <textarea v-if="mode === 'recover'" v-model="recoveryKey" class="field font-mono" rows="3" placeholder="Recovery key" required />
      <input
        v-model="password"
        class="field"
        type="password"
        :placeholder="mode === 'open' ? 'Folder password' : 'New folder password (8+ characters)'"
        :autocomplete="mode === 'open' ? 'current-password' : 'new-password'"
        autofocus
        required
      />
      <input v-if="needsConfirm" v-model="confirmPassword" class="field" type="password" placeholder="Type it again" autocomplete="new-password" required />
      <p v-if="error" class="text-[13px] text-brand-danger" role="alert">{{ error }}</p>
      <button class="btn-primary w-full" type="submit" :disabled="busy">
        <Loader2 v-if="busy" class="w-4 h-4 animate-spin" />
        <KeyRound v-else-if="mode === 'recover'" class="w-4 h-4" />
        <Lock v-else class="w-4 h-4" />
        {{ mode === 'lock' ? 'Lock folder' : mode === 'open' ? 'Open' : 'Save password' }}
      </button>
      <button v-if="mode === 'open'" type="button" class="w-full text-[13px] text-brand-navy dark:text-[#93C5FD] py-2" @click="mode = 'recover'">
        Forgot it? Use your recovery key
      </button>
    </form>
  </Sheet>
</template>
