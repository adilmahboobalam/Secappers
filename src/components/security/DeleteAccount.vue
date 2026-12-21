<script setup lang="ts">
// Delete the account (FR-ACC-06). The user is told what happens before confirming, and proves it
// is them again: the account password, or Google, plus a code when two-step sign-in is on.
import { ref } from 'vue';
import { Trash2 } from 'lucide-vue-next';
import Button from '../common/Button.vue';
import { nativeBridge } from '../../services/nativeBridge';
import { useToast } from '../../composables/useToast';

const props = defineProps<{ email: string | null; usesGoogle?: boolean; mfaEnabled?: boolean }>();
const emit = defineEmits<{ deleted: [] }>();
const toast = useToast();
const open = ref(false);
const withGoogle = ref(false);
const password = ref('');
const code = ref('');
const typed = ref('');
const busy = ref(false);

const input =
  'w-full rounded-md border border-[#D0D5DD] dark:border-[#1E293B] bg-white dark:bg-[#0B1626] px-3 py-2 text-sm text-[#101828] dark:text-[#F8FAFC] focus:outline-none focus:ring-2 focus:ring-[#C5202B]/30';

function cancel() {
  open.value = false;
  password.value = '';
  code.value = '';
  typed.value = '';
}

async function confirmDelete() {
  if (typed.value.trim().toLowerCase() !== 'delete') return toast.warning('Type DELETE to confirm');
  busy.value = true;
  try {
    await nativeBridge.cloud.deleteAccount(withGoogle.value ? null : password.value, code.value.trim() || undefined);
    toast.success('Account deleted', 'You are signed out on every device. All your data is removed from Secapper within 30 days.');
    cancel();
    emit('deleted');
  } catch (e) {
    toast.error('The account was not deleted', e instanceof Error ? e.message : String(e));
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <div class="rounded-xl border border-[#FDA29B] dark:border-[#7A271A] bg-white dark:bg-[#0F1E30] shadow-subtle p-5">
    <div class="flex items-center gap-3">
      <Trash2 class="w-5 h-5 text-[#C5202B]" />
      <div class="flex-1">
        <div class="font-semibold text-[#101828] dark:text-white">Delete account</div>
        <div class="text-sm text-[#667085] dark:text-[#94A3B8]">Removes your Secapper account and everything stored in it.</div>
      </div>
      <Button v-if="!open" variant="secondary" size="sm" @click="open = true">Delete account…</Button>
    </div>

    <form v-if="open" class="mt-4 space-y-3 border-t border-[#E4E7EC] dark:border-[#1E293B] pt-4" @submit.prevent="confirmDelete">
      <div class="rounded-md bg-[#FEF3F2] dark:bg-[#2A1215] p-3 text-sm text-[#7A271A] dark:text-[#FDA29B] space-y-1">
        <p><b>This cannot be undone.</b> When you confirm:</p>
        <ul class="list-disc pl-5 space-y-0.5">
          <li>{{ email ?? 'This account' }} is signed out on every PC and phone straight away and cannot be used again.</li>
          <li>All encrypted files, versions, the trash, devices and activity history are deleted from the server and its storage <b>within 30 days</b>.</li>
          <li>Files already on your PCs (your Vault and backed-up folders) stay on those PCs. Download anything you want to keep first.</li>
        </ul>
      </div>
      <div v-if="usesGoogle" class="flex gap-4 text-sm text-[#344054] dark:text-[#CBD5E1]">
        <label class="flex items-center gap-1.5"><input v-model="withGoogle" type="radio" :value="false" /> Confirm with my password</label>
        <label class="flex items-center gap-1.5"><input v-model="withGoogle" type="radio" :value="true" /> Confirm with Google</label>
      </div>
      <input v-if="!withGoogle" v-model="password" :class="input" type="password" autocomplete="current-password" required aria-label="Account password" placeholder="Account password" />
      <p v-else class="text-xs text-[#667085]">Your browser opens Google's sign-in page. Choose the same Google account.</p>
      <input v-if="mfaEnabled" v-model="code" :class="input" inputmode="numeric" autocomplete="one-time-code" maxlength="9" required aria-label="Code from the authenticator app" placeholder="6-digit code from your authenticator app" />
      <input v-model="typed" :class="input" required aria-label="Type DELETE to confirm" placeholder="Type DELETE to confirm" />
      <div class="flex gap-2">
        <Button type="submit" variant="danger" size="md" :loading="busy">Delete my account</Button>
        <Button type="button" variant="ghost" size="md" :disabled="busy" @click="cancel">Cancel</Button>
      </div>
    </form>
  </div>
</template>
