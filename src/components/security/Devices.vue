<script setup lang="ts">
// Signed-in devices (FR-DEV-01, FR-DEV-02, FR-DEV-04): see every PC and phone on the account,
// rename them, and sign out another device. This PC signs out from the Cloud Vault page.
import { onMounted, ref } from 'vue';
import { Monitor, Smartphone, Pencil, LogOut, MonitorSmartphone } from 'lucide-vue-next';
import Button from '../common/Button.vue';
import { nativeBridge } from '../../services/nativeBridge';
import { useToast } from '../../composables/useToast';
import type { CloudDevice } from '../../types';

const toast = useToast();
const devices = ref<CloudDevice[] | null>(null);
const loadError = ref('');
const editingId = ref<string | null>(null);
const editName = ref('');
const busy = ref(false);

const input =
  'w-full rounded-md border border-[#D0D5DD] dark:border-[#1E293B] bg-white dark:bg-[#0B1626] px-3 py-1.5 text-sm text-[#101828] dark:text-[#F8FAFC] focus:outline-none focus:ring-2 focus:ring-[#122D55]/30';

async function load() {
  loadError.value = '';
  try {
    const list = await nativeBridge.cloud.devices();
    // This PC first, then the most recently active.
    devices.value = [...list].sort((a, b) => Number(b.current) - Number(a.current) || b.lastSeenAt.localeCompare(a.lastSeenAt));
  } catch (e) {
    devices.value = null;
    loadError.value = e instanceof Error ? e.message : String(e);
  }
}

function startRename(d: CloudDevice) {
  editingId.value = d.deviceId;
  editName.value = d.name;
}

async function saveRename(d: CloudDevice) {
  const name = editName.value.trim();
  if (!name || name === d.name) {
    editingId.value = null;
    return;
  }
  busy.value = true;
  try {
    await nativeBridge.cloud.renameDevice(d.deviceId, name);
    editingId.value = null;
    await load();
  } catch (e) {
    toast.error('Could not rename the device', e instanceof Error ? e.message : String(e));
  } finally {
    busy.value = false;
  }
}

async function signOutDevice(d: CloudDevice) {
  if (!window.confirm(`Sign out ${d.name}? It must sign in and open the vault again. Its files are not deleted.`)) return;
  busy.value = true;
  try {
    await nativeBridge.cloud.signOutDevice(d.deviceId);
    toast.success('Device signed out', `${d.name} is signed out.`);
    await load();
  } catch (e) {
    toast.error('Could not sign out the device', e instanceof Error ? e.message : String(e));
  } finally {
    busy.value = false;
  }
}

function relative(iso: string) {
  const ms = Date.now() - new Date(iso).getTime();
  const min = Math.round(ms / 60000);
  if (min < 2) return 'just now';
  if (min < 60) return `${min} minutes ago`;
  const h = Math.round(min / 60);
  if (h < 24) return h === 1 ? '1 hour ago' : `${h} hours ago`;
  const d = Math.round(h / 24);
  if (d < 7) return d === 1 ? 'yesterday' : `${d} days ago`;
  return new Date(iso).toLocaleDateString([], { dateStyle: 'medium' });
}

function day(iso: string) {
  return new Date(iso).toLocaleDateString([], { dateStyle: 'medium' });
}

onMounted(load);
defineExpose({ load });
</script>

<template>
  <div class="rounded-xl border border-[#E4E7EC] dark:border-[#1E293B] bg-white dark:bg-[#0F1E30] shadow-subtle p-5">
    <div class="flex items-center gap-3">
      <MonitorSmartphone class="w-5 h-5 text-[#122D55] dark:text-[#93C5FD]" />
      <div class="flex-1">
        <div class="font-semibold text-[#101828] dark:text-white">Your devices</div>
        <div class="text-sm text-[#667085] dark:text-[#94A3B8]">PCs and phones signed in to your account. Sign out any you do not recognise.</div>
      </div>
    </div>

    <p v-if="loadError" class="mt-4 text-sm text-[#B42318]" role="alert">{{ loadError }}</p>
    <p v-else-if="!devices" class="mt-4 text-sm text-[#667085]">Loading…</p>
    <ul v-else class="mt-4 divide-y divide-[#E4E7EC] dark:divide-[#1E293B] border-t border-[#E4E7EC] dark:border-[#1E293B]">
      <li v-for="d in devices" :key="d.deviceId" class="py-3 flex items-start gap-3">
        <component :is="d.platform === 'android' ? Smartphone : Monitor" class="w-5 h-5 mt-0.5 text-[#667085] dark:text-[#94A3B8]" />
        <div class="flex-1 min-w-0">
          <form v-if="editingId === d.deviceId" class="flex gap-2" @submit.prevent="saveRename(d)">
            <input
              v-model="editName"
              :class="input"
              maxlength="64"
              required
              autofocus
              aria-label="Device name"
              @keydown.esc="editingId = null"
            />
            <Button type="submit" variant="navy" size="sm" :loading="busy">Save</Button>
            <Button type="button" variant="ghost" size="sm" :disabled="busy" @click="editingId = null">Cancel</Button>
          </form>
          <div v-else class="font-medium text-[#101828] dark:text-white truncate">
            {{ d.name }}
            <span v-if="d.current" class="ml-1 rounded bg-[#ECFDF3] dark:bg-[#053321] px-1.5 py-0.5 text-[11px] font-medium text-[#027A48] dark:text-[#6CE9A6]">This PC</span>
          </div>
          <div class="text-xs text-[#667085] dark:text-[#94A3B8] mt-0.5">
            {{ d.platform === 'android' ? 'Android phone' : 'Windows PC' }}<template v-if="d.appVersion"> · Secapper {{ d.appVersion }}</template>
            · Last active {{ d.current ? 'now' : relative(d.lastSeenAt) }}
            <template v-if="d.lastCountry"> · Near {{ d.lastCountry }}</template>
            <template v-if="d.createdAt"> · First signed in {{ day(d.createdAt) }}</template>
          </div>
        </div>
        <div v-if="editingId !== d.deviceId" class="flex gap-1 shrink-0">
          <Button variant="ghost" size="sm" title="Rename" :disabled="busy" @click="startRename(d)">
            <Pencil class="w-4 h-4" />
          </Button>
          <Button v-if="!d.current" variant="secondary" size="sm" :disabled="busy" @click="signOutDevice(d)">
            <template #icon><LogOut class="w-3.5 h-3.5" /></template>
            Sign out
          </Button>
        </div>
      </li>
    </ul>
  </div>
</template>
