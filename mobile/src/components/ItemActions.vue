<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { CloudDownload, CloudOff, Eye, FolderInput, History, KeyRound, Loader2, Lock, LockOpen, Pencil, RotateCcw, Trash2 } from 'lucide-vue-next';
import type { DeviceInfo, FileVersion } from '@secapper/cloud';
import ItemIcon from './ItemIcon.vue';
import MoveSheet from './MoveSheet.vue';
import PreviewSheet from './PreviewSheet.vue';
import Sheet from './Sheet.vue';
import * as offline from '../lib/offline';
import { formatDate, formatSize } from '../lib/platform';
import { attempt, cloud, toast, type VaultItem } from '../store';

const props = defineProps<{ item: VaultItem }>();
const emit = defineEmits<{ close: []; changed: []; open: []; lock: [mode: 'lock' | 'open' | 'change'] }>();

const mode = ref<'menu' | 'rename' | 'versions' | 'move'>('menu');
const newName = ref(props.item.name);
const isKept = ref(false);
const busy = ref(false);
const keepProgress = ref<string | null>(null);
const versions = ref<FileVersion[]>([]);
const devices = ref<Record<string, DeviceInfo>>({});
const viewing = ref<FileVersion | null>(null);
const isFile = props.item.type === 'file';

onMounted(async () => {
  isKept.value = await offline.isOffline(props.item.itemId);
});

async function toggleOffline() {
  busy.value = true;
  if (isKept.value) {
    await attempt(() => offline.removeOffline(props.item.itemId));
    toast(`${props.item.name} is no longer kept on this phone.`, 'info');
  } else {
    const ok = await attempt(() => offline.keepOffline(cloud(), props.item, (d, c) => (keepProgress.value = c > 1 ? `${d} of ${c}` : null)));
    if (ok) toast(`${props.item.name} opens without a connection now. It stays encrypted on the phone.`, 'success');
  }
  busy.value = false;
  emit('changed');
}

/** Locked folder actions need the folder open first. */
function lockAction(mode: 'change' | 'remove') {
  if (!cloud().isFolderOpen(props.item.itemId)) {
    toast('Enter the folder password first.', 'info');
    return emit('lock', 'open');
  }
  if (mode === 'change') return emit('lock', 'change');
  void removeLock();
}

async function removeLock() {
  if (!confirm(`Remove the password from ${props.item.name}? Its files are encrypted with your vault key again.`)) return;
  busy.value = true;
  if ((await attempt(() => cloud().removeFolderLock(props.item.itemId))) !== undefined) {
    toast(`${props.item.name} is an ordinary folder again.`, 'success');
    emit('changed');
  }
  busy.value = false;
}

async function rename() {
  busy.value = true;
  if ((await attempt(() => cloud().rename(props.item.itemId, newName.value))) !== undefined) emit('changed');
  busy.value = false;
}

async function remove() {
  const what = isFile ? 'this file' : 'this folder and everything in it';
  if (!confirm(`Move ${what} to the trash? It stays there for 30 days, on all your devices.`)) return;
  busy.value = true;
  if ((await attempt(() => cloud().trash(props.item.itemId))) !== undefined) {
    await offline.removeOffline(props.item.itemId);
    toast(`${props.item.name} moved to the trash.`, 'info');
    emit('changed');
  }
  busy.value = false;
}

async function showVersions() {
  mode.value = 'versions';
  busy.value = true;
  const [v, d] = await Promise.all([attempt(() => cloud().versions(props.item.itemId)), cloud().devices().catch(() => [])]);
  versions.value = v ?? [];
  devices.value = Object.fromEntries(d.map((x) => [x.deviceId, x]));
  busy.value = false;
}

function deviceName(id: string) {
  const d = devices.value[id];
  return d ? (d.current ? 'This phone' : d.name) : 'A signed-out device';
}

async function restore(v: FileVersion) {
  if (!confirm(`Make the version from ${new Date(v.createdAt).toLocaleString()} the current one? The newer versions stay in the history.`)) return;
  busy.value = true;
  if ((await attempt(() => cloud().restoreVersion(props.item.itemId, v.versionId))) !== undefined) {
    toast('Version restored. Your other devices get it straight away.', 'success');
    emit('changed');
  }
  busy.value = false;
}
</script>

<template>
  <MoveSheet v-if="mode === 'move'" :item="item" @close="mode = 'menu'" @moved="emit('changed')" />
  <Sheet v-else :title="mode === 'versions' ? 'Version history' : item.name" @close="emit('close')">
    <template v-if="mode === 'menu'">
      <div class="flex items-center gap-3 mb-3">
        <ItemIcon :name="item.name" :folder="!isFile" />
        <div class="min-w-0">
          <div class="text-[14px] heading truncate">{{ item.name }}</div>
          <div class="text-[12.5px] muted">{{ isFile ? formatSize(item.size) : 'Folder' }} · changed {{ formatDate(item.updatedAt) }}</div>
        </div>
      </div>
      <div class="divide-y divide-brand-border dark:divide-brand-darkBorder">
        <button v-if="isFile" class="w-full flex items-center gap-4 py-3.5 text-[15px] heading" @click="emit('open')">
          <Eye class="w-5 h-5 muted" /> Open
        </button>
        <button v-if="isFile" class="w-full flex items-center gap-4 py-3.5 text-[15px] heading" :disabled="busy" @click="toggleOffline">
          <Loader2 v-if="busy" class="w-5 h-5 animate-spin muted" />
          <CloudOff v-else-if="isKept" class="w-5 h-5 text-[#027A48]" />
          <CloudDownload v-else class="w-5 h-5 muted" />
          <span class="flex-1 text-left">{{ isKept ? 'Kept offline (tap to remove)' : 'Keep offline' }}</span>
          <span v-if="keepProgress" class="text-[12px] muted">{{ keepProgress }}</span>
        </button>
        <button v-if="isFile" class="w-full flex items-center gap-4 py-3.5 text-[15px] heading" @click="showVersions">
          <History class="w-5 h-5 muted" /> Version history
        </button>
        <button v-if="!isFile && !item.locked && !item.lockId" class="w-full flex items-center gap-4 py-3.5 text-[15px] heading" @click="emit('lock', 'lock')">
          <Lock class="w-5 h-5 muted" /> Lock with a password
        </button>
        <template v-if="item.locked">
          <button class="w-full flex items-center gap-4 py-3.5 text-[15px] heading" @click="lockAction('change')">
            <KeyRound class="w-5 h-5 muted" /> Change folder password
          </button>
          <button class="w-full flex items-center gap-4 py-3.5 text-[15px] heading" :disabled="busy" @click="lockAction('remove')">
            <LockOpen class="w-5 h-5 muted" /> Remove the lock
          </button>
        </template>
        <button class="w-full flex items-center gap-4 py-3.5 text-[15px] heading" @click="mode = 'move'">
          <FolderInput class="w-5 h-5 muted" /> Move to…
        </button>
        <button class="w-full flex items-center gap-4 py-3.5 text-[15px] heading" @click="mode = 'rename'">
          <Pencil class="w-5 h-5 muted" /> Rename
        </button>
        <button class="w-full flex items-center gap-4 py-3.5 text-[15px] text-brand-danger" :disabled="busy" @click="remove">
          <Trash2 class="w-5 h-5" /> Move to trash
        </button>
      </div>
    </template>

    <form v-else-if="mode === 'rename'" class="space-y-4" @submit.prevent="rename">
      <input v-model="newName" class="field" autofocus required />
      <button class="btn-primary w-full" type="submit" :disabled="busy">Rename</button>
    </form>

    <template v-else>
      <p class="text-[13px] muted mb-3">Secapper keeps the last 10 versions, and every version from the last 30 days.</p>
      <div v-if="busy && !versions.length" class="py-8 flex justify-center muted"><Loader2 class="w-6 h-6 animate-spin" /></div>
      <ul class="divide-y divide-brand-border dark:divide-brand-darkBorder">
        <li v-for="v in versions" :key="v.versionId" class="flex items-center gap-3 py-3">
          <button class="flex-1 min-w-0 text-left" @click="viewing = v">
            <div class="text-[14.5px] heading">
              {{ new Date(v.createdAt).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) }}
              <span v-if="v.isCurrent" class="ml-1 rounded bg-[#ECFDF3] dark:bg-[#0B3B26] px-1.5 py-0.5 text-[11px] font-medium text-[#027A48] dark:text-[#6CE9A6]">Current</span>
            </div>
            <div class="text-[12.5px] muted">{{ formatSize(v.size) }} · {{ deviceName(v.createdByDeviceId) }}</div>
          </button>
          <button v-if="!v.isCurrent" class="btn-secondary !py-2 !px-3 !text-[13px]" :disabled="busy" @click="restore(v)">
            <RotateCcw class="w-4 h-4" /> Restore
          </button>
        </li>
      </ul>
    </template>
  </Sheet>
  <PreviewSheet v-if="viewing" :item="item" :version-id="viewing.versionId" @close="viewing = null" />
</template>
