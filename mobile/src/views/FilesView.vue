<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import {
  Camera,
  ChevronRight,
  CloudOff,
  FileUp,
  FolderPlus,
  ImagePlus,
  Loader2,
  Lock,
  MoreVertical,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  SlidersHorizontal,
  X,
} from 'lucide-vue-next';
import { CloudError } from '@secapper/cloud';
import ItemIcon from '../components/ItemIcon.vue';
import Sheet from '../components/Sheet.vue';
import ItemActions from '../components/ItemActions.vue';
import PreviewSheet from '../components/PreviewSheet.vue';
import FolderLockSheet, { type FolderLockMode } from '../components/FolderLockSheet.vue';
import ShareInSheet from '../components/ShareInSheet.vue';
import * as offline from '../lib/offline';
import { backgroundSyncAllowed, formatDate, formatSize, mimeOf, onNetworkChange } from '../lib/platform';
import { sharedFiles } from '../lib/shareIn';
import { attempt, cloud, state, toast, type VaultItem, succeeded } from '../store';

const path = ref<{ id: string | null; name: string; lockedFolder?: boolean }[]>([{ id: null, name: 'My vault' }]);
const here = computed(() => path.value[path.value.length - 1]!);
const items = ref<VaultItem[]>([]);
const loading = ref(false);
const unreachable = ref(false);
const kept = ref(new Set<string>());

const showAdd = ref(false);
const selected = ref<VaultItem | null>(null);
const previewing = ref<VaultItem | null>(null);
const newFolderName = ref<string | null>(null);
const uploads = ref<{ name: string; done: number; count: number }[]>([]);
const lockSheet = ref<{ item: VaultItem; mode: FolderLockMode } | null>(null);
/** The locked folder this screen is inside, if any. */
const insideLock = computed(() => path.value.find((p) => p.lockedFolder)?.id ?? null);

// ---- Search, sort and filter (FR-FIL-02): on the phone, within the open folder ----
type SortBy = 'name' | 'date' | 'size';
type Kind = 'all' | 'folders' | 'documents' | 'images' | 'videos' | 'audio' | 'other';
const query = ref('');
const sortBy = ref<SortBy>('name');
const kind = ref<Kind>('all');
const showSort = ref(false);
const sortChoices: { id: SortBy; label: string }[] = [
  { id: 'name', label: 'Name' },
  { id: 'date', label: 'Date' },
  { id: 'size', label: 'Size' },
];
const kindChoices: { id: Kind; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'folders', label: 'Folders' },
  { id: 'documents', label: 'Documents' },
  { id: 'images', label: 'Images' },
  { id: 'videos', label: 'Videos' },
  { id: 'audio', label: 'Audio' },
  { id: 'other', label: 'Other' },
];
const DOCUMENTS = new Set(['pdf', 'txt', 'md', 'csv', 'json', 'xml', 'html', 'log', 'rtf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'odp', 'epub']);

function kindOf(item: VaultItem): Exclude<Kind, 'all'> {
  if (item.type === 'folder') return 'folders';
  const mime = mimeOf(item.name);
  if (mime.startsWith('image/')) return 'images';
  if (mime.startsWith('video/')) return 'videos';
  if (mime.startsWith('audio/')) return 'audio';
  if (DOCUMENTS.has(item.name.split('.').pop()?.toLowerCase() ?? '')) return 'documents';
  return 'other';
}

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase();
  const list = items.value.filter(
    (i) => (!q || (!i.sealed && i.name.toLowerCase().includes(q))) && (kind.value === 'all' || kindOf(i) === kind.value),
  );
  const byName = (a: VaultItem, b: VaultItem) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
  return list.sort((a, b) => {
    if (a.type !== b.type) return a.type === 'folder' ? -1 : 1; // folders first
    if (sortBy.value === 'date') return b.updatedAt.localeCompare(a.updatedAt) || byName(a, b);
    if (sortBy.value === 'size') return b.size - a.size || byName(a, b);
    return byName(a, b);
  });
});
const filtering = computed(() => kind.value !== 'all' || sortBy.value !== 'name');

// ---- Pause and resume transfers (FR-FIL-06) ----
function togglePause() {
  if (state.transfersPaused) cloud().resumeTransfers();
  else cloud().pauseTransfers();
}

const cameraInput = ref<HTMLInputElement | null>(null);
const mediaInput = ref<HTMLInputElement | null>(null);
const fileInput = ref<HTMLInputElement | null>(null);

async function load() {
  loading.value = true;
  try {
    items.value = await cloud().list(here.value.id);
    unreachable.value = false;
    kept.value = new Set((await offline.listOffline()).map((e) => e.itemId));
    // Keep offline copies up to date with what other devices changed (unless paused, or on
    // mobile data with Wi-Fi only on: FR-SYNC-09).
    if (backgroundSyncAllowed(state.settings)) void offline.refreshOffline(cloud(), items.value).catch(() => undefined);
  } catch (e) {
    if (e instanceof CloudError && e.code === 'offline') unreachable.value = true;
    else if (e instanceof CloudError && e.code === 'not_found' && path.value.length > 1) {
      path.value = [path.value[0]!]; // the folder was deleted on another device
      return load();
    } else toast((e as Error).message, 'error');
  } finally {
    loading.value = false;
  }
}

function open(item: VaultItem) {
  if (item.sealed) return toast('Open the locked folder first.', 'info');
  if (item.type === 'folder') {
    if (item.locked && !cloud().isFolderOpen(item.itemId)) {
      lockSheet.value = { item, mode: 'open' };
      return;
    }
    enter(item);
  } else previewing.value = item;
}

function enter(item: VaultItem) {
  query.value = '';
  path.value.push({ id: item.itemId, name: item.name, lockedFolder: item.locked });
  void load();
}

function lockDone(mode: FolderLockMode) {
  const item = lockSheet.value!.item;
  lockSheet.value = null;
  if (mode === 'open' || mode === 'recover') enter(item);
  else void load();
}

function closeLocked() {
  const id = insideLock.value;
  if (!id) return;
  cloud().closeFolder(id);
  goTo(path.value.findIndex((p) => p.id === id) - 1);
}

function goTo(index: number) {
  if (index < path.value.length - 1) query.value = '';
  path.value = path.value.slice(0, index + 1);
  void load();
}

// A locked folder closes after 5 minutes without use: leave it when that happens.
// Back on Wi-Fi (or sync resumed elsewhere): bring the offline copies up to date.
const offNetwork = onNetworkChange(() => {
  if (backgroundSyncAllowed(state.settings)) void offline.refreshOffline(cloud(), items.value).catch(() => undefined);
});
onUnmounted(offNetwork);

const closedCheck = setInterval(() => {
  const id = insideLock.value;
  if (id && !cloud().isFolderOpen(id)) {
    toast('The locked folder closed after 5 minutes without use.', 'info');
    goTo(path.value.findIndex((p) => p.id === id) - 1);
  }
}, 5000);
onUnmounted(() => clearInterval(closedCheck));

/** Back button: up one folder. False at the top. */
function goUp(): boolean {
  if (path.value.length <= 1) return false;
  goTo(path.value.length - 2);
  return true;
}
defineExpose({ goUp });

function pick(input: HTMLInputElement | null) {
  showAdd.value = false;
  input?.click();
}

async function onFiles(ev: Event) {
  const input = ev.target as HTMLInputElement;
  const files = [...(input.files ?? [])];
  input.value = '';
  await uploadAll(
    files.map((f) => ({
      // Camera photos arrive as "image.jpg"; give them a dated name like the phone's gallery.
      name: /^image\.(jpe?g|png)$/i.test(f.name)
        ? `IMG_${new Date().toISOString().replace(/[-:]/g, '').replace('T', '_').slice(0, 15)}.${f.name.split('.').pop()}`
        : f.name,
      read: async () => f as Blob,
    })),
    here.value.id,
  );
}

/** Encrypts and uploads files one after the other, with a progress row each. */
async function uploadAll(files: { name: string; read: () => Promise<Blob>; done?: () => Promise<void> }[], parentId: string | null) {
  for (const f of files) {
    const row = { name: f.name, done: 0, count: 1 };
    uploads.value.push(row);
    const ok = await attempt(async () =>
      cloud().upload(await f.read(), parentId, f.name, (p) => {
        row.done = p.chunksDone;
        row.count = p.chunkCount;
      }),
    );
    uploads.value.splice(uploads.value.indexOf(row), 1);
    if (ok) toast(`${f.name} is encrypted and uploaded.`, 'success');
    await f.done?.().catch(() => undefined);
  }
  if (here.value.id === parentId) await load();
}

async function createFolder() {
  const name = newFolderName.value ?? '';
  if (await succeeded(() => cloud().createFolder(here.value.id, name))) {
    newFolderName.value = null;
    await load();
  }
}

function onChanged() {
  selected.value = null;
  void load();
}

// Reload when another device changed something (realtime) or the app came back to the screen.
let timer: ReturnType<typeof setTimeout> | undefined;
watch(
  () => state.changeCount,
  () => {
    clearTimeout(timer);
    timer = setTimeout(() => void load(), 400);
  },
);
watch(
  () => state.tab,
  (t) => t === 'files' && void load(),
);
onMounted(load);

// Files shared from another app: show them on the Files tab.
watch(
  () => sharedFiles.value.length,
  (n) => {
    if (n) state.tab = 'files';
  },
  { immediate: true },
);
</script>

<template>
  <div class="pb-28">
    <!-- Folder path -->
    <div class="flex items-center gap-1 px-4 pt-4 pb-2 overflow-x-auto whitespace-nowrap text-[14px]">
      <template v-for="(p, i) in path" :key="p.id ?? 'root'">
        <ChevronRight v-if="i > 0" class="w-4 h-4 muted shrink-0" />
        <button
          class="px-1.5 py-1 rounded-lg"
          :class="i === path.length - 1 ? 'font-semibold heading' : 'muted'"
          @click="goTo(i)"
        >
          {{ p.name }}
        </button>
      </template>
      <button v-if="insideLock" class="ml-auto flex items-center gap-1 px-3 py-1.5 rounded-full card text-[13px] heading shrink-0" @click="closeLocked">
        <Lock class="w-3.5 h-3.5" /> Close
      </button>
      <button class="p-2 rounded-full muted shrink-0" :class="!insideLock && 'ml-auto'" aria-label="Refresh" @click="load">
        <RefreshCw class="w-4 h-4" :class="loading && 'animate-spin'" />
      </button>
    </div>

    <!-- Search, sort and filter -->
    <div v-if="!unreachable && (items.length > 0 || query)" class="flex items-center gap-2 px-4 pb-2">
      <label class="flex-1 min-w-0 flex items-center gap-2 rounded-xl border border-brand-border dark:border-brand-darkBorder bg-white dark:bg-brand-darkBg px-3 py-2">
        <Search class="w-4 h-4 muted shrink-0" />
        <input v-model="query" type="search" class="flex-1 min-w-0 bg-transparent text-[14.5px] heading focus:outline-none" placeholder="Search this folder" aria-label="Search this folder" />
        <button v-if="query" class="muted" aria-label="Clear search" @click="query = ''"><X class="w-4 h-4" /></button>
      </label>
      <button
        class="relative p-2.5 rounded-xl border border-brand-border dark:border-brand-darkBorder muted"
        aria-label="Sort and filter"
        @click="showSort = true"
      >
        <SlidersHorizontal class="w-4 h-4" />
        <span v-if="filtering" class="absolute top-1 right-1 w-2 h-2 rounded-full bg-brand-navy dark:bg-[#93C5FD]" />
      </button>
    </div>

    <!-- Uploads in progress -->
    <div v-if="uploads.length" class="mx-4 mb-2 flex items-center gap-3 text-[13px]">
      <span class="flex-1 muted">{{ state.transfersPaused ? 'Paused. It continues from where it stopped.' : uploads.length === 1 ? '1 file uploading' : `${uploads.length} files uploading` }}</span>
      <button class="btn-secondary !py-1.5 !px-3 !text-[13px]" @click="togglePause">
        <component :is="state.transfersPaused ? Play : Pause" class="w-4 h-4" /> {{ state.transfersPaused ? 'Resume' : 'Pause' }}
      </button>
    </div>
    <div v-for="u in uploads" :key="u.name" class="mx-4 mb-2 card px-4 py-3">
      <div class="flex items-center gap-2 text-[13px] heading">
        <Pause v-if="state.transfersPaused" class="w-4 h-4 muted" /><Loader2 v-else class="w-4 h-4 animate-spin" />
        <span class="truncate flex-1">{{ state.transfersPaused ? 'Paused' : 'Encrypting and uploading' }} {{ u.name }}</span>
      </div>
      <div class="mt-2 h-1.5 rounded-full bg-brand-border dark:bg-brand-darkBorder overflow-hidden">
        <div class="h-full bg-brand-navy dark:bg-[#93C5FD] transition-all" :style="{ width: `${Math.max(5, (u.done / u.count) * 100)}%` }" />
      </div>
    </div>

    <div v-if="unreachable" class="mx-4 mt-2 card p-5 text-center">
      <CloudOff class="w-8 h-8 mx-auto muted" />
      <p class="mt-2 text-[14px] heading font-medium">Cannot reach the Secapper server</p>
      <p class="mt-1 text-[13px] muted">Files you keep offline still open from the Offline tab.</p>
      <button class="btn-secondary mt-4" @click="state.tab = 'offline'">Open offline files</button>
    </div>

    <div v-else-if="!loading && items.length === 0 && uploads.length === 0" class="px-8 pt-16 text-center">
      <p class="text-[15px] font-medium heading">{{ path.length > 1 ? 'This folder is empty' : 'Your vault is empty' }}</p>
      <p class="mt-1.5 text-[13.5px] muted">Tap + to take a photo or upload files. They are encrypted before they leave this phone.</p>
    </div>

    <p v-else-if="filtered.length === 0 && items.length > 0" class="px-8 pt-12 text-center text-[14px] muted">
      Nothing here matches. <button class="btn-link" @click="query = ''; kind = 'all'">Show all</button>
    </p>

    <ul v-else class="px-2">
      <li v-for="item in filtered" :key="item.itemId" class="flex items-center">
        <button class="flex-1 min-w-0 flex items-center gap-3 px-2 py-2.5 rounded-xl text-left active:bg-black/5 dark:active:bg-white/5" @click="open(item)">
          <ItemIcon :name="item.name" :folder="item.type === 'folder'" />
          <span class="flex-1 min-w-0">
            <span class="flex items-center gap-1.5 text-[15px] heading truncate" :class="(item.nameUnreadable || item.sealed) && 'italic muted'">
              <Lock v-if="item.locked" class="w-3.5 h-3.5 text-brand-danger shrink-0" aria-label="Locked folder" />{{ item.name }}
            </span>
            <span class="flex items-center gap-1.5 text-[12.5px] muted">
              <CloudOff v-if="kept.has(item.itemId)" class="w-3.5 h-3.5 text-[#027A48]" aria-label="Kept offline" />
              {{ item.locked ? 'Locked folder' : item.type === 'folder' ? 'Folder' : formatSize(item.size) }} · {{ formatDate(item.updatedAt) }}
            </span>
          </span>
        </button>
        <button v-if="!item.sealed" class="p-3 rounded-full muted" :aria-label="`More for ${item.name}`" @click="selected = item">
          <MoreVertical class="w-5 h-5" />
        </button>
      </li>
    </ul>

    <!-- Add -->
    <button
      class="fixed right-5 bottom-24 z-30 w-14 h-14 rounded-2xl bg-brand-navy dark:bg-[#2E5AA0] text-white shadow-elevated flex items-center justify-center active:scale-95 transition"
      aria-label="Add"
      @click="showAdd = true"
    >
      <Plus class="w-7 h-7" />
    </button>

    <input ref="cameraInput" type="file" accept="image/*" capture="environment" class="hidden" @change="onFiles" />
    <input ref="mediaInput" type="file" accept="image/*,video/*" multiple class="hidden" @change="onFiles" />
    <input ref="fileInput" type="file" multiple class="hidden" @change="onFiles" />

    <Sheet v-if="showAdd" title="Add to this folder" @close="showAdd = false">
      <div class="grid grid-cols-2 gap-3">
        <button class="card p-4 flex flex-col items-start gap-2 text-left" @click="pick(cameraInput)">
          <Camera class="w-6 h-6 text-brand-navy dark:text-[#93C5FD]" /><span class="text-[14px] font-medium heading">Take a photo</span>
        </button>
        <button class="card p-4 flex flex-col items-start gap-2 text-left" @click="pick(mediaInput)">
          <ImagePlus class="w-6 h-6 text-brand-navy dark:text-[#93C5FD]" /><span class="text-[14px] font-medium heading">Photos and videos</span>
        </button>
        <button class="card p-4 flex flex-col items-start gap-2 text-left" @click="pick(fileInput)">
          <FileUp class="w-6 h-6 text-brand-navy dark:text-[#93C5FD]" /><span class="text-[14px] font-medium heading">Files</span>
        </button>
        <button class="card p-4 flex flex-col items-start gap-2 text-left" @click="showAdd = false; newFolderName = ''">
          <FolderPlus class="w-6 h-6 text-brand-navy dark:text-[#93C5FD]" /><span class="text-[14px] font-medium heading">New folder</span>
        </button>
      </div>
    </Sheet>

    <Sheet v-if="showSort" title="Sort and filter" @close="showSort = false">
      <p class="label">Sort by</p>
      <div class="flex flex-wrap gap-2 mb-5">
        <button
          v-for="c in sortChoices"
          :key="c.id"
          class="rounded-full px-3.5 py-1.5 text-[14px] border"
          :class="sortBy === c.id ? 'bg-brand-navy text-white border-brand-navy dark:bg-[#2E5AA0] dark:border-[#2E5AA0]' : 'heading border-brand-border dark:border-brand-darkBorder'"
          @click="sortBy = c.id"
        >
          {{ c.label }}
        </button>
      </div>
      <p class="label">Show</p>
      <div class="flex flex-wrap gap-2 mb-5">
        <button
          v-for="c in kindChoices"
          :key="c.id"
          class="rounded-full px-3.5 py-1.5 text-[14px] border"
          :class="kind === c.id ? 'bg-brand-navy text-white border-brand-navy dark:bg-[#2E5AA0] dark:border-[#2E5AA0]' : 'heading border-brand-border dark:border-brand-darkBorder'"
          @click="kind = c.id"
        >
          {{ c.label }}
        </button>
      </div>
      <button class="btn-primary w-full" @click="showSort = false">Done</button>
    </Sheet>

    <Sheet v-if="newFolderName !== null" title="New folder" @close="newFolderName = null">
      <form class="space-y-4" @submit.prevent="createFolder">
        <input v-model="newFolderName" class="field" placeholder="Folder name" autofocus required />
        <button class="btn-primary w-full" type="submit">Create</button>
      </form>
    </Sheet>

    <ItemActions
      v-if="selected"
      :item="selected"
      @close="selected = null"
      @changed="onChanged"
      @open="previewing = selected; selected = null"
      @lock="(mode) => { lockSheet = { item: selected!, mode }; selected = null; }"
    />
    <FolderLockSheet v-if="lockSheet" :item="lockSheet.item" :mode="lockSheet.mode" @close="lockSheet = null" @done="lockDone" />
    <PreviewSheet v-if="previewing" :item="previewing" @close="previewing = null" />
    <ShareInSheet
      v-if="sharedFiles.length && !lockSheet"
      :folder="here.id ? { id: here.id, name: here.name } : null"
      @upload="(files, parentId) => void uploadAll(files, parentId)"
    />
  </div>
</template>
