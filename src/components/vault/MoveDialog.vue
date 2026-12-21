<script setup lang="ts">
// Move a file or folder to another vault folder (FR-FIL-04). Browses folders from the vault
// root. A closed locked folder cannot be chosen, nor the item itself or anything inside it.
// The server refuses moves into or out of a locked folder; its message is shown as is.
import { computed, ref, watch } from 'vue';
import Button from '../common/Button.vue';
import { nativeBridge } from '../../services/nativeBridge';
import { useToast } from '../../composables/useToast';
import { ChevronRight, Folder, FolderInput, Lock, X } from 'lucide-vue-next';
import type { VaultItem } from '../../types';

const props = defineProps<{ item: VaultItem | null }>();
const emit = defineEmits<{ close: []; moved: [] }>();
const toast = useToast();

type Entry = { folder: VaultItem; closed: boolean };

const path = ref<Array<{ id: string | null; name: string }>>([{ id: null, name: 'Vault' }]);
const folders = ref<Entry[]>([]);
const loading = ref(false);
const busy = ref(false);

const here = computed(() => path.value[path.value.length - 1]!);
const canMoveHere = computed(() => !!props.item && here.value.id !== props.item.parentId && here.value.id !== props.item.itemId);

watch(
  () => props.item,
  (item) => {
    if (!item) return;
    path.value = [{ id: null, name: 'Vault' }];
    void load();
  },
);

async function load() {
  loading.value = true;
  folders.value = [];
  try {
    const list = (await nativeBridge.cloud.list(here.value.id)).filter((i) => i.type === 'folder');
    folders.value = await Promise.all(
      list.map(async (folder) => ({
        folder,
        closed: folder.sealed || (folder.locked && !(await nativeBridge.cloud.folderOpen(folder.itemId).catch(() => false))),
      })),
    );
    folders.value.sort((a, b) => a.folder.name.localeCompare(b.folder.name, undefined, { numeric: true, sensitivity: 'base' }));
  } catch (err: any) {
    toast.error('Could not load the folders', err?.message ?? String(err));
  } finally {
    loading.value = false;
  }
}

function blocked(e: Entry) {
  return e.closed || e.folder.itemId === props.item?.itemId;
}

function enter(e: Entry) {
  if (blocked(e)) return;
  path.value.push({ id: e.folder.itemId, name: e.folder.name });
  void load();
}

function goTo(index: number) {
  path.value = path.value.slice(0, index + 1);
  void load();
}

async function moveHere() {
  const item = props.item;
  if (!item || !canMoveHere.value) return;
  busy.value = true;
  try {
    await nativeBridge.cloud.move(item.itemId, here.value.id);
    toast.success('Moved', `${item.name} is now in ${here.value.name}.`);
    emit('moved');
  } catch (err: any) {
    toast.error('Could not move', err?.message ?? String(err));
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <div v-if="item" class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" @click.self="emit('close')">
    <div class="sec-card bg-white dark:bg-[#0F1E30] w-full max-w-md p-5" role="dialog" aria-modal="true" aria-label="Move to">
      <div class="flex items-center justify-between mb-2">
        <h3 class="flex items-center gap-2 text-base font-semibold text-[#101828] dark:text-[#F8FAFC] min-w-0">
          <FolderInput class="w-4 h-4 shrink-0 text-[#122D55] dark:text-[#93C5FD]" />
          <span class="truncate">Move {{ item.name }}</span>
        </h3>
        <button class="p-1 rounded text-[#667085] hover:bg-black/5 dark:hover:bg-white/5" title="Close" @click="emit('close')">
          <X class="w-4 h-4" />
        </button>
      </div>

      <nav class="flex flex-wrap items-center gap-1 text-sm mb-2">
        <template v-for="(p, i) in path" :key="p.id ?? 'root'">
          <ChevronRight v-if="i > 0" class="w-4 h-4 text-[#98A2B3]" />
          <button
            class="px-1 rounded hover:bg-black/5 dark:hover:bg-white/5"
            :class="i === path.length - 1 ? 'font-semibold text-[#101828] dark:text-[#F8FAFC]' : 'text-[#667085]'"
            @click="goTo(i)"
          >
            {{ p.name }}
          </button>
        </template>
      </nav>

      <div class="rounded-md border border-[#EAECF0] dark:border-[#1E293B] h-64 overflow-auto">
        <div v-if="loading" class="p-3 text-sm text-[#667085]">Loading…</div>
        <div v-else-if="!folders.length" class="p-3 text-sm text-[#667085] dark:text-[#94A3B8]">No folders here.</div>
        <ul v-else>
          <li v-for="e in folders" :key="e.folder.itemId">
            <button
              class="w-full flex items-center gap-2 px-3 py-2 text-left text-sm border-b last:border-0 border-[#F2F4F7] dark:border-[#1E293B]"
              :class="blocked(e) ? 'cursor-not-allowed opacity-50' : 'hover:bg-[#F9FAFB] dark:hover:bg-[#13243A]'"
              :disabled="blocked(e)"
              :title="e.folder.itemId === item.itemId ? 'This is the item you are moving' : e.closed ? 'Locked folder: open it in the vault first' : undefined"
              @click="enter(e)"
            >
              <span v-if="e.folder.locked || e.folder.sealed" class="relative">
                <Folder class="w-4 h-4 text-[#122D55] dark:text-[#93C5FD]" />
                <Lock class="absolute -right-1 -bottom-1 w-2.5 h-2.5 text-[#C5202B]" />
              </span>
              <Folder v-else class="w-4 h-4 text-[#F79009]" />
              <span class="flex-1 truncate" :class="e.folder.sealed ? 'italic text-[#98A2B3]' : 'text-[#101828] dark:text-[#F8FAFC]'">{{ e.folder.name }}</span>
              <ChevronRight v-if="!blocked(e)" class="w-4 h-4 text-[#98A2B3]" />
            </button>
          </li>
        </ul>
      </div>

      <p class="mt-2 text-[11px] text-[#98A2B3]">Items cannot be moved into or out of a locked folder.</p>

      <div class="flex justify-end gap-2 pt-3">
        <Button variant="ghost" size="md" :disabled="busy" @click="emit('close')">Cancel</Button>
        <Button variant="navy" size="md" :loading="busy" :disabled="!canMoveHere" @click="moveHere">Move here</Button>
      </div>
    </div>
  </div>
</template>
