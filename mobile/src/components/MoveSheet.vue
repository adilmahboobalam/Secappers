<script setup lang="ts">
// "Move to…" (FR-FIL-04): browse the vault's folders and move a file or folder there.
import { computed, onMounted, ref } from 'vue';
import { ChevronRight, FolderInput, Loader2, Lock } from 'lucide-vue-next';
import ItemIcon from './ItemIcon.vue';
import Sheet from './Sheet.vue';
import { cloud, toast, type VaultItem } from '../store';

const props = defineProps<{ item: VaultItem }>();
const emit = defineEmits<{ close: []; moved: [] }>();

const path = ref<{ id: string | null; name: string }[]>([{ id: null, name: 'Vault' }]);
const here = computed(() => path.value[path.value.length - 1]!);
const folders = ref<VaultItem[]>([]);
const loading = ref(false);
const busy = ref(false);
const error = ref('');

async function load() {
  loading.value = true;
  error.value = '';
  try {
    folders.value = (await cloud().list(here.value.id))
      .filter((i) => i.type === 'folder')
      .sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }));
  } catch (e) {
    folders.value = [];
    error.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}

/** Why a folder cannot be opened here, or null. The item itself is left out, so its own subfolders cannot be reached. */
function blocked(f: VaultItem): string | null {
  if (f.itemId === props.item.itemId) return 'The item you are moving';
  if (f.sealed) return 'Inside a closed locked folder';
  if (f.locked && !cloud().isFolderOpen(f.itemId)) return 'Locked. Open it from Files first.';
  return null;
}

function enter(f: VaultItem) {
  if (blocked(f)) return;
  path.value.push({ id: f.itemId, name: f.name });
  void load();
}

function goTo(i: number) {
  path.value = path.value.slice(0, i + 1);
  void load();
}

const alreadyHere = computed(() => here.value.id === props.item.parentId);

async function moveHere() {
  busy.value = true;
  error.value = '';
  try {
    await cloud().move(props.item.itemId, here.value.id);
    toast(`${props.item.name} moved to ${here.value.name}.`, 'success');
    emit('moved');
  } catch (e) {
    error.value = (e as Error).message; // e.g. a move across a locked folder: shown as the client words it
  } finally {
    busy.value = false;
  }
}

onMounted(load);
</script>

<template>
  <Sheet :title="`Move ${item.name}`" full @close="emit('close')">
    <div class="flex flex-col h-full">
      <div class="flex items-center gap-1 pb-2 overflow-x-auto whitespace-nowrap text-[14px]">
        <template v-for="(p, i) in path" :key="p.id ?? 'root'">
          <ChevronRight v-if="i > 0" class="w-4 h-4 muted shrink-0" />
          <button class="px-1.5 py-1 rounded-lg" :class="i === path.length - 1 ? 'font-semibold heading' : 'muted'" @click="goTo(i)">
            {{ p.name }}
          </button>
        </template>
      </div>

      <div class="flex-1 min-h-0">
        <div v-if="loading" class="py-8 flex justify-center muted"><Loader2 class="w-6 h-6 animate-spin" /></div>
        <p v-else-if="folders.length === 0" class="py-8 text-center text-[13.5px] muted">No folders in here.</p>
        <ul v-else>
          <li v-for="f in folders" :key="f.itemId">
            <button
              class="w-full flex items-center gap-3 px-1 py-2.5 rounded-xl text-left active:bg-black/5 dark:active:bg-white/5 disabled:opacity-50"
              :disabled="!!blocked(f)"
              @click="enter(f)"
            >
              <ItemIcon :name="f.name" :folder="true" />
              <span class="flex-1 min-w-0">
                <span class="flex items-center gap-1.5 text-[15px] heading truncate" :class="f.sealed && 'italic muted'">
                  <Lock v-if="f.locked" class="w-3.5 h-3.5 text-brand-danger shrink-0" aria-label="Locked folder" />{{ f.name }}
                </span>
                <span v-if="blocked(f)" class="block text-[12.5px] muted">{{ blocked(f) }}</span>
              </span>
              <ChevronRight v-if="!blocked(f)" class="w-4 h-4 muted" />
            </button>
          </li>
        </ul>
      </div>

      <p v-if="error" class="mt-3 text-[13px] text-brand-danger" role="alert">{{ error }}</p>
      <button class="btn-primary w-full mt-4" :disabled="busy || loading || alreadyHere" @click="moveHere">
        <Loader2 v-if="busy" class="w-4 h-4 animate-spin" /><FolderInput v-else class="w-4 h-4" />
        {{ alreadyHere ? 'It is already here' : 'Move here' }}
      </button>
    </div>
  </Sheet>
</template>
