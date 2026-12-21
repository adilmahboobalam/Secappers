<script setup lang="ts">
// "Add to Secapper": files shared from another app (FR-FIL-07). Shown once the vault is open.
import { ref } from 'vue';
import { FolderClosed, Upload } from 'lucide-vue-next';
import ItemIcon from './ItemIcon.vue';
import Sheet from './Sheet.vue';
import { formatSize } from '../lib/platform';
import { readShared, removeShared, sharedFiles, takeShared } from '../lib/shareIn';

const props = defineProps<{ folder: { id: string; name: string } | null }>();
const emit = defineEmits<{
  upload: [files: { name: string; read: () => Promise<Blob>; done: () => Promise<void> }[], parentId: string | null];
}>();

const target = ref<'here' | 'root'>(props.folder ? 'here' : 'root');

function upload() {
  const parentId = target.value === 'here' && props.folder ? props.folder.id : null;
  emit(
    'upload',
    takeShared().map((f) => ({ name: f.name, read: () => readShared(f), done: () => removeShared(f) })),
    parentId,
  );
}

function cancel() {
  for (const f of takeShared()) void removeShared(f);
}
</script>

<template>
  <Sheet title="Add to Secapper" @close="cancel">
    <p class="text-[13.5px] muted mb-3">They are encrypted on this phone before they are uploaded.</p>
    <ul class="divide-y divide-brand-border dark:divide-brand-darkBorder mb-4">
      <li v-for="f in sharedFiles" :key="f.path" class="flex items-center gap-3 py-2.5">
        <ItemIcon :name="f.name" :folder="false" />
        <div class="min-w-0">
          <div class="text-[14.5px] heading truncate">{{ f.name }}</div>
          <div class="text-[12.5px] muted">{{ formatSize(f.size) }}</div>
        </div>
      </li>
    </ul>
    <p class="label">Put them in</p>
    <div class="space-y-2 mb-5">
      <label v-if="folder" class="card flex items-center gap-3 px-4 py-3 text-[14.5px] heading">
        <input v-model="target" type="radio" value="here" class="w-4 h-4 accent-brand-navy" />
        <FolderClosed class="w-4 h-4 muted" /><span class="truncate">{{ folder.name }} (open now)</span>
      </label>
      <label class="card flex items-center gap-3 px-4 py-3 text-[14.5px] heading">
        <input v-model="target" type="radio" value="root" class="w-4 h-4 accent-brand-navy" />
        <FolderClosed class="w-4 h-4 muted" /><span>Vault</span>
      </label>
    </div>
    <button class="btn-primary w-full" @click="upload"><Upload class="w-4 h-4" /> Upload</button>
  </Sheet>
</template>
