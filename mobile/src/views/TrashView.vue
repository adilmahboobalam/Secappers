<script setup lang="ts">
import { onMounted, ref, watch } from 'vue';
import { Loader2, RotateCcw, Trash2 } from 'lucide-vue-next';
import ItemIcon from '../components/ItemIcon.vue';
import { formatDate } from '../lib/platform';
import { attempt, cloud, state, toast, type VaultItem } from '../store';

const items = ref<VaultItem[]>([]);
const loading = ref(true);

async function load() {
  loading.value = true;
  items.value = (await attempt(() => cloud().list(null, true))) ?? [];
  loading.value = false;
}

function daysLeft(item: VaultItem) {
  if (!item.deletedAt) return 30;
  return Math.max(0, 30 - Math.floor((Date.now() - new Date(item.deletedAt).getTime()) / 86_400_000));
}

async function restore(item: VaultItem) {
  if ((await attempt(() => cloud().restore(item.itemId))) !== undefined) {
    toast(`${item.name} is back in your vault.`, 'success');
    await load();
  }
}

async function destroy(item: VaultItem) {
  if (!confirm(`Delete ${item.name} for good? It cannot be recovered, on any device.`)) return;
  if ((await attempt(() => cloud().deleteForever(item.itemId))) !== undefined) await load();
}

watch(() => state.changeCount, load);
onMounted(load);
</script>

<template>
  <div class="px-4 py-4 pb-24">
    <p class="text-[13px] muted">Deleted files stay here for 30 days, then they are removed for good.</p>
    <div v-if="loading" class="pt-14 flex justify-center muted"><Loader2 class="w-6 h-6 animate-spin" /></div>
    <p v-else-if="!items.length" class="pt-14 text-center text-[14px] muted">The trash is empty.</p>
    <ul v-else class="mt-3">
      <li v-for="item in items" :key="item.itemId" class="flex items-center gap-3 py-2.5">
        <ItemIcon :name="item.name" :folder="item.type === 'folder'" />
        <span class="flex-1 min-w-0">
          <span class="block text-[15px] heading truncate">{{ item.name }}</span>
          <span class="block text-[12.5px] muted">Deleted {{ formatDate(item.deletedAt ?? item.updatedAt) }} · {{ daysLeft(item) }} days left</span>
        </span>
        <button class="p-2.5 rounded-full text-brand-navy dark:text-[#93C5FD]" :aria-label="`Restore ${item.name}`" @click="restore(item)">
          <RotateCcw class="w-5 h-5" />
        </button>
        <button class="p-2.5 rounded-full text-brand-danger" :aria-label="`Delete ${item.name} for good`" @click="destroy(item)">
          <Trash2 class="w-5 h-5" />
        </button>
      </li>
    </ul>
  </div>
</template>
