<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { CloudOff, X } from 'lucide-vue-next';
import ItemIcon from '../components/ItemIcon.vue';
import PreviewSheet from '../components/PreviewSheet.vue';
import * as offline from '../lib/offline';
import { formatDate, formatSize } from '../lib/platform';
import { attempt } from '../store';

const entries = ref<offline.OfflineEntry[]>([]);
const opening = ref<offline.OfflineEntry | null>(null);

async function load() {
  entries.value = await offline.listOffline();
}

async function remove(e: offline.OfflineEntry) {
  await attempt(() => offline.removeOffline(e.itemId));
  await load();
}

onMounted(load);
</script>

<template>
  <div class="px-4 py-4 pb-24">
    <div class="card p-4 flex gap-3">
      <CloudOff class="w-5 h-5 text-[#027A48] shrink-0 mt-0.5" />
      <p class="text-[13px] muted leading-relaxed">
        These files open without a connection. They stay encrypted on this phone and open only when the vault is unlocked.
        Choose "Keep offline" on any file to add it.
      </p>
    </div>

    <p v-if="!entries.length" class="pt-14 text-center text-[14px] muted">No files are kept offline yet.</p>

    <ul class="mt-3">
      <li v-for="e in entries" :key="e.itemId" class="flex items-center">
        <button class="flex-1 min-w-0 flex items-center gap-3 px-1 py-2.5 text-left" @click="opening = e">
          <ItemIcon :name="e.name" />
          <span class="min-w-0">
            <span class="block text-[15px] heading truncate">{{ e.name }}</span>
            <span class="block text-[12.5px] muted">{{ formatSize(e.size) }} · saved {{ formatDate(e.savedAt) }}</span>
          </span>
        </button>
        <button class="p-3 muted" :aria-label="`Stop keeping ${e.name} offline`" @click="remove(e)"><X class="w-5 h-5" /></button>
      </li>
    </ul>

    <PreviewSheet v-if="opening" :item="opening" @close="opening = null" />
  </div>
</template>
