<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue';
import { Activity, Cloud, FolderClosed, Lock, Settings, Sparkles, WifiOff } from 'lucide-vue-next';
import { handleBack } from '../lib/back';
import { onBackButton } from '../lib/platform';
import { lockNow, state, type Tab } from '../store';
import ActivityView from './ActivityView.vue';
import FilesView from './FilesView.vue';
import InsightsView from './InsightsView.vue';
import OfflineView from './OfflineView.vue';
import SettingsView from './SettingsView.vue';
import TrashView from './TrashView.vue';

const files = ref<InstanceType<typeof FilesView> | null>(null);

// UI-3: Vault, Activity, Insights, Settings. Offline files and Trash open from Settings.
const tabs: { id: Tab; label: string; icon: unknown }[] = [
  { id: 'files', label: 'Vault', icon: FolderClosed },
  { id: 'activity', label: 'Activity', icon: Activity },
  { id: 'insights', label: 'Insights', icon: Sparkles },
  { id: 'settings', label: 'Settings', icon: Settings },
];

let release = () => {};
onMounted(() => {
  release = onBackButton(() => {
    if (handleBack()) return true;
    if (state.tab === 'files' && files.value?.goUp()) return true;
    if (state.tab === 'offline' || state.tab === 'trash') {
      state.tab = 'settings';
      return true;
    }
    if (state.tab !== 'files') {
      state.tab = 'files';
      return true;
    }
    return false;
  });
});
onUnmounted(() => release());
</script>

<template>
  <div class="flex-1 flex flex-col min-h-0">
    <header class="safe-top bg-brand-navy text-white">
      <div class="flex items-center gap-3 px-4 h-14">
        <div class="flex-1 min-w-0">
          <div class="text-[17px] font-semibold leading-tight">Secapper</div>
          <div class="text-[11.5px] text-white/70 truncate">{{ state.email }}</div>
        </div>
        <span
          class="flex items-center gap-1 text-[11.5px] rounded-full px-2 py-1"
          :class="state.live ? 'bg-white/15 text-white' : 'bg-white/10 text-white/60'"
          :title="state.live ? 'Live: changes from your other devices appear at once' : 'Not live: refresh to see changes'"
        >
          <Cloud v-if="state.live" class="w-3.5 h-3.5" />
          <WifiOff v-else class="w-3.5 h-3.5" />
          {{ state.live ? 'Live' : 'Offline' }}
        </span>
        <button class="p-2 -mr-2 rounded-full hover:bg-white/10" aria-label="Lock the vault" title="Lock the vault" @click="lockNow">
          <Lock class="w-5 h-5" />
        </button>
      </div>
    </header>

    <main class="flex-1 min-h-0 overflow-y-auto">
      <FilesView v-show="state.tab === 'files'" ref="files" />
      <ActivityView v-if="state.tab === 'activity'" />
      <InsightsView v-if="state.tab === 'insights'" />
      <OfflineView v-if="state.tab === 'offline'" />
      <TrashView v-if="state.tab === 'trash'" />
      <SettingsView v-if="state.tab === 'settings'" />
    </main>

    <nav class="safe-bottom bg-white dark:bg-brand-darkCard border-t border-brand-border dark:border-brand-darkBorder">
      <div class="grid grid-cols-4">
        <button
          v-for="t in tabs"
          :key="t.id"
          class="flex flex-col items-center gap-0.5 py-2.5 text-[11.5px] font-medium"
          :class="state.tab === t.id || (t.id === 'settings' && (state.tab === 'offline' || state.tab === 'trash')) ? 'text-brand-navy dark:text-[#93C5FD]' : 'muted'"
          :aria-current="state.tab === t.id ? 'page' : undefined"
          @click="state.tab = t.id"
        >
          <component :is="t.icon" class="w-[22px] h-[22px]" />
          {{ t.label }}
        </button>
      </div>
    </nav>
  </div>
</template>
