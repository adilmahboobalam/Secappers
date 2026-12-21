<script setup lang="ts">
import { onMounted, onUnmounted } from 'vue';
import { X } from 'lucide-vue-next';
import { pushBack } from '../lib/back';

const props = defineProps<{ title?: string; full?: boolean }>();
const emit = defineEmits<{ close: [] }>();

let release: () => void = () => {};
onMounted(() => (release = pushBack(() => emit('close'))));
onUnmounted(() => release());
</script>

<template>
  <div class="fixed inset-0 z-40 flex items-end justify-center" role="dialog" aria-modal="true">
    <div class="absolute inset-0 bg-black/45" @click="emit('close')" />
    <div
      class="relative w-full max-w-lg bg-white dark:bg-brand-darkCard rounded-t-3xl shadow-modal safe-bottom flex flex-col"
      :class="props.full ? 'h-[92%]' : 'max-h-[85%]'"
    >
      <div class="flex items-center gap-3 px-5 pt-4 pb-2">
        <div class="flex-1 min-w-0 text-[16px] font-semibold heading truncate">{{ props.title }}</div>
        <button class="p-2 -mr-2 rounded-full muted" aria-label="Close" @click="emit('close')"><X class="w-5 h-5" /></button>
      </div>
      <div class="flex-1 overflow-y-auto px-5 pb-5">
        <slot />
      </div>
    </div>
  </div>
</template>
