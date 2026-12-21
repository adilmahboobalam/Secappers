<script setup lang="ts">
import { computed } from 'vue';
import { File, FileText, Folder, Image, Music, Video } from 'lucide-vue-next';
import { mimeOf } from '../lib/platform';

const props = defineProps<{ name: string; folder?: boolean }>();
const look = computed(() => {
  if (props.folder) return { icon: Folder, cls: 'bg-[#EEF4FF] text-[#3538CD] dark:bg-[#1E2A4A] dark:text-[#A4BCFD]' };
  const t = mimeOf(props.name);
  if (t.startsWith('image/')) return { icon: Image, cls: 'bg-[#ECFDF3] text-[#027A48] dark:bg-[#0B3B26] dark:text-[#6CE9A6]' };
  if (t.startsWith('video/')) return { icon: Video, cls: 'bg-[#FEF3F2] text-[#B42318] dark:bg-[#43110D] dark:text-[#FDA29B]' };
  if (t.startsWith('audio/')) return { icon: Music, cls: 'bg-[#FDF2FA] text-[#C11574] dark:bg-[#4A0F34] dark:text-[#FAA7E0]' };
  if (t.startsWith('text/') || t.includes('pdf') || t.includes('word')) return { icon: FileText, cls: 'bg-[#FFFAEB] text-[#B54708] dark:bg-[#3B2A07] dark:text-[#FDB022]' };
  return { icon: File, cls: 'bg-[#F2F4F7] text-[#475467] dark:bg-[#1E293B] dark:text-[#CBD5E1]' };
});
</script>

<template>
  <div class="w-11 h-11 rounded-xl flex items-center justify-center shrink-0" :class="look.cls">
    <component :is="look.icon" class="w-5 h-5" />
  </div>
</template>
