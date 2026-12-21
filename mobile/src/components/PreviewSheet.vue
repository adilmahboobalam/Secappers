<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { Download, Loader2, Share2 } from 'lucide-vue-next';
import Sheet from './Sheet.vue';
import { readOffline } from '../lib/offline';
import { formatSize, mimeOf, previewKind, saveToPhone, shareFile } from '../lib/platform';
import { attempt, cloud, toast } from '../store';

/** A vault file, or a file kept offline (then it opens without the network). */
const props = defineProps<{ item: { itemId: string; name: string; currentVersionId?: string | null }; versionId?: string }>();
const emit = defineEmits<{ close: [] }>();

const blob = ref<Blob | null>(null);
const url = ref<string | null>(null);
const text = ref<string | null>(null);
const progress = ref<{ done: number; count: number } | null>(null);
const failed = ref<string | null>(null);
const kind = computed(() => previewKind(props.item.name));

onMounted(async () => {
  const type = mimeOf(props.item.name);
  try {
    // A kept copy opens from the phone, unless an older version was asked for.
    const kept = props.versionId ? null : await readOffline(props.item.itemId);
    blob.value = kept
      ? await cloud().open(kept, type)
      : await cloud().download(props.item.itemId, props.versionId, (p) => (progress.value = { done: p.chunksDone, count: p.chunkCount }), type);
    if (kind.value === 'text') text.value = await blob.value.slice(0, 1024 * 1024).text();
    else if (kind.value !== 'none') url.value = URL.createObjectURL(blob.value);
  } catch (e) {
    failed.value = (e as Error).message;
  }
});

onUnmounted(() => {
  if (url.value) URL.revokeObjectURL(url.value);
  blob.value = null;
});

async function share() {
  if (blob.value) await attempt(() => shareFile(blob.value!, props.item.name));
}

async function save() {
  if (!blob.value) return;
  const where = await attempt(() => saveToPhone(blob.value!, props.item.name));
  if (where) toast(`Saved a decrypted copy to ${where}.`, 'success');
}
</script>

<template>
  <Sheet :title="item.name" full @close="emit('close')">
    <div v-if="failed" class="pt-10 text-center">
      <p class="text-[15px] heading font-medium">This file cannot be opened</p>
      <p class="mt-1 text-[13px] muted">{{ failed }}</p>
    </div>

    <div v-else-if="!blob" class="pt-16 flex flex-col items-center gap-3 muted">
      <Loader2 class="w-7 h-7 animate-spin" />
      <span class="text-[13.5px]">
        Downloading and decrypting<template v-if="progress && progress.count > 1"> ({{ progress.done }} of {{ progress.count }})</template>…
      </span>
    </div>

    <template v-else>
      <div class="rounded-2xl overflow-hidden bg-[#F2F4F7] dark:bg-brand-darkBg flex items-center justify-center min-h-[40vh]">
        <img v-if="kind === 'image' && url" :src="url" :alt="item.name" class="max-h-[65vh] w-auto object-contain" />
        <video v-else-if="kind === 'video' && url" :src="url" controls playsinline class="max-h-[65vh] w-full" />
        <audio v-else-if="kind === 'audio' && url" :src="url" controls class="w-full m-6" />
        <pre v-else-if="kind === 'text'" class="w-full self-stretch p-4 text-[12.5px] whitespace-pre-wrap break-words font-mono heading">{{ text }}</pre>
        <div v-else class="p-8 text-center">
          <p class="text-[14px] heading font-medium">No preview for this kind of file</p>
          <p class="mt-1 text-[13px] muted">Open it in another app with "Open with".</p>
        </div>
      </div>
      <p class="mt-3 text-[12.5px] muted text-center">{{ formatSize(blob.size) }} · decrypted on this phone</p>
      <div class="mt-4 grid grid-cols-2 gap-3">
        <button class="btn-secondary" @click="share"><Share2 class="w-4 h-4" /> Open with…</button>
        <button class="btn-secondary" @click="save"><Download class="w-4 h-4" /> Save to phone</button>
      </div>
    </template>
  </Sheet>
</template>
