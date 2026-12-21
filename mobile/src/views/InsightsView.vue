<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { EyeOff, FolderInput, HardDrive, Loader2, Sparkles, X } from 'lucide-vue-next';
import type { AiFeatures, Recommendation, SecurityInsights, StorageInsights, VaultItem } from '@secapper/cloud';
import { CATEGORY_LABELS, SENSITIVE } from '@secapper/organiser';
import { acceptSuggestion, organiserScan, type FileSuggestion } from '../lib/organise';
import { formatDate, formatSize } from '../lib/platform';
import { attempt, cloud, state, toast, succeeded } from '../store';

const features = ref<AiFeatures | null>(null);
const security = ref<SecurityInsights | null>(null);
const storage = ref<StorageInsights | null>(null);
const names = ref(new Map<string, VaultItem>());
const loading = ref(true);
const scanning = ref(false);
const suggestions = ref<FileSuggestion[] | null>(null);
const scanned = ref(0);

const scoreColour = computed(() => {
  const s = security.value?.score ?? 0;
  return s >= 80 ? 'text-brand-success' : s >= 50 ? 'text-brand-warning' : 'text-brand-danger';
});

function nameOf(id: string) {
  const i = names.value.get(id);
  return i ? (i.nameUnreadable ? '(name unavailable)' : i.name) : 'A deleted file';
}

async function load() {
  loading.value = true;
  const account = await attempt(() => cloud().account());
  features.value = account?.aiFeatures ?? null;
  const [sec, sto] = await Promise.all([
    features.value?.recommendations ? attempt(() => cloud().securityInsights()) : Promise.resolve(undefined),
    features.value?.storageReport ? attempt(() => cloud().storageInsights()) : Promise.resolve(undefined),
  ]);
  security.value = sec ?? null;
  storage.value = sto ?? null;
  if (sto) {
    const ids = [...sto.duplicates.flatMap((d) => d.itemIds), ...sto.largest.map((l) => l.itemId), ...sto.stale.map((s) => s.itemId)];
    names.value = await cloud().names(ids).catch(() => new Map());
  }
  loading.value = false;
}

async function dismiss(r: Recommendation) {
  if (await succeeded(() => cloud().dismissRecommendation(r.id))) {
    toast('Hidden. It still counts in your score until it is fixed.', 'info');
    await load();
  }
}

function act(r: Recommendation) {
  if (r.action === 'organiser') void scan();
  else if (r.action === 'alerts') state.tab = 'activity';
  else state.tab = 'settings';
}

async function scan() {
  scanning.value = true;
  const r = await attempt(() => organiserScan(cloud()));
  if (r) {
    suggestions.value = r.suggestions;
    scanned.value = r.scanned;
  }
  scanning.value = false;
}

async function accept(s: FileSuggestion) {
  if (!(await succeeded(() => acceptSuggestion(cloud(), s)))) return;
  suggestions.value = suggestions.value!.filter((x) => x !== s);
  toast(`${s.item.name} moved to ${s.suggestion.folder}.`, 'success');
  // Refresh the count behind the "lock your ID and finance files" advice.
  void organiserScan(cloud()).then(() => load()).catch(() => undefined);
}

function skip(s: FileSuggestion) {
  suggestions.value = suggestions.value!.filter((x) => x !== s);
}

async function toggle(key: keyof AiFeatures) {
  const r = await attempt(() => cloud().setAiFeatures({ [key]: !features.value![key] }));
  if (r) {
    features.value = r.aiFeatures;
    await load();
  }
}

const FEATURE_LABELS: Record<keyof AiFeatures, { title: string; text: string }> = {
  anomalyDetection: { title: 'Unusual activity alerts', text: 'Learns your normal sign-in times, devices and downloads, and warns you about the rest.' },
  recommendations: { title: 'Security score and advice', text: 'Checks your account settings and suggests fixes.' },
  storageReport: { title: 'Storage report', text: 'Finds duplicates, large and unused files.' },
  organiser: { title: 'File organiser', text: 'Suggests folders from file names, on this phone only.' },
};

watch(() => [state.changeCount, state.alertCount], load);
onMounted(load);
</script>

<template>
  <div class="px-4 py-4 pb-24 space-y-5">
    <div v-if="loading && !features" class="pt-14 flex justify-center muted"><Loader2 class="w-6 h-6 animate-spin" /></div>

    <template v-else>
      <section v-if="security">
        <h2 class="px-1 mb-2 text-[12px] font-semibold uppercase tracking-wide muted">Security score</h2>
        <div class="card p-4">
          <div class="flex items-baseline gap-2">
            <span class="text-[40px] font-bold leading-none" :class="scoreColour">{{ security.score }}</span>
            <span class="muted text-[14px]">/ 100</span>
            <span v-if="security.openAlerts" class="ml-auto text-[12.5px] text-brand-danger font-medium">{{ security.openAlerts }} open alert{{ security.openAlerts > 1 ? 's' : '' }}</span>
          </div>
          <p v-if="!security.recommendations.length" class="mt-3 text-[14px]">Nothing to fix. Well done.</p>
          <ul class="mt-3 space-y-3">
            <li v-for="r in security.recommendations" :key="r.id" class="flex items-start gap-3">
              <button class="flex-1 text-left" @click="act(r)">
                <div class="text-[14.5px] heading">{{ r.title }} <span class="muted text-[12px]">+{{ r.impact }}</span></div>
                <div class="text-[12.5px] muted">{{ r.reason }}</div>
              </button>
              <button class="p-1.5 muted" :aria-label="`Hide: ${r.title}`" title="Hide this advice" @click="dismiss(r)"><X class="w-4 h-4" /></button>
            </li>
          </ul>
          <p v-if="security.hiddenCount" class="mt-3 text-[12px] muted flex items-center gap-1"><EyeOff class="w-3.5 h-3.5" /> {{ security.hiddenCount }} hidden</p>
        </div>
      </section>

      <section v-if="features?.organiser">
        <h2 class="px-1 mb-2 text-[12px] font-semibold uppercase tracking-wide muted">Organise files</h2>
        <div class="card p-4">
          <p class="text-[13.5px] muted">Secapper reads your file names here on the phone and suggests a folder. Nothing moves until you accept.</p>
          <button class="mt-3 w-full flex items-center justify-center gap-2 rounded-lg py-2.5 text-[14px] font-semibold text-white bg-brand-navy disabled:opacity-60" :disabled="scanning" @click="scan">
            <Loader2 v-if="scanning" class="w-4 h-4 animate-spin" /><Sparkles v-else class="w-4 h-4" />
            {{ scanning ? 'Looking at your files…' : suggestions ? 'Look again' : 'Suggest folders' }}
          </button>
          <p v-if="suggestions && !suggestions.length" class="mt-3 text-[13.5px]">Checked {{ scanned }} files: nothing to move.</p>
          <ul v-if="suggestions?.length" class="mt-3 divide-y divide-brand-border dark:divide-brand-darkBorder">
            <li v-for="s in suggestions.slice(0, 30)" :key="s.item.itemId" class="py-2.5 flex items-center gap-2">
              <div class="flex-1 min-w-0">
                <div class="text-[14px] heading truncate">{{ s.item.name }}</div>
                <div class="text-[12px] muted truncate">
                  {{ s.path }} → <span :class="SENSITIVE.includes(s.suggestion.category) ? 'text-brand-danger' : ''">{{ s.suggestion.folder }}</span>
                  · {{ CATEGORY_LABELS[s.suggestion.category] }} · {{ Math.round(s.suggestion.confidence * 100) }}%
                </div>
              </div>
              <button class="p-2 rounded-full text-brand-navy dark:text-[#93C5FD]" :aria-label="`Move ${s.item.name} to ${s.suggestion.folder}`" @click="accept(s)"><FolderInput class="w-5 h-5" /></button>
              <button class="p-2 rounded-full muted" :aria-label="`Skip ${s.item.name}`" @click="skip(s)"><X class="w-4 h-4" /></button>
            </li>
          </ul>
        </div>
      </section>

      <section v-if="storage">
        <h2 class="px-1 mb-2 text-[12px] font-semibold uppercase tracking-wide muted">Storage</h2>
        <div class="card p-4 space-y-3">
          <div class="flex items-center gap-3">
            <HardDrive class="w-5 h-5 muted" />
            <div class="flex-1">
              <div class="text-[14.5px] heading">{{ formatSize(storage.usage.usedBytes) }} of {{ formatSize(storage.usage.quotaBytes) }}</div>
              <div class="mt-1 h-2 rounded-full bg-brand-border dark:bg-brand-darkBorder overflow-hidden">
                <div class="h-full bg-brand-navy dark:bg-[#93C5FD]" :style="{ width: `${Math.min(100, (storage.usage.usedBytes / Math.max(1, storage.usage.quotaBytes)) * 100)}%` }" />
              </div>
            </div>
          </div>
          <p class="text-[12.5px] muted">
            <template v-if="storage.forecast.fullAt">At this rate your space runs out around {{ formatDate(storage.forecast.fullAt) }}.</template>
            <template v-else>Plenty of space at your current rate.</template>
            Old versions use {{ formatSize(storage.oldVersionBytes) }}, trash {{ formatSize(storage.usage.trashBytes) }}.
          </p>
          <div v-if="storage.duplicates.length">
            <div class="text-[13.5px] heading">Duplicates ({{ formatSize(storage.duplicates.reduce((n, d) => n + d.reclaimableBytes, 0)) }} to free)</div>
            <ul class="text-[12.5px] muted">
              <li v-for="d in storage.duplicates.slice(0, 5)" :key="d.itemIds.join()" class="truncate">{{ d.itemIds.map(nameOf).join(', ') }}</li>
            </ul>
          </div>
          <div v-if="storage.largest.length">
            <div class="text-[13.5px] heading">Largest files</div>
            <ul class="text-[12.5px] muted">
              <li v-for="l in storage.largest.slice(0, 5)" :key="l.itemId" class="flex gap-2"><span class="flex-1 truncate">{{ nameOf(l.itemId) }}</span>{{ formatSize(l.size) }}</li>
            </ul>
          </div>
          <div v-if="storage.stale.length">
            <div class="text-[13.5px] heading">Not opened for six months</div>
            <ul class="text-[12.5px] muted">
              <li v-for="s in storage.stale.slice(0, 5)" :key="s.itemId" class="flex gap-2"><span class="flex-1 truncate">{{ nameOf(s.itemId) }}</span>{{ formatSize(s.size) }}</li>
            </ul>
          </div>
        </div>
      </section>

      <section v-if="features">
        <h2 class="px-1 mb-2 text-[12px] font-semibold uppercase tracking-wide muted">Smart features</h2>
        <div class="card divide-y divide-brand-border dark:divide-brand-darkBorder">
          <label v-for="(f, key) in FEATURE_LABELS" :key="key" class="flex items-center gap-3 p-4">
            <div class="flex-1">
              <div class="text-[14.5px] heading">{{ f.title }}</div>
              <div class="text-[12.5px] muted">{{ f.text }}</div>
            </div>
            <input type="checkbox" class="w-5 h-5 accent-[#122D55]" :checked="features[key]" @change="toggle(key)" />
          </label>
        </div>
        <p class="px-1 mt-2 text-[12px] muted">Your files stay encrypted: these features use activity times, sizes and devices, never file contents.</p>
      </section>
    </template>
  </div>
</template>
