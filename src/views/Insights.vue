<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import { AlertTriangle, Download, EyeOff, FolderInput, HardDrive, Loader2, RefreshCw, Sparkles, X } from 'lucide-vue-next';
import { CATEGORY_LABELS, FOLDER_NAMES, SENSITIVE, suggest, type Suggestion } from '@secapper/organiser';
import PageHeader from '../components/layout/PageHeader.vue';
import Button from '../components/common/Button.vue';
import TwoStepSignIn from '../components/security/TwoStepSignIn.vue';
import DeleteAccount from '../components/security/DeleteAccount.vue';
import Devices from '../components/security/Devices.vue';
import { nativeBridge } from '../services/nativeBridge';
import { useToast } from '../composables/useToast';
import { ACTIVITY_LABELS, WARNING_ACTIVITY } from '../services/activityLabels';
import type {
  ActivityEntry,
  AiFeatures,
  CloudAlertEvent,
  Recommendation,
  SecurityAlert,
  SecurityInsights,
  StorageInsights,
  VaultItem,
} from '../types';

type Tab = 'security' | 'activity' | 'storage' | 'organiser' | 'features';

const router = useRouter();
const toast = useToast();
const ready = ref<boolean | null>(null);
const tab = ref<Tab>('security');
const features = ref<AiFeatures | null>(null);
const security = ref<SecurityInsights | null>(null);
const accountInfo = ref<{ email: string | null; usesGoogle: boolean; mfaEnabled: boolean }>({ email: null, usesGoogle: false, mfaEnabled: false });
const alerts = ref<SecurityAlert[]>([]);
const entries = ref<ActivityEntry[]>([]);
const cursor = ref<string | null>(null);
const filter = ref('');
const storage = ref<StorageInsights | null>(null);
const names = ref<Record<string, string>>({});
const loading = ref(false);
const scanning = ref(false);
const scanned = ref(0);
const twoStep = ref<InstanceType<typeof TwoStepSignIn> | null>(null);
const suggestions = ref<Array<{ item: VaultItem; path: string; suggestion: Suggestion }> | null>(null);

const tabs: Array<{ id: Tab; label: string }> = [
  { id: 'security', label: 'Security' },
  { id: 'activity', label: 'Activity' },
  { id: 'storage', label: 'Storage' },
  { id: 'organiser', label: 'Organise files' },
  { id: 'features', label: 'Smart features' },
];

const KIND_LABELS: Record<SecurityAlert['kind'], string> = {
  anomaly: 'Unusual activity',
  ransomware: 'Ransomware stopped',
  new_device: 'New device',
};

const FEATURE_LABELS: Record<keyof AiFeatures, { title: string; text: string }> = {
  anomalyDetection: { title: 'Unusual activity alerts', text: 'Learns your normal sign-in times, devices and downloads, and warns you about the rest.' },
  recommendations: { title: 'Security score and advice', text: 'Checks your account settings and suggests fixes.' },
  storageReport: { title: 'Storage report', text: 'Finds duplicate, large and unused files.' },
  organiser: { title: 'File organiser', text: 'Suggests folders from file names, on this PC only.' },
};

const scoreColour = computed(() => {
  const s = security.value?.score ?? 0;
  return s >= 80 ? 'text-[#12B76A]' : s >= 50 ? 'text-[#F79009]' : 'text-[#D92D20]';
});

function fail(e: unknown) {
  toast.error('Something went wrong', e instanceof Error ? e.message : String(e));
}

function size(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = bytes / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

function when(iso: string) {
  return new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
}

async function loadSecurity() {
  const [s, a] = await Promise.all([
    features.value?.recommendations ? nativeBridge.cloud.securityInsights() : Promise.resolve(null),
    nativeBridge.cloud.alerts('open'),
  ]);
  security.value = s;
  alerts.value = a.data;
}

async function loadActivity() {
  const page = await nativeBridge.cloud.activity(filter.value || undefined);
  entries.value = page.data;
  cursor.value = page.nextCursor;
}

async function loadStorage() {
  if (!features.value?.storageReport) {
    storage.value = null;
    return;
  }
  const r = await nativeBridge.cloud.storageInsights();
  storage.value = r.report;
  names.value = r.names;
}

async function load() {
  loading.value = true;
  try {
    const status = await nativeBridge.cloud.status();
    accountInfo.value = { email: status.email, usesGoogle: !!status.usesGoogle, mfaEnabled: false };
    ready.value = status.signedIn && status.vaultUnlocked;
    if (!ready.value) return;
    const acct = await nativeBridge.cloud.account();
    features.value = acct.aiFeatures;
    accountInfo.value.mfaEnabled = acct.mfaEnabled;
    if (tab.value === 'security') await loadSecurity();
    else if (tab.value === 'activity') await loadActivity();
    else if (tab.value === 'storage') await loadStorage();
  } catch (e) {
    fail(e);
  } finally {
    loading.value = false;
  }
}

async function more() {
  if (!cursor.value) return;
  try {
    const page = await nativeBridge.cloud.activity(filter.value || undefined, cursor.value);
    entries.value.push(...page.data);
    cursor.value = page.nextCursor;
  } catch (e) {
    fail(e);
  }
}

async function resolve(a: SecurityAlert, wasMe: boolean) {
  if (!wasMe && a.deviceId && !confirm('Sign out the device this came from? It will need your password and vault passphrase to come back.')) return;
  try {
    const r = await nativeBridge.cloud.resolveAlert(a.alertId, wasMe ? 'dismissed' : 'confirmed');
    if (wasMe) toast.success('Thanks', 'Secapper will learn this is normal for you.');
    else toast.warning('Marked as not you', r.actionsTaken.includes('device_signed_out') ? 'That device is signed out. Change your password too.' : 'Change your password if you think someone else has it.');
    await loadSecurity();
  } catch (e) {
    fail(e);
  }
}

async function dismiss(r: Recommendation) {
  try {
    await nativeBridge.cloud.dismissRecommendation(r.id);
    await loadSecurity();
  } catch (e) {
    fail(e);
  }
}

function act(r: Recommendation) {
  if (r.action === 'organiser') tab.value = 'organiser';
  else if (r.action === 'alerts') window.scrollTo({ top: 0, behavior: 'smooth' });
  else if (r.action === 'protection') router.push('/ransomware');
  else if (r.id === 'enable_mfa') void twoStep.value?.start();
  else if (r.action === 'update') router.push('/updates');
  else router.push('/vault');
}

async function exportCsv() {
  try {
    const r = await nativeBridge.cloud.exportActivity();
    if (!r.cancelled) toast.success('Activity log saved', r.path);
  } catch (e) {
    fail(e);
  }
}

/** Reads every file name in the vault here on the PC and suggests a folder. Nothing moves yet. */
async function scan() {
  scanning.value = true;
  try {
    const files: Array<{ item: VaultItem; path: string }> = [];
    const queue: Array<{ id: string | null; path: string }> = [{ id: null, path: '' }];
    while (queue.length && files.length < 2000) {
      const { id, path } = queue.shift()!;
      for (const item of await nativeBridge.cloud.list(id)) {
        if (item.type === 'folder') queue.push({ id: item.itemId, path: `${path}/${item.name}` });
        else files.push({ item, path });
      }
    }
    const out: Array<{ item: VaultItem; path: string; suggestion: Suggestion }> = [];
    let sensitiveLoose = 0;
    for (const f of files) {
      if (f.item.nameUnreadable) continue;
      const s = suggest(f.item.name, f.item.size);
      if (!s || f.path.split('/').includes(s.folder)) continue;
      if (SENSITIVE.includes(s.category)) sensitiveLoose++;
      if (s.category !== 'other') out.push({ ...f, path: f.path || '/', suggestion: s });
    }
    out.sort((a, b) => Number(SENSITIVE.includes(b.suggestion.category)) - Number(SENSITIVE.includes(a.suggestion.category)) || b.suggestion.confidence - a.suggestion.confidence);
    suggestions.value = out;
    scanned.value = files.length;
    await nativeBridge.cloud.reportSensitive(sensitiveLoose).catch(() => undefined);
  } catch (e) {
    fail(e);
  } finally {
    scanning.value = false;
  }
}

async function accept(s: { item: VaultItem; suggestion: Suggestion }) {
  try {
    const name = FOLDER_NAMES[s.suggestion.category];
    const top = await nativeBridge.cloud.list(null);
    const folder = top.find((i) => i.type === 'folder' && i.name === name) ?? (await nativeBridge.cloud.createFolder(null, name));
    await nativeBridge.cloud.move(s.item.itemId, folder.itemId);
    suggestions.value = suggestions.value!.filter((x) => x.item.itemId !== s.item.itemId);
    const loose = suggestions.value.filter((x) => SENSITIVE.includes(x.suggestion.category)).length;
    await nativeBridge.cloud.reportSensitive(loose).catch(() => undefined);
    toast.success('Moved', `${s.item.name} is now in ${name}.`);
  } catch (e) {
    fail(e);
  }
}

async function toggle(key: keyof AiFeatures) {
  try {
    features.value = (await nativeBridge.cloud.setAiFeatures({ [key]: !features.value![key] })).aiFeatures;
  } catch (e) {
    fail(e);
  }
}

function detail(e: ActivityEntry) {
  const parts = [e.deviceName ?? 'A signed-out device'];
  if (e.count && e.count > 1) parts.push(`${e.count} times`);
  if (e.bytes) parts.push(size(e.bytes));
  if (e.country) parts.push(e.country);
  return parts.join(' · ');
}

watch(tab, load);
watch(filter, () => void loadActivity().catch(fail));

const offs: Array<() => void> = [];
onMounted(() => {
  offs.push(
    nativeBridge.on('cloudAlert', (a: CloudAlertEvent) => {
      toast.warning('Security alert', a.summary);
      if (tab.value === 'security') void loadSecurity().catch(() => undefined);
    }),
  );
  void load();
});
onUnmounted(() => offs.forEach((off) => off()));

const card = 'rounded-xl border border-[#E4E7EC] dark:border-[#1E293B] bg-white dark:bg-[#0F1E30] shadow-subtle';
</script>

<template>
  <div class="space-y-6">
    <PageHeader title="Insights" subtitle="Your activity, security score, storage and smart features across all your devices.">
      <template #actions>
        <Button variant="secondary" size="md" :disabled="loading" @click="load">
          <template #icon><RefreshCw class="w-4 h-4" :class="loading ? 'animate-spin' : ''" /></template>
          Refresh
        </Button>
      </template>
    </PageHeader>

    <div v-if="ready === false" :class="card" class="p-6 text-sm text-[#344054] dark:text-[#CBD5E1]">
      Sign in to Secapper and unlock your vault to see your insights.
      <Button class="mt-4" variant="navy" size="md" @click="router.push('/vault')">Open Cloud Vault</Button>
    </div>

    <template v-else-if="ready">
      <div class="flex items-center p-1 rounded-lg bg-[#E4E7EC]/60 dark:bg-[#06152A] text-xs font-semibold w-fit">
        <button
          v-for="t in tabs"
          :key="t.id"
          class="px-3 py-1.5 rounded-md"
          :class="tab === t.id ? 'bg-white dark:bg-[#0F1E30] text-[#122D55] dark:text-white shadow-subtle' : 'text-[#667085] dark:text-[#94A3B8]'"
          @click="tab = t.id"
        >
          {{ t.label }}
        </button>
      </div>

      <!-- Security -->
      <template v-if="tab === 'security'">
        <div v-for="a in alerts" :key="a.alertId" :class="card" class="p-5 border-l-4" :style="{ borderLeftColor: a.severity === 'high' || a.severity === 'critical' ? '#D92D20' : '#F79009' }">
          <div class="flex items-start gap-3">
            <AlertTriangle class="w-5 h-5 mt-0.5 text-[#D92D20]" />
            <div class="flex-1">
              <div class="font-semibold text-[#101828] dark:text-white">{{ KIND_LABELS[a.kind] }} <span class="text-xs font-normal text-[#667085]">· {{ a.severity }} · {{ when(a.startedAt) }}</span></div>
              <ul class="mt-2 text-sm list-disc pl-5 text-[#344054] dark:text-[#CBD5E1]">
                <li v-for="r in a.reasons" :key="r">{{ r }}</li>
              </ul>
              <p v-if="a.actionsTaken.length" class="mt-2 text-xs text-[#667085]">Already done: {{ a.actionsTaken.map((x) => x.replace(/_/g, ' ')).join(', ') }}</p>
            </div>
            <div class="flex gap-2">
              <Button variant="secondary" size="sm" @click="resolve(a, true)">This was me</Button>
              <Button variant="danger" size="sm" @click="resolve(a, false)">This wasn't me</Button>
            </div>
          </div>
        </div>

        <TwoStepSignIn ref="twoStep" @changed="load" />

        <div v-if="security" :class="card" class="p-6">
          <div class="flex items-baseline gap-2">
            <span class="text-5xl font-bold" :class="scoreColour">{{ security.score }}</span>
            <span class="text-[#667085]">/ 100 security score</span>
          </div>
          <p v-if="!security.recommendations.length" class="mt-4 text-sm">Nothing to fix. Well done.</p>
          <ul class="mt-4 divide-y divide-[#E4E7EC] dark:divide-[#1E293B]">
            <li v-for="r in security.recommendations" :key="r.id" class="py-3 flex items-start gap-3">
              <button class="flex-1 text-left" @click="act(r)">
                <div class="font-medium text-[#101828] dark:text-white">{{ r.title }} <span class="text-xs text-[#12B76A]">+{{ r.impact }}</span></div>
                <div class="text-sm text-[#667085] dark:text-[#94A3B8]">{{ r.reason }}</div>
              </button>
              <button class="p-1 text-[#667085] hover:text-[#101828]" title="Hide this advice" :aria-label="`Hide: ${r.title}`" @click="dismiss(r)"><X class="w-4 h-4" /></button>
            </li>
          </ul>
          <p v-if="security.hiddenCount" class="mt-3 text-xs text-[#667085] flex items-center gap-1"><EyeOff class="w-3.5 h-3.5" /> {{ security.hiddenCount }} hidden; they still count until fixed.</p>
        </div>
        <p v-else-if="!alerts.length" class="text-sm text-[#667085]">Security advice is turned off in Smart features.</p>

        <Devices />

        <DeleteAccount v-bind="accountInfo" @deleted="router.push('/vault')" />
      </template>

      <!-- Activity -->
      <template v-else-if="tab === 'activity'">
        <div class="flex items-center gap-3">
          <select v-model="filter" class="rounded-md border border-[#D0D5DD] dark:border-[#1E293B] bg-white dark:bg-[#0B1626] px-3 py-2 text-sm" aria-label="Show only">
            <option value="">Everything</option>
            <option v-for="(label, type) in ACTIVITY_LABELS" :key="type" :value="type">{{ label }}</option>
          </select>
          <Button variant="secondary" size="md" @click="exportCsv">
            <template #icon><Download class="w-4 h-4" /></template>
            Export CSV
          </Button>
        </div>
        <div :class="card">
          <p v-if="!entries.length" class="p-6 text-sm text-[#667085]">Nothing here yet.</p>
          <ul class="divide-y divide-[#E4E7EC] dark:divide-[#1E293B]">
            <li v-for="e in entries" :key="e.activityId" class="px-5 py-3 flex items-center gap-4">
              <span class="flex-1 text-sm" :class="WARNING_ACTIVITY.has(e.type) ? 'text-[#D92D20] font-medium' : 'text-[#101828] dark:text-white'">{{ ACTIVITY_LABELS[e.type] ?? e.type }}</span>
              <span class="text-xs text-[#667085] w-64 truncate">{{ detail(e) }}</span>
              <span class="text-xs text-[#667085] w-40 text-right">{{ when(e.at) }}</span>
            </li>
          </ul>
        </div>
        <Button v-if="cursor" variant="ghost" size="md" @click="more">Show older</Button>
        <p class="text-xs text-[#667085]">Kept for one year. File names are not in the log: only you can read them.</p>
      </template>

      <!-- Storage -->
      <template v-else-if="tab === 'storage'">
        <p v-if="!storage" class="text-sm text-[#667085]">{{ loading ? 'Working out your storage…' : 'The storage report is turned off in Smart features.' }}</p>
        <div v-else class="grid gap-4 md:grid-cols-2">
          <div :class="card" class="p-5 md:col-span-2">
            <div class="flex items-center gap-3">
              <HardDrive class="w-5 h-5 text-[#667085]" />
              <div class="flex-1">
                <div class="font-medium">{{ size(storage.usage.usedBytes) }} of {{ size(storage.usage.quotaBytes) }} used · {{ storage.usage.fileCount }} files</div>
                <div class="mt-2 h-2 rounded-full bg-[#E4E7EC] dark:bg-[#1E293B] overflow-hidden">
                  <div class="h-full bg-[#122D55] dark:bg-[#93C5FD]" :style="{ width: `${Math.min(100, (storage.usage.usedBytes / Math.max(1, storage.usage.quotaBytes)) * 100)}%` }" />
                </div>
              </div>
            </div>
            <p class="mt-3 text-sm text-[#667085]">
              <template v-if="storage.forecast.fullAt">At this rate your space runs out around {{ when(storage.forecast.fullAt) }}.</template>
              <template v-else>Plenty of space at your current rate.</template>
              Old versions use {{ size(storage.oldVersionBytes) }}, trash {{ size(storage.usage.trashBytes) }}.
            </p>
          </div>
          <div :class="card" class="p-5">
            <div class="font-semibold">Duplicates</div>
            <p v-if="!storage.duplicates.length" class="text-sm text-[#667085] mt-1">None found.</p>
            <ul class="mt-2 text-sm space-y-1">
              <li v-for="d in storage.duplicates" :key="d.itemIds.join()" class="truncate">{{ d.itemIds.map((i) => names[i] ?? 'A deleted file').join(', ') }} <span class="text-[#667085]">· {{ size(d.reclaimableBytes) }} to free</span></li>
            </ul>
          </div>
          <div :class="card" class="p-5">
            <div class="font-semibold">Largest files</div>
            <ul class="mt-2 text-sm space-y-1">
              <li v-for="l in storage.largest" :key="l.itemId" class="flex gap-2"><span class="flex-1 truncate">{{ names[l.itemId] ?? 'A deleted file' }}</span><span class="text-[#667085]">{{ size(l.size) }}</span></li>
            </ul>
          </div>
          <div :class="card" class="p-5 md:col-span-2">
            <div class="font-semibold">Not opened for six months</div>
            <p v-if="!storage.stale.length" class="text-sm text-[#667085] mt-1">None.</p>
            <ul class="mt-2 text-sm space-y-1">
              <li v-for="s in storage.stale" :key="s.itemId" class="flex gap-2"><span class="flex-1 truncate">{{ names[s.itemId] ?? 'A deleted file' }}</span><span class="text-[#667085]">last used {{ when(s.lastUsedAt) }} · {{ size(s.size) }}</span></li>
            </ul>
          </div>
        </div>
      </template>

      <!-- Organiser -->
      <template v-else-if="tab === 'organiser'">
        <p v-if="!features?.organiser" class="text-sm text-[#667085]">The file organiser is turned off in Smart features.</p>
        <div v-else :class="card" class="p-6">
          <p class="text-sm text-[#344054] dark:text-[#CBD5E1]">Secapper reads your file names here on this PC and suggests a folder for each. Names never leave the PC, and nothing moves until you accept.</p>
          <Button class="mt-4" variant="navy" size="md" :disabled="scanning" @click="scan">
            <template #icon><Loader2 v-if="scanning" class="w-4 h-4 animate-spin" /><Sparkles v-else class="w-4 h-4" /></template>
            {{ scanning ? 'Looking at your files…' : suggestions ? 'Look again' : 'Suggest folders' }}
          </Button>
          <p v-if="suggestions && !suggestions.length" class="mt-4 text-sm">Checked {{ scanned }} files: nothing to move.</p>
          <ul v-if="suggestions?.length" class="mt-4 divide-y divide-[#E4E7EC] dark:divide-[#1E293B]">
            <li v-for="s in suggestions.slice(0, 50)" :key="s.item.itemId" class="py-2.5 flex items-center gap-3">
              <div class="flex-1 min-w-0">
                <div class="text-sm font-medium truncate">{{ s.item.name }}</div>
                <div class="text-xs text-[#667085] truncate">
                  {{ s.path }} → <span :class="SENSITIVE.includes(s.suggestion.category) ? 'text-[#D92D20] font-medium' : ''">{{ s.suggestion.folder }}</span>
                  · {{ CATEGORY_LABELS[s.suggestion.category] }} · {{ Math.round(s.suggestion.confidence * 100) }}% sure
                </div>
              </div>
              <Button variant="secondary" size="sm" @click="accept(s)">
                <template #icon><FolderInput class="w-4 h-4" /></template>
                Move
              </Button>
              <button class="p-1 text-[#667085]" :aria-label="`Skip ${s.item.name}`" @click="suggestions = suggestions!.filter((x) => x !== s)"><X class="w-4 h-4" /></button>
            </li>
          </ul>
        </div>
      </template>

      <!-- Smart features (FR-AI-08) -->
      <template v-else-if="tab === 'features' && features">
        <div :class="card" class="divide-y divide-[#E4E7EC] dark:divide-[#1E293B]">
          <label v-for="(f, key) in FEATURE_LABELS" :key="key" class="flex items-center gap-4 p-5 cursor-pointer">
            <div class="flex-1">
              <div class="font-medium text-[#101828] dark:text-white">{{ f.title }}</div>
              <div class="text-sm text-[#667085] dark:text-[#94A3B8]">{{ f.text }}</div>
            </div>
            <input type="checkbox" class="w-5 h-5 accent-[#122D55]" :checked="features[key]" @change="toggle(key)" />
          </label>
        </div>
        <p class="text-xs text-[#667085]">Your files stay encrypted: these features use activity times, sizes and devices, never file contents. Ransomware protection runs on this PC and is set on its own page.</p>
      </template>
    </template>
  </div>
</template>
