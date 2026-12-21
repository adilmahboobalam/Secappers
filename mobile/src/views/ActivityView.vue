<script setup lang="ts">
import { onMounted, ref, watch } from 'vue';
import { AlertTriangle, Download, Loader2, ShieldCheck } from 'lucide-vue-next';
import { ACTIVITY_LABELS, WARNING_ACTIVITY, type ActivityEntry, type SecurityAlert } from '@secapper/cloud';
import { formatDate, formatSize, shareFile } from '../lib/platform';
import { attempt, cloud, state, toast } from '../store';

const alerts = ref<SecurityAlert[]>([]);
const entries = ref<ActivityEntry[]>([]);
const cursor = ref<string | null>(null);
const filter = ref('');
const loading = ref(true);
const more = ref(false);

const KIND_LABELS: Record<SecurityAlert['kind'], string> = {
  anomaly: 'Unusual activity',
  ransomware: 'Ransomware stopped',
  new_device: 'New device',
};

async function load() {
  loading.value = true;
  const [a, page] = await Promise.all([
    attempt(() => cloud().alerts('open')),
    attempt(() => cloud().activity({ type: filter.value || undefined, limit: 50 })),
  ]);
  alerts.value = a ?? [];
  entries.value = page?.data ?? [];
  cursor.value = page?.nextCursor ?? null;
  loading.value = false;
}

async function loadMore() {
  if (!cursor.value) return;
  more.value = true;
  const page = await attempt(() => cloud().activity({ type: filter.value || undefined, cursor: cursor.value!, limit: 50 }));
  if (page) {
    entries.value.push(...page.data);
    cursor.value = page.nextCursor;
  }
  more.value = false;
}

async function resolve(a: SecurityAlert, wasMe: boolean) {
  if (!wasMe && a.deviceId && !confirm('Sign out the device this came from? It will need your password and vault passphrase to come back.')) return;
  const r = await attempt(() => cloud().resolveAlert(a.alertId, wasMe ? 'dismissed' : 'confirmed'));
  if (!r) return;
  toast(wasMe ? 'Thanks. Secapper will learn this is normal for you.' : r.actionsTaken.includes('device_signed_out') ? 'That device is signed out. Change your password too.' : 'Marked as not you.', wasMe ? 'success' : 'info');
  await load();
}

async function exportCsv() {
  const csv = await attempt(() => cloud().exportActivity());
  if (csv !== undefined) await attempt(() => shareFile(new Blob([csv], { type: 'text/csv' }), `secapper-activity-${new Date().toISOString().slice(0, 10)}.csv`));
}

function detail(e: ActivityEntry) {
  const parts = [e.deviceName ?? 'A signed-out device'];
  if (e.count && e.count > 1) parts.push(`${e.count} times`);
  if (e.bytes) parts.push(formatSize(e.bytes));
  if (e.country) parts.push(e.country);
  return parts.join(' · ');
}

watch(filter, load);
watch(() => state.alertCount, load);
onMounted(load);
</script>

<template>
  <div class="px-4 py-4 pb-24 space-y-5">
    <section v-if="alerts.length">
      <h2 class="px-1 mb-2 text-[12px] font-semibold uppercase tracking-wide muted">Needs your attention</h2>
      <div class="space-y-3">
        <div v-for="a in alerts" :key="a.alertId" class="card p-4">
          <div class="flex items-start gap-3">
            <AlertTriangle class="w-5 h-5 mt-0.5 shrink-0" :class="a.severity === 'high' || a.severity === 'critical' ? 'text-brand-danger' : 'text-brand-warning'" />
            <div class="flex-1 min-w-0">
              <div class="text-[15px] heading">{{ KIND_LABELS[a.kind] }}</div>
              <div class="text-[12.5px] muted">{{ formatDate(a.startedAt) }} · {{ a.severity }}</div>
              <ul class="mt-2 text-[13.5px] list-disc pl-4 space-y-0.5">
                <li v-for="r in a.reasons" :key="r">{{ r }}</li>
              </ul>
              <p v-if="a.actionsTaken.length" class="mt-2 text-[12.5px] muted">Already done: {{ a.actionsTaken.map((x) => x.replace(/_/g, ' ')).join(', ') }}</p>
            </div>
          </div>
          <div class="mt-3 grid grid-cols-2 gap-2">
            <button class="rounded-lg py-2 text-[13.5px] font-semibold bg-brand-bg dark:bg-white/10" @click="resolve(a, true)">This was me</button>
            <button class="rounded-lg py-2 text-[13.5px] font-semibold text-white bg-brand-danger" @click="resolve(a, false)">This wasn't me</button>
          </div>
        </div>
      </div>
    </section>

    <section>
      <div class="flex items-center gap-2 mb-2">
        <h2 class="flex-1 px-1 text-[12px] font-semibold uppercase tracking-wide muted">Activity</h2>
        <select v-model="filter" class="text-[13px] rounded-lg px-2 py-1.5 bg-white dark:bg-brand-darkCard border border-brand-border dark:border-brand-darkBorder" aria-label="Show only">
          <option value="">Everything</option>
          <option v-for="(label, type) in ACTIVITY_LABELS" :key="type" :value="type">{{ label }}</option>
        </select>
        <button class="p-2 rounded-full text-brand-navy dark:text-[#93C5FD]" aria-label="Export the activity log as CSV" title="Export as CSV" @click="exportCsv">
          <Download class="w-5 h-5" />
        </button>
      </div>
      <div v-if="loading" class="pt-10 flex justify-center muted"><Loader2 class="w-6 h-6 animate-spin" /></div>
      <div v-else-if="!entries.length" class="pt-10 text-center muted">
        <ShieldCheck class="w-8 h-8 mx-auto mb-2" />
        <p class="text-[14px]">Nothing here yet.</p>
      </div>
      <ul v-else class="card divide-y divide-brand-border dark:divide-brand-darkBorder">
        <li v-for="e in entries" :key="e.activityId" class="px-4 py-3">
          <div class="flex items-baseline gap-2">
            <span class="flex-1 text-[14.5px]" :class="WARNING_ACTIVITY.has(e.type) ? 'text-brand-danger font-medium' : 'heading'">{{ ACTIVITY_LABELS[e.type] ?? e.type }}</span>
            <span class="text-[12px] muted shrink-0">{{ formatDate(e.at) }}</span>
          </div>
          <div class="text-[12.5px] muted truncate">{{ detail(e) }}</div>
        </li>
      </ul>
      <button v-if="cursor" class="mt-3 w-full py-2.5 text-[14px] font-medium text-brand-navy dark:text-[#93C5FD]" :disabled="more" @click="loadMore">
        {{ more ? 'Loading…' : 'Show older' }}
      </button>
      <p class="px-1 mt-3 text-[12px] muted">Kept for one year. File names are not in the log: only you can read them.</p>
    </section>
  </div>
</template>
