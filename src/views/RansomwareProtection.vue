<script setup lang="ts">
import { ref, onMounted, onUnmounted, computed } from 'vue';
import PageHeader from '../components/layout/PageHeader.vue';
import ThreatLevelComponent from '../components/security/ThreatLevel.vue';
import SecurityEventComponent from '../components/security/SecurityEvent.vue';
import Button from '../components/common/Button.vue';
import EmptyState from '../components/common/EmptyState.vue';
import ConfirmationDialog from '../components/dialogs/ConfirmationDialog.vue';
import { useRansomwareStore } from '../stores/ransomware';
import { useFolderStore } from '../stores/folders';
import { useEventStore } from '../stores/events';
import { useSecurityStore } from '../stores/security';
import { useToast } from '../composables/useToast';
import {
  ShieldCheck,
  ShieldAlert,
  Activity,
  HardDrive,
  Eye,
  AlertTriangle,
  History,
  Power,
  RotateCcw,
  FlaskConical,
} from 'lucide-vue-next';
import { nativeBridge } from '../services/nativeBridge';
import type { RestorePlan, SimulationResult } from '../types';

const ransomwareStore = useRansomwareStore();
const folderStore = useFolderStore();
const eventStore = useEventStore();
const securityStore = useSecurityStore();
const toast = useToast();

const isToggling = ref(false);
const showPanicConfirmDialog = ref(false);
const isPanicBusy = ref(false);

onMounted(async () => {
  await Promise.allSettled([
    ransomwareStore.refreshStatus(),
    folderStore.refreshFolders(),
    eventStore.refreshEvents(15),
    loadIncident(),
  ]);
});

let offAlert: (() => void) | undefined;
onMounted(() => {
  offAlert = nativeBridge.on('ransomwareAlert', () => window.setTimeout(() => void loadIncident(), 1500));
});
onUnmounted(() => offAlert?.());

// ---- After an attack: restore the files changed during it (FR-RAN-04, UC-09) ----
const incident = ref<{ since: string } | null>(null);
const plan = ref<RestorePlan | null>(null);
const planError = ref('');
const restoring = ref(false);

async function loadIncident() {
  try {
    incident.value = await nativeBridge.ransomware.incident();
  } catch {
    incident.value = null;
  }
  plan.value = null;
  planError.value = '';
  if (!incident.value) return;
  try {
    plan.value = await nativeBridge.ransomware.restorePlan(incident.value.since);
  } catch (err: any) {
    planError.value = err?.message ?? String(err);
  }
}

const toRestore = computed(() => plan.value?.items.filter((i) => i.action === 'restore') ?? []);
const toRemove = computed(() => plan.value?.items.filter((i) => i.action === 'remove') ?? []);

async function restoreFiles() {
  if (!incident.value) return;
  restoring.value = true;
  try {
    const res = await nativeBridge.ransomware.restore(incident.value.since);
    if (res.problems.length) {
      toast.warning('Some files were not restored', res.problems.map((p) => p.path + ': ' + p.message).join('\n'));
    } else {
      await nativeBridge.ransomware.clearIncident(false);
      toast.success('Files restored', `${res.restored} file(s) are back as they were before the attack; ${res.removed} file(s) that appeared went to the Recycle Bin. Sync is running again.`);
    }
    await loadIncident();
  } catch (err: any) {
    toast.error('Restore failed', err?.message ?? String(err));
  } finally {
    restoring.value = false;
  }
}

async function falseAlarm() {
  await nativeBridge.ransomware.clearIncident(true);
  await nativeBridge.cloud.syncResume().catch(() => undefined);
  toast.info('Marked as a false alarm', 'Nothing was restored and sync is running again.');
  await loadIncident();
}

// ---- Safe attack simulation (FR-RAN-07) ----
const simulating = ref(false);
const simulation = ref<SimulationResult | null>(null);

async function runSimulation() {
  simulating.value = true;
  simulation.value = null;
  try {
    simulation.value = await nativeBridge.ransomware.simulate();
    await eventStore.refreshEvents(15);
  } catch (err: any) {
    toast.error('Simulation failed', err?.message ?? String(err));
  } finally {
    simulating.value = false;
  }
}

const isActive = computed(() => ransomwareStore.status.active);
const threatLevel = computed(() => ransomwareStore.status.threatLevel);
const monitoredFoldersCount = computed(() => folderStore.totalCount);
const suspiciousEventsToday = computed(() => ransomwareStore.status.suspiciousEventsToday);

async function toggleMonitoring() {
  isToggling.value = true;
  try {
    const newState = !isActive.value;
    await ransomwareStore.toggleProtection(newState);
    toast.info(
      newState ? 'Ransomware Monitoring Activated' : 'Ransomware Monitoring Paused',
      newState
        ? 'Protected folders are monitored for mass alterations in real time.'
        : 'Heuristic monitoring has been paused.'
    );
  } catch (err: any) {
    toast.error('Failed to change monitoring state', err.message);
  } finally {
    isToggling.value = false;
  }
}

async function handleConfirmPanicLock() {
  isPanicBusy.value = true;
  try {
    const res = await securityStore.panicLock();
    toast.success('Panic Lock Executed', `Secured ${res.lockedCount} folder(s) immediately.`);
    await folderStore.refreshFolders();
    showPanicConfirmDialog.value = false;
  } catch (err: any) {
    toast.error('Panic Lock Failed', err.message || 'Error executing emergency lock.');
  } finally {
    isPanicBusy.value = false;
  }
}
</script>

<template>
  <div class="space-y-6">
    <!-- Header -->
    <PageHeader
      title="Ransomware Protection"
      subtitle="Monitor protected folders for suspicious file activity."
    >
      <template #actions>
        <Button
          :variant="isActive ? 'secondary' : 'primary'"
          size="md"
          :loading="isToggling"
          @click="toggleMonitoring"
        >
          <template #icon><Power class="w-4 h-4" /></template>
          {{ isActive ? 'Pause Monitoring' : 'Enable Monitoring' }}
        </Button>

        <Button
          variant="danger"
          size="md"
          @click="showPanicConfirmDialog = true"
        >
          <template #icon><ShieldAlert class="w-4 h-4" /></template>
          Emergency Panic Lock
        </Button>
      </template>
    </PageHeader>

    <!-- Main Status Banner -->
    <div
      class="sec-card p-6 sm:p-8 bg-white dark:bg-[#0F1E30] flex flex-col md:flex-row md:items-center justify-between gap-6"
    >
      <div class="flex items-start gap-4">
        <div
          :class="[
            'w-12 h-12 rounded-xl flex items-center justify-center shrink-0 border shadow-xs',
            isActive
              ? 'bg-[#ECFDF3] dark:bg-[#064E3B]/30 border-[#ABEFC6] text-[#12B76A]'
              : 'bg-[#F2F4F7] dark:bg-[#1E293B] border-[#EAECF0] text-[#667085]'
          ]"
        >
          <ShieldCheck v-if="isActive" class="w-7 h-7 stroke-[2]" />
          <ShieldAlert v-else class="w-7 h-7 stroke-[2]" />
        </div>

        <div>
          <div class="flex items-center gap-2 mb-1">
            <span
              :class="[
                'w-2 h-2 rounded-full',
                isActive ? 'bg-[#12B76A]' : 'bg-[#667085]'
              ]"
            ></span>
            <span class="text-xs font-bold uppercase tracking-wider text-[#667085] dark:text-[#94A3B8]">
              {{ isActive ? 'ACTIVE' : 'MONITORING PAUSED' }}
            </span>
          </div>

          <h2 class="text-xl font-bold text-[#101828] dark:text-[#F8FAFC]">
            SecApper is monitoring protected folders
          </h2>

          <p class="text-xs text-[#667085] dark:text-[#94A3B8] mt-1 max-w-xl leading-relaxed">
            Multi-factor heuristic algorithms inspect filesystem events for rapid encryption, extension modification, and unauthorized mass deletion.
          </p>
        </div>
      </div>

      <div class="p-4 rounded-lg bg-[#F8FAFC] dark:bg-[#06152A] border border-[#EAECF0] dark:border-[#1E293B] text-xs space-y-1">
        <div class="text-[#667085] dark:text-[#94A3B8] font-medium">Detection Engine</div>
        <div class="font-bold text-[#101828] dark:text-[#F8FAFC]">FileSystemWatcher + Heuristics</div>
        <div class="text-[11px] text-[#12B76A] flex items-center gap-1">
          <Activity class="w-3 h-3" />
          Real-time Process Inspection
        </div>
      </div>
    </div>

    <!-- Restore after an attack -->
    <div v-if="incident" class="sec-card p-5 bg-white dark:bg-[#0F1E30] border-l-4 border-l-[#C5202B]">
      <div class="flex flex-wrap items-start justify-between gap-4">
        <div class="max-w-2xl">
          <h3 class="flex items-center gap-2 text-base font-semibold text-[#101828] dark:text-[#F8FAFC]">
            <RotateCcw class="w-4 h-4 text-[#C5202B]" /> Restore files changed during the attack
          </h3>
          <p class="mt-1 text-xs text-[#667085] dark:text-[#94A3B8]">
            Suspicious activity was seen at {{ new Date(incident.since).toLocaleString() }} and sync was paused, so your cloud copies stayed as they were.
            Remove the malware first (for example with a full Microsoft Defender scan), then restore. Files that appeared during the attack go to the Recycle Bin.
          </p>
        </div>
        <div class="flex gap-2">
          <Button variant="ghost" size="sm" :disabled="restoring" @click="falseAlarm">It was a false alarm</Button>
          <Button variant="danger" size="sm" :loading="restoring" :disabled="!plan || !plan.items.length" @click="restoreFiles">
            <template #icon><RotateCcw class="w-4 h-4" /></template>
            Restore previous versions
          </Button>
        </div>
      </div>
      <p v-if="planError" class="mt-3 text-xs text-[#B42318]">{{ planError }}</p>
      <template v-else-if="plan">
        <p v-if="!plan.items.length" class="mt-3 text-xs text-[#027A48]">No synced or backed-up files changed since then.</p>
        <div v-else class="mt-3 grid gap-3 md:grid-cols-2 text-xs">
          <div>
            <div class="font-semibold text-[#344054] dark:text-[#CBD5E1] mb-1">{{ toRestore.length }} file(s) to put back</div>
            <ul class="max-h-40 overflow-auto space-y-0.5 text-[#475467] dark:text-[#94A3B8]">
              <li v-for="i in toRestore" :key="i.localPath" class="truncate" :title="i.localPath">
                {{ i.relativePath }} <span class="text-[#98A2B3]">· version of {{ i.versionCreatedAt ? new Date(i.versionCreatedAt).toLocaleString() : '' }}</span>
              </li>
            </ul>
          </div>
          <div v-if="toRemove.length">
            <div class="font-semibold text-[#344054] dark:text-[#CBD5E1] mb-1">{{ toRemove.length }} file(s) that appeared (to the Recycle Bin)</div>
            <ul class="max-h-40 overflow-auto space-y-0.5 text-[#475467] dark:text-[#94A3B8]">
              <li v-for="i in toRemove" :key="i.localPath" class="truncate" :title="i.localPath">{{ i.relativePath }}</li>
            </ul>
          </div>
        </div>
        <p v-if="plan.unavailable.length" class="mt-2 text-[11px] text-[#B54708]">
          Not checked (locked or missing): {{ plan.unavailable.join(', ') }}. Unlock them and open this page again.
        </p>
        <p class="mt-2 text-[11px] text-[#98A2B3]">Only files in your Vault folder and backed-up folders can be restored. Back up your protected folders to make them restorable.</p>
      </template>
    </div>

    <!-- Threat Level Visual (Section 16) -->
    <ThreatLevelComponent :level="threatLevel" />

    <!-- 4 Stats Cards Grid -->
    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      <div class="sec-card p-4 bg-white dark:bg-[#0F1E30]">
        <div class="flex items-center justify-between text-[#667085] dark:text-[#94A3B8] mb-2">
          <span class="text-xs font-medium">Monitored Folders</span>
          <HardDrive class="w-4 h-4 text-[#122D55] dark:text-[#93C5FD]" />
        </div>
        <div class="text-2xl font-bold text-[#101828] dark:text-[#F8FAFC]">
          {{ monitoredFoldersCount }}
        </div>
        <div class="text-[11px] text-[#667085] dark:text-[#94A3B8] mt-1">
          Direct filesystem watchers
        </div>
      </div>

      <div class="sec-card p-4 bg-white dark:bg-[#0F1E30]">
        <div class="flex items-center justify-between text-[#667085] dark:text-[#94A3B8] mb-2">
          <span class="text-xs font-medium">Suspicious Activity</span>
          <AlertTriangle class="w-4 h-4 text-[#F79009]" />
        </div>
        <div class="text-2xl font-bold text-[#101828] dark:text-[#F8FAFC]">
          {{ suspiciousEventsToday }}
        </div>
        <div class="text-[11px] text-[#667085] dark:text-[#94A3B8] mt-1">
          Flags raised today
        </div>
      </div>

      <div class="sec-card p-4 bg-white dark:bg-[#0F1E30]">
        <div class="flex items-center justify-between text-[#667085] dark:text-[#94A3B8] mb-2">
          <span class="text-xs font-medium">Events Today</span>
          <History class="w-4 h-4 text-[#1570EF]" />
        </div>
        <div class="text-2xl font-bold text-[#101828] dark:text-[#F8FAFC]">
          {{ eventStore.todayEventsCount }}
        </div>
        <div class="text-[11px] text-[#667085] dark:text-[#94A3B8] mt-1">
          Audit operations logged
        </div>
      </div>

      <div class="sec-card p-4 bg-white dark:bg-[#0F1E30]">
        <div class="flex items-center justify-between text-[#667085] dark:text-[#94A3B8] mb-2">
          <span class="text-xs font-medium">Current Threat Level</span>
          <ShieldCheck class="w-4 h-4 text-[#12B76A]" />
        </div>
        <div
          class="text-2xl font-bold font-mono"
          :class="threatLevel === 'LOW' ? 'text-[#12B76A]' : threatLevel === 'MEDIUM' ? 'text-[#F79009]' : 'text-[#C5202B]'"
        >
          {{ threatLevel }}
        </div>
        <div class="text-[11px] text-[#667085] dark:text-[#94A3B8] mt-1">
          Heuristic score: 0/100
        </div>
      </div>
    </div>

    <!-- Safe attack simulation -->
    <div class="sec-card p-5 bg-white dark:bg-[#0F1E30]">
      <div class="flex flex-wrap items-start justify-between gap-4">
        <div class="max-w-2xl">
          <h3 class="flex items-center gap-2 text-base font-semibold text-[#101828] dark:text-[#F8FAFC]">
            <FlaskConical class="w-4 h-4 text-[#122D55] dark:text-[#93C5FD]" /> Test the protection safely
          </h3>
          <p class="mt-1 text-xs text-[#667085] dark:text-[#94A3B8]">
            Creates a test folder of 40 sample files, then scrambles and renames them like ransomware would. Only that test folder is touched,
            nothing is locked or paused, and the folder is deleted afterwards.
          </p>
        </div>
        <Button variant="secondary" size="sm" :loading="simulating" @click="runSimulation">
          <template #icon><FlaskConical class="w-4 h-4" /></template>
          Run attack simulation
        </Button>
      </div>
      <div v-if="simulation" class="mt-3 rounded-md p-3 text-xs" :class="simulation.detected ? 'bg-[#ECFDF3] text-[#027A48]' : 'bg-[#FEF3F2] text-[#B42318]'">
        <template v-if="simulation.detected">
          Caught after <strong>{{ simulation.secondsToDetect.toFixed(2) }} s</strong>, after {{ simulation.filesAttacked }} of {{ simulation.filesInFolder }} test files
          were changed. Level {{ simulation.level }}, score {{ simulation.score }}/100.
          <span v-if="simulation.indicators.length" class="block mt-1 text-[#475467]">Signs: {{ simulation.indicators.join('; ') }}</span>
        </template>
        <template v-else>
          Not detected within {{ simulation.secondsToDetect.toFixed(1) }} s. Check that ransomware protection is on.
        </template>
      </div>
    </div>

    <!-- Security Guidance Disclaimer -->
    <div class="p-4 rounded-lg bg-[#F8FAFC] dark:bg-[#06152A] border border-[#EAECF0] dark:border-[#1E293B] text-xs text-[#667085] dark:text-[#94A3B8] flex items-center gap-3">
      <ShieldCheck class="w-5 h-5 text-[#122D55] dark:text-[#93C5FD] shrink-0" />
      <span>
        <strong>SecApper Defense Architecture:</strong> Combining Windows NTFS Deny access controls with real-time heuristic monitoring provides layered filesystem protection. Regular backups and verified folder states are maintained continuously.
      </span>
    </div>

    <!-- Modals -->
    <ConfirmationDialog
      :is-open="showPanicConfirmDialog"
      title="Execute Emergency Panic Lock?"
      message="SecApper will immediately apply Deny permissions to all registered folders to prevent unauthorized access or malware modification."
      confirm-label="Lock All Folders"
      variant="danger"
      :loading="isPanicBusy"
      @close="showPanicConfirmDialog = false"
      @confirm="handleConfirmPanicLock"
    />
  </div>
</template>
