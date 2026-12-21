<script setup lang="ts">
import { onMounted, onUnmounted } from 'vue';
import AppShell from './components/layout/AppShell.vue';
import { nativeBridge } from './services/nativeBridge';

// The vault locks itself after a time without use (FR-VLT-08); tell the PC side the user is here,
// at most every 20 seconds.
let last = 0;
function active() {
  const now = Date.now();
  if (now - last < 20_000) return;
  last = now;
  void nativeBridge.cloud.userActive().catch(() => undefined);
}
const events = ['pointerdown', 'keydown', 'wheel', 'mousemove'] as const;
onMounted(() => events.forEach((e) => window.addEventListener(e, active, { passive: true })));
onUnmounted(() => events.forEach((e) => window.removeEventListener(e, active)));
</script>

<template>
  <AppShell />
</template>
