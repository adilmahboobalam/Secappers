<script setup lang="ts">
import { onMounted } from 'vue';
import { Loader2 } from 'lucide-vue-next';
import { startShareIn } from './lib/shareIn';
import { start, state } from './store';
import SignInView from './views/SignInView.vue';
import SetUpView from './views/SetUpView.vue';
import UnlockView from './views/UnlockView.vue';
import VaultShell from './views/VaultShell.vue';

onMounted(() => {
  void start();
  startShareIn();
});
</script>

<template>
  <div class="h-full flex flex-col text-brand-text dark:text-brand-darkText">
    <div v-if="state.screen === 'loading'" class="flex-1 flex items-center justify-center">
      <Loader2 class="w-7 h-7 animate-spin text-brand-navy dark:text-brand-darkMuted" />
    </div>
    <SignInView v-else-if="state.screen === 'signIn'" />
    <SetUpView v-else-if="state.screen === 'setUp'" />
    <UnlockView v-else-if="state.screen === 'unlock'" />
    <VaultShell v-else />

    <!-- Messages -->
    <div class="fixed inset-x-0 bottom-20 z-50 flex flex-col items-center gap-2 px-4 pointer-events-none safe-bottom">
      <div
        v-for="t in state.toasts"
        :key="t.id"
        role="status"
        class="max-w-md w-full rounded-xl px-4 py-3 text-[14px] shadow-elevated pointer-events-auto"
        :class="{
          'bg-brand-text text-white': t.kind === 'info',
          'bg-[#027A48] text-white': t.kind === 'success',
          'bg-brand-danger text-white': t.kind === 'error',
        }"
      >
        {{ t.text }}
      </div>
    </div>
  </div>
</template>
