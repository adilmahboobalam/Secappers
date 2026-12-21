<script setup lang="ts">
import { ShieldCheck } from 'lucide-vue-next';

defineProps<{ title: string; subtitle?: string }>();
</script>

<template>
  <div class="text-center mb-7">
    <div class="mx-auto w-14 h-14 rounded-2xl bg-brand-navy flex items-center justify-center shadow-shield">
      <ShieldCheck class="w-8 h-8 text-white" />
    </div>
    <h1 class="mt-4 text-[22px] font-bold heading">{{ title }}</h1>
    <p v-if="subtitle" class="mt-1.5 text-[14px] muted leading-relaxed">{{ subtitle }}</p>
  </div>
</template>
