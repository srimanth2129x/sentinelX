<script setup lang="ts">
const props = defineProps<{ status?: string }>()
const normalized = () => (props.status || 'unknown').toUpperCase()
</script>

<template>
  <span class="inline-flex items-center rounded-soc border border-slate-300 bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-700 dark:border-border-strong dark:bg-surface-elevated dark:text-text-primary">{{ normalized() }}</span>
</template>
