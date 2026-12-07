<script setup lang="ts">
defineProps<{ eyebrow?: string; title: string; description?: string }>()
</script>

<template>
  <header class="mb-5 flex flex-wrap items-end justify-between gap-3">
    <div>
      <p v-if="eyebrow" class="soc-label mb-1">{{ eyebrow }}</p>
      <h1 class="text-lg font-semibold tracking-tight text-slate-950 dark:text-text-primary">{{ title }}</h1>
      <p v-if="description" class="mt-1 text-xs text-slate-600 dark:text-text-secondary">{{ description }}</p>
    </div>
    <div v-if="$slots.actions" class="flex items-center gap-2"><slot name="actions" /></div>
  </header>
</template>
