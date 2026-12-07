<script setup lang="ts">
defineProps<{ modelValue?: string; label?: string; type?: string }>()
defineEmits<{ 'update:modelValue': [value: string] }>()
</script>

<template>
  <label class="grid gap-1.5">
    <span v-if="label" class="soc-label">{{ label }}</span>
    <input :type="type || 'text'" :value="modelValue" class="rounded-soc border border-slate-300 bg-slate-50 px-3 py-2 text-sm text-slate-900 outline-none focus:ring-2 focus:ring-slate-500 dark:border-border-base dark:bg-surface-elevated dark:text-text-primary" @input="$emit('update:modelValue', ($event.target as HTMLInputElement).value)" />
  </label>
</template>
