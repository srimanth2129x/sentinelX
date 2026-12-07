<script setup lang="ts">
withDefaults(defineProps<{
  variant?: 'default' | 'primary' | 'danger'
  type?: 'button' | 'submit' | 'reset'
}>(), { variant: 'default', type: 'button' })

const variants = {
  default: 'soc-control',
  primary: 'border-slate-900 bg-slate-900 text-white hover:bg-slate-800 dark:border-white dark:bg-white dark:text-black dark:hover:bg-zinc-200',
  danger: 'border-red-300 bg-red-50 text-red-700 hover:bg-red-100 dark:border-red-800 dark:bg-red-950/40 dark:text-red-300 dark:hover:bg-red-950/70',
}
</script>

<template>
  <button :type="type" :class="variants[variant]" v-bind="$attrs"><slot /></button>
</template>
