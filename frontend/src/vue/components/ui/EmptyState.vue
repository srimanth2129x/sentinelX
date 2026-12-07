<script setup lang="ts">defineProps<{ title: string; message: string }>()</script>
<template><div class="py-10 text-center"><h2 class="text-xs font-semibold text-slate-800 dark:text-text-primary">{{ title }}</h2><p class="mt-1 text-xs text-slate-500 dark:text-text-muted">{{ message }}</p></div></template>
