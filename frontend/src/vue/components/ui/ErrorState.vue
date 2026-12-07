<script setup lang="ts">defineProps<{ message: string }>()</script>
<template><div role="alert" class="rounded-soc border border-red-200 bg-red-50 p-3 text-xs text-red-800 dark:border-red-800 dark:bg-red-950/40 dark:text-red-300">{{ message }}</div></template>
