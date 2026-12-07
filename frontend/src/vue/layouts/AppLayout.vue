<script setup lang="ts">
import { RouterLink } from 'vue-router'
import { useAuthStore } from '../stores/auth'

const auth = useAuthStore()
</script>

<template>
  <div class="min-h-screen bg-slate-50 text-slate-900 dark:bg-canvas dark:text-text-primary">
    <header class="border-b border-slate-200 bg-white px-6 py-3 dark:border-border-base dark:bg-surface-panel">
      <div class="mx-auto flex max-w-6xl items-center justify-between gap-4">
        <div class="flex items-center gap-3">
          <span class="font-mono text-xs font-semibold uppercase tracking-wider text-slate-900 dark:text-text-primary">
            SentinelTwin operator console
          </span>
          <span class="text-xs text-slate-500 dark:text-text-muted">Vue 3 Foundation</span>
        </div>
        <nav aria-label="Primary" class="flex items-center gap-4 text-xs">
          <RouterLink to="/" class="text-slate-700 hover:underline dark:text-text-secondary">
            Overview
          </RouterLink>
          <RouterLink to="/devices" class="text-slate-700 hover:underline dark:text-text-secondary">
            Devices
          </RouterLink>
          <RouterLink to="/sign-in" class="text-slate-700 hover:underline dark:text-text-secondary">
            {{ auth.isAuthenticated ? 'Session' : 'Sign in' }}
          </RouterLink>
        </nav>
      </div>
    </header>
    <main class="mx-auto max-w-6xl px-6 py-6">
      <slot />
    </main>
  </div>
</template>
