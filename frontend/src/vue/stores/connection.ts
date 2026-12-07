import { ref } from 'vue'
import { defineStore } from 'pinia'
import { rustApi } from '../services/api/client'
export const useConnectionStore = defineStore('connection', () => {
  const state = ref<'unconfigured' | 'checking' | 'online' | 'offline'>(rustApi.isConfigured ? 'checking' : 'unconfigured')
  async function refresh() { if (!rustApi.isConfigured) { state.value = 'unconfigured'; return }; state.value = 'checking'; try { await rustApi.request('/api/v1/health/live'); state.value = 'online' } catch { state.value = 'offline' } }
  return { state, refresh }
})
