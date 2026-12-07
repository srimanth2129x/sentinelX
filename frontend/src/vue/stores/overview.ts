import { ref } from 'vue'
import { defineStore } from 'pinia'
import { dashboardService, type LegacyDashboardSummary } from '../services/dashboard/service'
export const useOverviewStore = defineStore('overview', () => {
  const summary = ref<LegacyDashboardSummary | null>(null); const loading = ref(false); const error = ref<string | null>(null)
  async function load(token: string | null) { if (!dashboardService.isConfigured() || !token) { error.value = 'Dashboard integration awaits approved legacy API and token compatibility.'; return }; loading.value = true; try { summary.value = await dashboardService.summary(token); error.value = null } catch (e) { error.value = e instanceof Error ? e.message : 'Dashboard unavailable.' } finally { loading.value = false } }
  return { summary, loading, error, load }
})
