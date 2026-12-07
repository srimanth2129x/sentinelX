import { legacyApi } from '../api/client'
export type LegacyDashboardSummary = { total_devices: number; total_events: number; active_alerts: number; critical_incidents: number; recent_alerts: unknown[]; recent_events: unknown[]; system_health: string }
export const dashboardService = {
  isConfigured: () => legacyApi.isConfigured,
  summary: (token: string) => legacyApi.request<LegacyDashboardSummary>('/api/dashboard/summary', { token }),
}
