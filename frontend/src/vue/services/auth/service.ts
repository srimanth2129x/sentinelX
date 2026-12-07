import { rustApi } from '../api/client'
export type CurrentUser = { user_id: string; org_id: string; role: string; email: string }
export const authService = {
  isConfigured: () => rustApi.isConfigured,
  login: (email: string, password: string) => rustApi.request<{ access_token: string; token_type: 'Bearer'; expires_in: number }>('/api/v1/auth/login', { method: 'POST', body: { email, password } }),
  me: (token: string) => rustApi.request<CurrentUser>('/api/v1/auth/me', { token }),
}
