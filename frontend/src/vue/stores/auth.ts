import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import { authService, type CurrentUser } from '../services/auth/service'

export const useAuthStore = defineStore('auth', () => {
  const state = ref<'signed-out' | 'signing-in' | 'authenticated' | 'expired'>('signed-out')
  const token = ref<string | null>(null)
  const user = ref<CurrentUser | null>(null)
  const error = ref<string | null>(null)
  const isAuthenticated = computed(() => state.value === 'authenticated' && Boolean(token.value))
  const isConfigured = computed(() => authService.isConfigured())

  // Authentication migration is intentionally deferred pending backend and secure-storage contracts.
  async function login(email: string, password: string) {
    state.value = 'signing-in'; error.value = null
    try { const session = await authService.login(email, password); token.value = session.access_token; user.value = await authService.me(session.access_token); state.value = 'authenticated' }
    catch (reason) { token.value = null; user.value = null; state.value = 'signed-out'; error.value = reason instanceof Error ? reason.message : 'Authentication failed.'; throw reason }
  }
  function markExpired(message = 'Your session has expired. Please sign in again.') {
    token.value = null; user.value = null; error.value = message; state.value = 'expired'
  }
  function logout() {
    token.value = null; user.value = null; error.value = null
    state.value = 'signed-out'
  }

  return { state, token, user, error, isAuthenticated, isConfigured, login, logout, markExpired }
})
