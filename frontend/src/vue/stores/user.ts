import { computed } from 'vue'
import { defineStore } from 'pinia'
import { useAuthStore } from './auth'
export const useUserStore = defineStore('user', () => { const auth = useAuthStore(); const profile = computed(() => auth.user); return { profile } })
