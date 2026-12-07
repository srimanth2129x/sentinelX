import { computed } from 'vue'
import { defineStore } from 'pinia'
import { useAuthStore } from './auth'
export const useOrganizationStore = defineStore('organization', () => { const auth = useAuthStore(); const organizationId = computed(() => auth.user?.org_id ?? null); return { organizationId } })
