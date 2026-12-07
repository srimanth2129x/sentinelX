<script setup lang="ts">
import { onMounted } from 'vue'
import AppLayout from '../layouts/AppLayout.vue'
import BaseCard from '../components/ui/BaseCard.vue'
import EmptyState from '../components/ui/EmptyState.vue'
import ErrorState from '../components/ui/ErrorState.vue'
import LoadingState from '../components/ui/LoadingState.vue'
import PageHeader from '../components/ui/PageHeader.vue'
import StatusBadge from '../components/ui/StatusBadge.vue'
import { useAuthStore } from '../stores/auth'
import { useOverviewStore } from '../stores/overview'

const auth = useAuthStore()
const overview = useOverviewStore()

onMounted(() => {
  void overview.load(auth.token)
})
</script>

<template>
  <AppLayout>
    <PageHeader
      eyebrow="Overview"
      title="Security Operations Overview"
      description="Vue 3 foundation shell. Operational telemetry renders only from approved backend endpoints."
    >
      <template #actions>
        <StatusBadge :status="auth.isAuthenticated ? 'authenticated' : 'deferred'" />
      </template>
    </PageHeader>

    <LoadingState v-if="overview.loading" />
    <ErrorState v-else-if="overview.error" :message="overview.error" />
    <BaseCard v-else-if="overview.summary">
      <div class="grid gap-4 sm:grid-cols-3">
        <div>
          <p class="soc-label">Devices</p>
          <p class="mt-1 text-xl font-semibold">{{ overview.summary.total_devices }}</p>
        </div>
        <div>
          <p class="soc-label">Active Alerts</p>
          <p class="mt-1 text-xl font-semibold">{{ overview.summary.active_alerts }}</p>
        </div>
        <div>
          <p class="soc-label">Critical Incidents</p>
          <p class="mt-1 text-xl font-semibold">{{ overview.summary.critical_incidents }}</p>
        </div>
      </div>
    </BaseCard>
    <BaseCard v-else>
      <EmptyState
        title="No overview telemetry loaded"
        message="Connect an approved backend endpoint and operator session to view live telemetry."
      />
    </BaseCard>
  </AppLayout>
</template>
