<script setup lang="ts">
import AppLayout from '../layouts/AppLayout.vue'
import BaseCard from '../components/ui/BaseCard.vue'
import EmptyState from '../components/ui/EmptyState.vue'
import PageHeader from '../components/ui/PageHeader.vue'
import StatusBadge from '../components/ui/StatusBadge.vue'

defineProps<{ module?: string }>()
</script>

<template>
  <AppLayout>
    <PageHeader
      eyebrow="Planned Module"
      :title="module ? `${module} module` : 'Planned module'"
      description="This module remains served by the existing React console until Vue parity and API contracts are approved."
    >
      <template #actions>
        <StatusBadge status="planned" />
      </template>
    </PageHeader>
    <BaseCard>
      <EmptyState
        title="Migration pending contract parity"
        message="No synthetic operational data is displayed in the Vue foundation."
      />
    </BaseCard>
  </AppLayout>
</template>
