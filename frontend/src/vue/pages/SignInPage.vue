<script setup lang="ts">
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AppLayout from '../layouts/AppLayout.vue'
import BaseButton from '../components/ui/BaseButton.vue'
import BaseCard from '../components/ui/BaseCard.vue'
import BaseInput from '../components/ui/BaseInput.vue'
import ErrorState from '../components/ui/ErrorState.vue'
import PageHeader from '../components/ui/PageHeader.vue'
import StatusBadge from '../components/ui/StatusBadge.vue'
import { useAuthStore } from '../stores/auth'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()

const email = ref('')
const password = ref('')
const localError = ref<string | null>(null)

async function submit() {
  localError.value = null
  try {
    await auth.login(email.value, password.value)
    const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : '/'
    await router.replace(redirect)
  } catch (err) {
    localError.value = err instanceof Error ? err.message : 'Sign-in unavailable.'
  }
}
</script>

<template>
  <AppLayout>
    <PageHeader
      eyebrow="Access"
      title="Operator Sign In"
      description="Authentication in the Vue foundation awaits approved backend session and secure-storage contracts."
    >
      <template #actions>
        <StatusBadge :status="auth.isConfigured ? 'ready' : 'deferred'" />
      </template>
    </PageHeader>
    <BaseCard class="max-w-md">
      <form class="grid gap-4" @submit.prevent="submit">
        <ErrorState
          v-if="localError || auth.error"
          :message="localError || auth.error || ''"
        />
        <BaseInput v-model="email" label="Operator Email" type="email" />
        <BaseInput v-model="password" label="Password" type="password" />
        <div class="flex items-center justify-end gap-2">
          <BaseButton type="submit" variant="primary" :disabled="auth.state === 'signing-in'">
            {{ auth.state === 'signing-in' ? 'Signing in…' : 'Sign In' }}
          </BaseButton>
        </div>
      </form>
    </BaseCard>
  </AppLayout>
</template>
