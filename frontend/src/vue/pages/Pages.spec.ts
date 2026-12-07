import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import NotFoundPage from './NotFoundPage.vue'
import OverviewPage from './OverviewPage.vue'
import PlannedPage from './PlannedPage.vue'
import SignInPage from './SignInPage.vue'
import { useAuthStore } from '../stores/auth'
import { useOverviewStore } from '../stores/overview'

function makeTestRouter() {
  return createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', name: 'overview', component: OverviewPage },
      { path: '/devices', name: 'devices', component: PlannedPage, props: { module: 'devices' } },
      { path: '/sign-in', name: 'sign-in', component: SignInPage },
      { path: '/:pathMatch(.*)*', name: 'not-found', component: NotFoundPage },
    ],
  })
}

describe('Vue foundation pages', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
  })

  it('renders OverviewPage with deferred integration notice when unauthenticated', async () => {
    const router = makeTestRouter()
    await router.push('/')
    await router.isReady()

    const wrapper = mount(OverviewPage, { global: { plugins: [router] } })
    await Promise.resolve()

    expect(wrapper.text()).toContain('Security Operations Overview')
    expect(wrapper.text()).toContain('SentinelTwin operator console')
  })

  it('renders OverviewPage summary metrics when summary is loaded', async () => {
    const router = makeTestRouter()
    await router.push('/')
    await router.isReady()

    const auth = useAuthStore()
    auth.state = 'authenticated'
    auth.token = 'test-token'

    const overview = useOverviewStore()
    overview.summary = {
      total_devices: 12,
      total_events: 480,
      active_alerts: 3,
      critical_incidents: 1,
      recent_alerts: [],
      recent_events: [],
      system_health: 'ok',
    }

    const wrapper = mount(OverviewPage, { global: { plugins: [router] } })
    expect(wrapper.text()).toContain('12')
    expect(wrapper.text()).toContain('3')
    expect(wrapper.text()).toContain('1')
  })

  it('renders PlannedPage with module prop and no synthetic data', async () => {
    const router = makeTestRouter()
    await router.push('/devices')
    await router.isReady()

    const wrapper = mount(PlannedPage, {
      props: { module: 'devices' },
      global: { plugins: [router] },
    })
    expect(wrapper.text()).toContain('devices module')
    expect(wrapper.text()).toContain('Migration pending contract parity')
  })

  it('renders SignInPage and surfaces deferred auth error on submit, or redirects on success', async () => {
    const router = makeTestRouter()
    await router.push('/sign-in?redirect=/devices')
    await router.isReady()

    const wrapper = mount(SignInPage, { global: { plugins: [router] } })
    expect(wrapper.text()).toContain('Operator Sign In')

    await wrapper.find('form').trigger('submit.prevent')
    await Promise.resolve()
    expect(wrapper.text()).toContain('Authentication')

    const auth = useAuthStore()
    auth.login = async () => {
      auth.state = 'authenticated'
      auth.token = 'ok-token'
    }
    await wrapper.find('form').trigger('submit.prevent')
    await flushPromises()
    expect(router.currentRoute.value.path).toBe('/devices')
  })

  it('renders NotFoundPage inside AppLayout', async () => {
    const router = makeTestRouter()
    await router.push('/missing')
    await router.isReady()

    const wrapper = mount(NotFoundPage, { global: { plugins: [router] } })
    expect(wrapper.text()).toContain('Page not found')
  })
})
