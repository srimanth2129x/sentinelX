import { mount } from '@vue/test-utils'
import { createPinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'
import App from './App.vue'
import { router } from '../router'

describe('Vue foundation application', () => {
  beforeEach(() => {
    window.localStorage.clear()
  })

  it('renders the foundation overview route', async () => {
    await router.push('/')
    await router.isReady()
    const wrapper = mount(App, { global: { plugins: [createPinia(), router] } })

    expect(wrapper.text()).toContain('SentinelTwin operator console')
  })
})
