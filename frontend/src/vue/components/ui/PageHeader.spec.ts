import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import PageHeader from './PageHeader.vue'

describe('PageHeader', () => {
  it('renders the hierarchy and action slot', () => {
    const wrapper = mount(PageHeader, {
      props: { eyebrow: 'Intelligence', title: 'Overview', description: 'Security posture' },
      slots: { actions: '<button>Refresh</button>' },
    })

    expect(wrapper.text()).toContain('Intelligence')
    expect(wrapper.find('h1').text()).toBe('Overview')
    expect(wrapper.get('button').text()).toBe('Refresh')
  })
})
