import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import BaseButton from './BaseButton.vue'

describe('BaseButton', () => {
  it('renders its label and emits a native click', async () => {
    const wrapper = mount(BaseButton, { slots: { default: 'Refresh' } })
    await wrapper.trigger('click')

    expect(wrapper.text()).toBe('Refresh')
    expect(wrapper.attributes('type')).toBe('button')
    expect(wrapper.emitted('click')).toHaveLength(1)
  })
})
