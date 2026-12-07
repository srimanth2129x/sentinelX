import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'
import { useSettingsStore } from './settings'

describe('settings store', () => {
  beforeEach(() => {
    window.localStorage.clear()
    document.documentElement.className = ''
    setActivePinia(createPinia())
  })

  it('applies the selected theme to the document root', () => {
    const store = useSettingsStore()
    store.applyTheme('light')

    expect(store.isDark).toBe(false)
    expect(document.documentElement.classList.contains('light')).toBe(true)
  })
})
