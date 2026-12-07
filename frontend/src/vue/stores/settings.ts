import { computed, ref, watch } from 'vue'
import { defineStore } from 'pinia'

const storageKey = 'sentineltwin_soc_theme'
type Theme = 'dark' | 'light'

function initialTheme(): Theme {
  return window.localStorage.getItem(storageKey) === 'light' ? 'light' : 'dark'
}

export const useSettingsStore = defineStore('settings', () => {
  const theme = ref<Theme>(initialTheme())
  const isDark = computed(() => theme.value === 'dark')

  function applyTheme(nextTheme: Theme) {
    theme.value = nextTheme
    document.documentElement.classList.toggle('dark', nextTheme === 'dark')
    document.documentElement.classList.toggle('light', nextTheme === 'light')
  }

  function toggleTheme() {
    applyTheme(isDark.value ? 'light' : 'dark')
  }

  watch(theme, (nextTheme) => window.localStorage.setItem(storageKey, nextTheme), { immediate: true })
  applyTheme(theme.value)

  return { theme, isDark, applyTheme, toggleTheme }
})
