import React, { act } from 'react'
import { createRoot } from 'react-dom/client'
import { describe, expect, it } from 'vitest'
import { ThemeProvider } from './ThemeContext'
import { useTheme } from './useTheme'

function ThemeProbe() {
  const { theme, isDark, toggleTheme } = useTheme()
  return (
    <button type="button" onClick={toggleTheme}>
      {`${theme}:${String(isDark)}`}
    </button>
  )
}

describe('ThemeContext', () => {
  it('provides default dark theme and toggles to light', async () => {
    globalThis.IS_REACT_ACT_ENVIRONMENT = true
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container)

    await act(async () => {
      root.render(
        <ThemeProvider>
          <ThemeProbe />
        </ThemeProvider>,
      )
    })
    expect(container.textContent).toContain('dark:true')

    const btn = container.querySelector('button')
    await act(async () => {
      btn?.click()
    })
    expect(container.textContent).toContain('light:false')

    await act(async () => {
      root.unmount()
    })
    container.remove()
  })
})
