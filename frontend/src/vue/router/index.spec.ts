import { describe, expect, it } from 'vitest'
import { router } from './index'

describe('Vue router', () => {
  it('resolves the not-found route', () => {
    const result = router.resolve('/not-an-application-route')
    expect(result.name).toBe('not-found')
  })

  it('marks the overview as protected metadata without enforcing frontend authorization', () => {
    const result = router.resolve('/')
    expect(result.meta.requiresAuth).toBe(true)
  })
})
