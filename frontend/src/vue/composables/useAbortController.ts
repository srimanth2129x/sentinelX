import { onScopeDispose } from 'vue'

export function useAbortController() {
  const controller = new AbortController()
  onScopeDispose(() => controller.abort())
  return controller
}
