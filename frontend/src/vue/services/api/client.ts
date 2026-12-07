import type { ApiProblem, RequestOptions } from './types'

const problem = (message: string, details: Omit<ApiProblem, 'message' | 'name'> = {}) => Object.assign(new Error(message), details)

export class ApiClient {
  constructor(readonly baseUrl?: string) {}
  get isConfigured() { return Boolean(this.baseUrl) }
  async request<T>(path: string, options: RequestOptions = {}): Promise<T> {
    if (!this.baseUrl) throw problem('API base URL is not configured.', { status: 0, code: 'API_NOT_CONFIGURED' })
    const headers = new Headers(options.headers)
    headers.set('Accept', 'application/json')
    if (options.token) headers.set('Authorization', `Bearer ${options.token}`)
    if (options.body !== undefined) headers.set('Content-Type', 'application/json')
    const response = await fetch(new URL(path, this.baseUrl), { ...options, headers, body: options.body === undefined ? undefined : JSON.stringify(options.body) })
    if (!response.ok) {
      const payload = await response.json().catch(() => null) as { error?: { code?: string; message?: string; request_id?: string } | string } | null
      const detail = typeof payload?.error === 'object' ? payload.error : undefined
      throw problem(detail?.message || (typeof payload?.error === 'string' ? payload.error : `Request failed (${response.status}).`), { status: response.status, code: detail?.code, requestId: detail?.request_id || response.headers.get('x-request-id') || undefined })
    }
    return response.json() as Promise<T>
  }
}

export const rustApi = new ApiClient(import.meta.env.VITE_SENTINEL_RUST_API_BASE)
export const legacyApi = new ApiClient(import.meta.env.VITE_SENTINEL_LEGACY_API_BASE)
