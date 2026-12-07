export type ApiProblem = Error & { status?: number; code?: string; requestId?: string }
export type RequestOptions = Omit<RequestInit, 'body' | 'headers'> & { body?: unknown; headers?: HeadersInit; token?: string | null }
