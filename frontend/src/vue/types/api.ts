export type ApiProblem = {
  message: string
  status?: number
  requestId?: string
}

export type ApiClientOptions = {
  signal?: AbortSignal
  headers?: HeadersInit
}
