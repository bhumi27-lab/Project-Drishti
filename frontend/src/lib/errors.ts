/** A failed API call, with the HTTP status (0: the backend could not be reached). */
export class ApiError extends Error {
  readonly status: number

  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

export const statusOf = (err: unknown): number => (err instanceof ApiError ? err.status : 0)
