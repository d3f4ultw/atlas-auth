type ServerError = Error & {
  statusCode: number
  statusMessage: string
}

function createServerError(statusCode: number, statusMessage: string): ServerError {
  const error = new Error(statusMessage) as ServerError
  error.statusCode = statusCode
  error.statusMessage = statusMessage
  return error
}

/**
 * Returns the server-only secret used to seal Auth.js sessions and derive
 * refresh-coordination keys.
 *
 * There is intentionally no development or empty fallback. Authentication
 * and refresh coordination must fail closed when the deployment secret is
 * absent or blank.
 */
export function getRequiredServerSecret(): string {
  const secret = process.env.NUXT_SECRET?.trim()

  if (!secret) {
    throw createServerError(500, 'SERVER_ERROR')
  }

  return secret
}
