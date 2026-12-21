import { readRuntimeSecret } from './runtime-secret.mjs'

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
 * Direct values are accepted only in development
 * Authentication and refresh coordination fail closed when the deployment secret is absent or blank
 */
export function getRequiredServerSecret(): string {
  try {
    const secret = readRuntimeSecret('NUXT_SECRET', { required: true })?.trim()
    if (secret) {
      return secret
    }
  } catch {
    throw createServerError(500, 'SERVER_ERROR')
  }

  throw createServerError(500, 'SERVER_ERROR')
}
