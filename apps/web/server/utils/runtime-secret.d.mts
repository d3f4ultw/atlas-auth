export type RuntimeSecretName = 'NUXT_SECRET' | 'NUXT_WEB_DB_URL' | 'WEB_DATABASE_URL'

export class RuntimeSecretError extends Error {
  constructor(name: string)
}

export function readRuntimeSecret(
  name: RuntimeSecretName,
  options?: {
    env?: NodeJS.ProcessEnv | Record<string, string | undefined>
    required?: boolean
  },
): string | undefined
