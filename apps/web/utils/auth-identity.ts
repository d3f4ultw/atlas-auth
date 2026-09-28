/** The only browser-safe identity fields projected from AuthServer/Auth.js. */
export interface AuthIdentity {
  id: string
  email: string
  firstName?: string | null
  lastName?: string | null
  name?: string | null
}

export interface AuthIdentitySource {
  id: string
  email: string
  first_name?: string | null
  last_name?: string | null
  name?: string | null
}

/**
 * Projects the known safe identity fields and deliberately drops every
 * upstream field not needed by browser consumers.
 */
export function normalizeAuthUser(user: AuthIdentitySource): AuthIdentity {
  return {
    id: user.id,
    email: user.email,
    firstName: user.first_name ?? null,
    lastName: user.last_name ?? null,
    name: user.name ?? null,
  }
}

/** Mirrors AuthServer's display policy without splitting or rewriting names. */
export function displayAuthIdentity(
  identity?: Partial<Pick<AuthIdentity, 'firstName' | 'lastName' | 'name'>> | null,
): string | undefined {
  const firstName = identity?.firstName || undefined
  const lastName = identity?.lastName || undefined

  if (firstName && lastName) return `${firstName} ${lastName}`
  if (firstName) return firstName
  if (lastName) return lastName
  return identity?.name || undefined
}

/**
 * An async-data error is actionable for identity UI only while no identity
 * payload is available. A loaded identity must not show a stale error state.
 */
export function shouldShowAuthIdentityLoadError(
  data: { user?: unknown } | null | undefined,
  error: unknown,
): boolean {
  return Boolean(error && !data?.user)
}
