import { createHmac } from 'node:crypto'
import type { CredentialsProvider as CredentialsProviderFn } from 'next-auth/providers/credentials'
import CredentialsProviderImport from 'next-auth/providers/credentials'
import { NuxtAuthHandler } from '#auth'
import { getRequiredServerSecret } from '~/server/utils/server-secret'

// next-auth/providers/credentials is a CJS module. Under Vite/Nitro ESM
// interop the function lives on the `.default` property.
const CredentialsProvider = (
  (CredentialsProviderImport as unknown as { default?: CredentialsProviderFn }).default
  ?? (CredentialsProviderImport as CredentialsProviderFn)
)

/**
 * Sidebase/Auth.js catch-all handler.
 *
 * This handler owns the `/api/auth/*` namespace. It uses the JWT session
 * strategy so that the encrypted cookie stores all sensitive token material
 * server-side; the browser only ever receives the safe user subset exposed by
 * the `session` callback.
 *
 * The actual login/logic lives in `/api/bff/auth/*` (Todo 2A/3). Those BFF
 * routes will create/update the Auth.js session using the mechanism verified
 * in Todo 2A, passing a user payload that the `jwt` callback stores here.
 */

export interface AuthJwtUser {
  id: string
  email: string
  name?: string | null
  firstName?: string | null
  lastName?: string | null
}

export interface AuthJwtTokens {
  accessToken: string
  refreshToken: string
}

export interface AuthJwtPayload {
  user?: AuthJwtUser
  tokens?: AuthJwtTokens
}

const authSecret = getRequiredServerSecret()

function adminSessionContinuity(accessToken: unknown): string | undefined {
  if (typeof accessToken !== 'string') return
  const parts = accessToken.split('.')
  if (parts.length !== 3 || !parts[1]) return
  try {
    // Read only the session ID from the BFF-held token in the authenticated cookie
    // Rust remains responsible for token verification and authorization
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    const sid: unknown = claims?.sid
    if (typeof sid !== 'string' || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(sid)) return
    return createHmac('sha256', authSecret)
      .update('admin-operation-session:')
      .update(sid.toLowerCase())
      .digest('base64url')
  } catch {
    return undefined
  }
}

export default NuxtAuthHandler({
  // Auth.js secret for signing/sealing the session cookie.
  // Load the session secret through the server-only runtime-secret helper
  secret: authSecret,

  // The BFF-only credentials provider is used exclusively for server-side
  // session creation. The BFF routes call `/api/auth/callback/bff` internally
  // with a server-only token and the authenticated user/tokens. The browser
  // never sees the callback endpoint, and direct external calls fail without
  // the server token.
  providers: [
    CredentialsProvider({
      id: 'bff',
      name: 'BFF',
      credentials: {},
      async authorize(credentials) {
        // Server-only gate: only the BFF routes know the secret, so a direct
        // browser POST to `/api/auth/callback/bff` cannot create a session.
        const creds = credentials as Record<string, string> | undefined
        if (creds?.serverToken !== authSecret) {
          return null
        }

        const user = creds?.user
          ? JSON.parse(creds.user) as AuthJwtUser
          : null
        const tokens = creds?.tokens
          ? JSON.parse(creds.tokens) as AuthJwtTokens
          : null

        if (
          !user?.id
          || !user?.email
          || !tokens?.accessToken
          || !tokens?.refreshToken
        ) {
          return null
        }

        return { ...user, tokens }
      },
    }),
  ],

  session: {
    strategy: 'jwt',
  },

  callbacks: {
    async jwt({ token, user }) {
      // Store user profile and encrypted tokens in the JWT (server-side only).
      // The BFF login route will inject a user-shaped payload containing both
      // public profile fields and the tokens returned by AuthServer.
      if (user) {
        const payload = user as AuthJwtPayload & AuthJwtUser
        token.user = payload.user ?? {
          id: payload.id,
          email: payload.email,
          name: payload.name,
          firstName: payload.firstName,
          lastName: payload.lastName,
        }
        token.tokens = payload.tokens
      }
      return token
    },

    async session({ session, token }) {
      // Expose the safe user fields and an opaque session continuity marker
      const user = token.user as AuthJwtUser | undefined
      if (user) {
        const sessionUser: {
          id: string
          email: string
          name?: string | null
          firstName?: string | null
          lastName?: string | null
        } = {
          id: user.id,
          email: user.email,
          name: user.name,
          firstName: user.firstName,
          lastName: user.lastName,
        }
        const tokens = token.tokens as AuthJwtTokens | undefined
        return {
          ...session,
          user: sessionUser,
          adminSessionContinuity: adminSessionContinuity(tokens?.accessToken),
        }
      }
      return session
    },
  },
})
