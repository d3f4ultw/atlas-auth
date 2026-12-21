import type { DefaultSession } from 'next-auth'

declare module 'next-auth' {
  interface Session {
    adminSessionContinuity?: string
    user?: {
      id?: string
      firstName?: string | null
      lastName?: string | null
    } & DefaultSession['user']
  }
}
