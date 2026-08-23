import {
  extractFunctionBody,
  makeFakeEvent,
  readWebSource,
  transpileTs,
  type FakeH3Event,
} from '../logout-session-sync/helpers'
import { isRegisterResponse } from '../../server/utils/auth-validators'

export interface CookieCall {
  readonly name: string
  readonly value: string
  readonly options: Readonly<Record<string, string | number | boolean | undefined>>
}

interface RegisterResponseFixture {
  readonly message: string
  readonly challenge_token?: string
}

interface RegisterCallOptions {
  readonly validate?: (value: unknown) => boolean
}

export interface RegisterRouteHarnessOptions {
  readonly challengeCookieName: string
}

export interface RegisterAuthCall {
  readonly path: string
  readonly options: RegisterCallOptions
}

export interface RegisterRouteHarness {
  readonly event: FakeH3Event
  readonly authCalls: RegisterAuthCall[]
  readonly setCookies: CookieCall[]
  readonly clearCookies: CookieCall[]
  readonly setCookieHeaders: string[]
  readonly clearCookieHeaders: string[]
  readonly run: () => Promise<unknown>
}

function serializeCookie(name: string, value: string, options: CookieCall['options']): string {
  const attributes = [
    options.maxAge !== undefined ? `Max-Age=${options.maxAge}` : undefined,
    options.path !== undefined ? `Path=${options.path}` : undefined,
    options.httpOnly === true ? 'HttpOnly' : undefined,
    options.secure === true ? 'Secure' : undefined,
    options.sameSite === 'lax' ? 'SameSite=Lax' : undefined,
  ].filter((attribute): attribute is string => attribute !== undefined)

  return `${name}=${value}; ${attributes.join('; ')}`
}

function evaluateSnippet<T>(snippet: string, scope: Readonly<Record<string, unknown>>): T {
  const keys = Object.keys(scope)
  const values = keys.map(key => scope[key])
  const expression = snippet.trim().replace(/;$/, '')
  const factory = new Function(...keys, `return (${expression})`) as (...args: unknown[]) => unknown
  return factory(...values) as T
}

export function buildRegisterRouteHarness(
  response: RegisterResponseFixture,
  cookieHeader?: string,
  options?: RegisterRouteHarnessOptions,
): RegisterRouteHarness {
  const challengeCookieName = options?.challengeCookieName ?? 'test-product.challenge-token'
  const snippet = transpileTs(
    extractFunctionBody(readWebSource('server/api/bff/auth/register.post.ts'), 'async (event) =>'),
  )
  const event = makeFakeEvent(cookieHeader)
  const authCalls: RegisterAuthCall[] = []
  const setCookies: CookieCall[] = []
  const clearCookies: CookieCall[] = []
  const setCookieHeaders: string[] = []
  const clearCookieHeaders: string[] = []

  const handler = evaluateSnippet<(target: FakeH3Event) => Promise<unknown>>(snippet, {
    requireOrigin: () => {},
    readBody: async () => ({
      email: 'new-user@example.com',
      password: 'Password123',
      name: 'New User',
    }),
    getRequestHeader: () => undefined,
    EMAIL_RE: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
    PASSWORD_MIN_LENGTH: 8,
    NAME_MAX_LENGTH: 100,
    callAuthServer: async (_target: FakeH3Event, path: string, options: RegisterCallOptions): Promise<RegisterResponseFixture> => {
      authCalls.push({ path, options })
      if (!options.validate?.(response)) {
        throw new Error('fixture rejected by the route validator')
      }
      return response
    },
    setChallengeCookie: (_target: FakeH3Event, token: string) => {
      const options = {
        httpOnly: true,
        sameSite: 'lax',
        secure: true,
        path: '/',
        maxAge: 900,
      } as const
      const call = { name: challengeCookieName, value: token, options }
      setCookies.push(call)
      setCookieHeaders.push(serializeCookie(call.name, call.value, call.options))
    },
    clearChallengeCookie: (_target: FakeH3Event) => {
      const options = {
        httpOnly: true,
        sameSite: 'lax',
        secure: true,
        path: '/',
        maxAge: 0,
      } as const
      const call = { name: challengeCookieName, value: '', options }
      clearCookies.push(call)
      clearCookieHeaders.push(serializeCookie(call.name, call.value, call.options))
    },
    isRegisterResponse,
    AuthErrorCode: {},
    BffErrorCode: {},
    getH3ErrorMessage: () => undefined,
    mapAuthErrorToBff: () => ({ bffCode: 'SERVER_ERROR', status: 500 }),
    sendBffError: () => ({ error: 'SERVER_ERROR' }),
  })

  return {
    event,
    authCalls,
    setCookies,
    clearCookies,
    setCookieHeaders,
    clearCookieHeaders,
    run: () => handler(event),
  }
}
