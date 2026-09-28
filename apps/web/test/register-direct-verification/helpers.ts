import {
  extractFunctionBody,
  makeFakeEvent,
  readWebSource,
  transpileTs,
  type FakeH3Event,
} from '../logout-session-sync/helpers'
import { isRegisterResponse } from '../../server/utils/auth-validators'

export const NAME_PART_MAX_CODE_POINTS = 100

export interface CookieCall {
  readonly name: string
  readonly value: string
  readonly options: Readonly<Record<string, string | number | boolean | undefined>>
}

interface RegisterResponseFixture {
  readonly continuation_secret: string
}

interface RegisterCallOptions {
  readonly validate?: (value: unknown) => boolean
}

export interface RegisterRouteHarnessOptions {
  readonly registrationCookieName?: string
  readonly requestBody?: Readonly<Record<string, unknown>>
}

export interface RegisterAuthCall {
  readonly path: string
  readonly options: RegisterCallOptions & { readonly body?: Readonly<Record<string, unknown>> }
}

export interface RegisterRouteHarness {
  readonly event: FakeH3Event
  readonly authCalls: RegisterAuthCall[]
  readonly setCookies: CookieCall[]
  readonly clearCookies: CookieCall[]
  readonly setCookieHeaders: string[]
  readonly clearCookieHeaders: string[]
  readonly responseHeaders: Record<string, string>
  readonly responseStatus: () => number | undefined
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

function normalizeRequiredNamePart(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined

  const trimmed = value.trim()
  if (!trimmed || Array.from(trimmed).length > NAME_PART_MAX_CODE_POINTS) {
    return undefined
  }

  return trimmed
}

export function buildRegisterRouteHarness(
  response: RegisterResponseFixture,
  cookieHeader?: string,
  options?: RegisterRouteHarnessOptions,
): RegisterRouteHarness {
  const registrationCookieName = options?.registrationCookieName ?? '__Host-atlas-registration-continuation'
  const snippet = transpileTs(
    extractFunctionBody(readWebSource('server/api/bff/auth/register.post.ts'), 'async (event) =>'),
  )
  const event = makeFakeEvent(cookieHeader)
  const authCalls: RegisterAuthCall[] = []
  const setCookies: CookieCall[] = []
  const clearCookies: CookieCall[] = []
  const setCookieHeaders: string[] = []
  const clearCookieHeaders: string[] = []
  const responseHeaders: Record<string, string> = {}
  let responseStatus: number | undefined

  const handler = evaluateSnippet<(target: FakeH3Event) => Promise<unknown>>(snippet, {
    requireOrigin: () => {},
    readBody: async () => options?.requestBody ?? ({
      email: 'new-user@example.com',
      password: 'Password123',
      firstName: 'New User',
      lastName: 'Example',
      turnstile_token: 'test-turnstile-token',
    }),
    getRequestHeader: () => undefined,
    EMAIL_RE: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
    PASSWORD_MIN_LENGTH: 8,
    NAME_PART_MAX_CODE_POINTS,
    normalizeRequiredNamePart,
    callAuthServer: async (_target: FakeH3Event, path: string, options: RegisterCallOptions): Promise<RegisterResponseFixture> => {
      authCalls.push({ path, options })
      if (!options.validate?.(response)) {
        throw new Error('fixture rejected by the route validator')
      }
      return response
    },
    setRegistrationContinuationCookie: (_target: FakeH3Event, token: string) => {
      const options = {
        httpOnly: true,
        sameSite: 'lax',
        secure: true,
        path: '/',
        maxAge: 86400,
      } as const
      const call = { name: registrationCookieName, value: token, options }
      setCookies.push(call)
      setCookieHeaders.push(serializeCookie(call.name, call.value, call.options))
    },
    setResponseStatus: (_target: FakeH3Event, status: number) => { responseStatus = status },
    setResponseHeader: (_target: FakeH3Event, name: string, value: string) => { responseHeaders[name] = value },
    isRegisterResponse,
    AuthErrorCode: {},
    BffErrorCode: {
      VALIDATION_ERROR: 'VALIDATION_ERROR',
      SERVER_ERROR: 'SERVER_ERROR',
    },
    getH3ErrorMessage: () => undefined,
    mapAuthErrorToBff: () => ({ bffCode: 'SERVER_ERROR', status: 500 }),
    sendBffError: (_target: FakeH3Event, code: string) => ({ error: code }),
  })

  return {
    event,
    authCalls,
    setCookies,
    clearCookies,
    setCookieHeaders,
    clearCookieHeaders,
    responseHeaders,
    responseStatus: () => responseStatus,
    run: () => handler(event),
  }
}
