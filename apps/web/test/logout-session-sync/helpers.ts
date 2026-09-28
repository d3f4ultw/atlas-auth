/**
 * Test fixture for the logout/session-sync regression seam.
 *
 * Nuxt auto-imports (`defineEventHandler`, `useRuntimeConfig`) and the
 * Sidebase `#auth` virtual module are unavailable under plain `tsx`, and
 * `h3` is not a direct dependency of `apps/web`, so the production source
 * is exercised through a narrow eval seam instead of a fragile Nuxt
 * runtime harness:
 *
 * 1. The target function is sliced out of the real production file.
 * 2. TypeScript annotations are stripped with the installed `typescript`
 *    compiler (already a direct dependency of `apps/web`).
 * 3. The snippet is evaluated with the h3 helpers it may use injected as
 *    recording stubs, under the same names as the real `h3` imports.
 *
 * Sanctioned contract for code under test in this harness:
 * - `event.node.req.headers.cookie` carries the raw incoming Cookie header.
 * - Injected h3 helpers: `deleteCookie` (recorded), `setCookie`,
 *   `appendResponseHeader`, `getCookie`, `getRequestHeader`, `parseCookies`.
 * - `process.env.AUTH_ORIGIN` selects the expected NextAuth v4 prefix set.
 *
 * The eval boundary below contains the only unchecked type assertions in
 * this fixture; the runtime shape of the evaluated snippet is proven by
 * the behavior assertions in the tests themselves.
 */
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const WEB_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')

export const HTTP_AUTH_ORIGIN = 'http://localhost:3001/api/auth'
export const HTTPS_AUTH_ORIGIN = 'https://app.atlasauth.xyz/api/auth'

export function readWebSource(relativePath: string): string {
  return readFileSync(resolve(WEB_ROOT, relativePath), 'utf8')
}

// ---------------------------------------------------------------------------
// Fake H3Event + recording cookie stubs
// ---------------------------------------------------------------------------

export interface CookieDeleteOptions {
  readonly path?: string
  readonly httpOnly?: boolean
  readonly secure?: boolean
  readonly sameSite?: string
  readonly maxAge?: number
  readonly domain?: string
}

export interface CookieDeleteCall {
  readonly name: string
  readonly options: CookieDeleteOptions
}

export interface FakeH3Event {
  readonly node: {
    readonly req: { headers: Record<string, string | undefined> }
    readonly res: Record<string, never>
  }
}

export function makeFakeEvent(cookieHeader?: string): FakeH3Event {
  const headers: Record<string, string | undefined> = {}
  if (cookieHeader !== undefined) {
    headers.cookie = cookieHeader
  }
  return { node: { req: { headers }, res: {} } }
}

export function cookieHeaderFor(names: readonly string[]): string {
  return names.map(name => `${name}=value`).join('; ')
}

function parseCookiesStub(event: FakeH3Event): Record<string, string> {
  const header = event.node.req.headers.cookie
  const parsed: Record<string, string> = {}
  if (!header) return parsed
  for (const pair of header.split(';')) {
    const eq = pair.indexOf('=')
    if (eq < 0) continue
    parsed[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim()
  }
  return parsed
}

// ---------------------------------------------------------------------------
// Source extraction + transpile + eval seam
// ---------------------------------------------------------------------------

/**
 * Slices a function out of production source by balancing braces from the
 * first `{` after `marker`. Balanced template-literal `${...}` pairs keep
 * the depth consistent; regex literals containing unbalanced braces would
 * break this and are therefore part of the documented harness contract.
 */
export function extractFunctionBody(source: string, marker: string): string {
  const start = source.indexOf(marker)
  if (start < 0) throw new Error(`marker not found: ${marker}`)
  const openIndex = source.indexOf('{', start)
  if (openIndex < 0) throw new Error(`no body after marker: ${marker}`)
  let depth = 0
  for (let i = openIndex; i < source.length; i++) {
    const char = source[i]
    if (char === '{') depth++
    else if (char === '}') {
      depth--
      if (depth === 0) return source.slice(start, i + 1)
    }
  }
  throw new Error(`unbalanced braces after marker: ${marker}`)
}

export function transpileTs(source: string): string {
  return ts.transpileModule(source, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
  }).outputText
}

function evaluateSnippet<T>(snippet: string, scope: Record<string, unknown>): T {
  const keys = Object.keys(scope)
  const values = keys.map(key => scope[key])
  // transpileModule emits expression snippets as expression *statements*
  // with a trailing semicolon, which is invalid inside `return (...)`.
  const expression = snippet.trim().replace(/;$/, '')
  // Sanctioned eval-seam assertion: the snippet is verbatim production
  // source; its behavior is what the tests assert on.
  const factory = new Function(...keys, `return (${expression})`) as (...args: unknown[]) => unknown
  return factory(...values) as T
}

// ---------------------------------------------------------------------------
// clearBffSession harness
// ---------------------------------------------------------------------------

export interface ClearBffSessionHarness {
  readonly event: FakeH3Event
  readonly deletes: CookieDeleteCall[]
  readonly run: () => void
}

export function createClearBffSessionHarness(cookieHeader?: string): ClearBffSessionHarness {
  const snippet = transpileTs(extractFunctionBody(readWebSource('server/utils/authserver.ts'), 'function clearBffSession'))
  const deletes: CookieDeleteCall[] = []
  const event = makeFakeEvent(cookieHeader)
  const clearBffSession = evaluateSnippet<(target: FakeH3Event) => void>(snippet, {
    deleteCookie: (_target: FakeH3Event, name: string, options: CookieDeleteOptions) => {
      deletes.push({ name, options })
    },
    setCookie: () => {
      throw new Error('clearBffSession must not set cookies')
    },
    appendResponseHeader: () => {
      throw new Error('clearBffSession must not append raw response headers')
    },
    getCookie: (target: FakeH3Event, name: string) => parseCookiesStub(target)[name],
    getRequestHeader: (target: FakeH3Event, name: string) => target.node.req.headers[name.toLowerCase()],
    parseCookies: (target: FakeH3Event) => parseCookiesStub(target),
    process,
  })
  return { event, deletes, run: () => clearBffSession(event) }
}

export function emittedNames(harness: ClearBffSessionHarness): string[] {
  return harness.deletes.map(entry => entry.name).sort()
}

// ---------------------------------------------------------------------------
// NextAuth v4 expected-name matrix (pure helper — plan §5)
// ---------------------------------------------------------------------------

const NEXT_AUTH_BASE_NAMES = [
  'session-token',
  'csrf-token',
  'callback-url',
  'pkce.code_verifier',
  'state',
  'nonce',
] as const

export interface ExpectedCookieSet {
  readonly useSecureCookies: boolean
  readonly names: readonly string[]
}

/**
 * Derives the only valid NextAuth v4 cookie-name matrix for an origin.
 * HTTP yields unprefixed `next-auth.*`; HTTPS yields `__Secure-` for every
 * name and `__Host-` exclusively for `csrf-token`. No other `__Host-`
 * combination is valid.
 */
export function expectedNextAuthCookies(authOrigin: string): ExpectedCookieSet {
  const useSecureCookies = new URL(authOrigin).protocol === 'https:'
  if (!useSecureCookies) {
    return { useSecureCookies, names: NEXT_AUTH_BASE_NAMES.map(name => `next-auth.${name}`) }
  }
  return {
    useSecureCookies,
    names: NEXT_AUTH_BASE_NAMES.map(name =>
      name === 'csrf-token' ? `__Host-next-auth.${name}` : `__Secure-next-auth.${name}`,
    ),
  }
}

// ---------------------------------------------------------------------------
// logout.post.ts handler harness
// ---------------------------------------------------------------------------

export interface AuthSessionLike {
  readonly id: string
  readonly email: string
  readonly accessToken: string
  readonly refreshToken: string
}

export interface LogoutHandlerStubs {
  readonly requireOrigin: (event: FakeH3Event) => void
  readonly requireSession: (event: FakeH3Event) => Promise<AuthSessionLike>
  readonly callAuthServer: (path: string, options: Record<string, unknown>) => Promise<unknown>
  readonly clearBffSession: (event: FakeH3Event) => void
}

/** Parses the real BffErrorCode enum values out of `server/utils/errors.ts`. */
export function extractBffErrorCodes(): Record<string, string> {
  const source = readWebSource('server/utils/errors.ts')
  const enumMatch = /export enum BffErrorCode\s*\{([\s\S]*?)\}/.exec(source)
  const body = enumMatch?.[1]
  if (!body) throw new Error('BffErrorCode enum not found in server/utils/errors.ts')
  const entries: Record<string, string> = {}
  for (const match of body.matchAll(/(\w+)\s*=\s*'([^']+)'/g)) {
    const key = match[1]
    const value = match[2]
    if (key && value) entries[key] = value
  }
  return entries
}

/** Parses the real AuthErrorCode enum values out of auth-client.ts. */
export function extractAuthErrorCodes(): Record<string, string> {
  const source = readWebSource('server/utils/auth-client.ts')
  const enumMatch = /export enum AuthErrorCode\s*\{([\s\S]*?)\}/.exec(source)
  const body = enumMatch?.[1]
  if (!body) throw new Error('AuthErrorCode enum not found in auth-client.ts')
  const entries: Record<string, string> = {}
  for (const match of body.matchAll(/(\w+)\s*=\s*'([^']+)'/g)) {
    const key = match[1]
    const value = match[2]
    if (key && value) entries[key] = value
  }
  return entries
}

function getH3ErrorMessageStub(err: unknown): string | undefined {
  if (typeof err === 'object' && err !== null && 'statusMessage' in err) {
    return typeof err.statusMessage === 'string' ? err.statusMessage : undefined
  }
  return undefined
}

/**
 * Evaluates the real `logout.post.ts` handler with its collaborators
 * stubbed, so origin gating, idempotence, and cleanup ordering are tested
 * against the actual production control flow.
 */
export function buildLogoutHandler(stubs: LogoutHandlerStubs): (event: FakeH3Event) => Promise<unknown> {
  const snippet = transpileTs(extractFunctionBody(readWebSource('server/api/bff/auth/logout.post.ts'), 'async (event) =>'))
  const bffErrorCodes = extractBffErrorCodes()
  const authErrorCodes = extractAuthErrorCodes()
  return evaluateSnippet<(event: FakeH3Event) => Promise<unknown>>(snippet, {
    ...stubs,
    getH3ErrorMessage: getH3ErrorMessageStub,
    AuthErrorCode: authErrorCodes,
    BffErrorCode: bffErrorCodes,
    mapAuthErrorToBff: (code: string) => {
      if (code === authErrorCodes.SERVER_ERROR) {
        return { bffCode: bffErrorCodes.UPSTREAM_AUTH_ERROR, status: 503 }
      }
      return { bffCode: bffErrorCodes.SERVER_ERROR, status: 500 }
    },
    sendBffError: (_target: FakeH3Event, code: string, status = 400): never => {
      throw Object.assign(new Error(code), { statusCode: status, statusMessage: code })
    },
  })
}
