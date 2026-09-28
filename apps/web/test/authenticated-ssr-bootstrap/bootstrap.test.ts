import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'
import { visibleAsyncError } from '../../utils/async-state'

const WEB_ROOT = resolve(import.meta.dirname, '..', '..')

function readWebSource(relativePath: string): string {
  return readFileSync(resolve(WEB_ROOT, relativePath), 'utf8')
}

test('authenticated SSR bootstrap validates auth before critical preferences and 2FA data', () => {
  const layout = readWebSource('layouts/authenticated.vue')
  const authIndex = layout.indexOf('const authMe = useAuthMe()')
  const authReadyIndex = layout.indexOf('await authMe.ready', authIndex)
  const profileDeferIndex = layout.indexOf('const deferProfileBootstrap =')
  const profileIndex = layout.indexOf('const profileState = useProfile({', profileDeferIndex)
  const profileReadyIndex = layout.indexOf('await profileState.ready', profileIndex)
  const preferencesIndex = layout.indexOf('const preferencesState = usePreferences()')
  const preferencesReadyIndex = layout.indexOf('await preferencesState.ready', preferencesIndex)

  assert.ok(authIndex >= 0)
  assert.ok(authReadyIndex > authIndex)
  assert.ok(profileDeferIndex > authReadyIndex)
  assert.ok(profileReadyIndex > profileIndex)
  assert.ok(preferencesIndex > profileIndex)
  assert.ok(preferencesReadyIndex > preferencesIndex)
  assert.match(layout, /deferProfileBootstrap = route\.path === '\/profile\/authentication\/two-factor'/)
  assert.match(layout, /server: !deferProfileBootstrap/)
  assert.match(layout, /if \(!deferProfileBootstrap\) \{[\s\S]*await profileState\.ready/)
})

test('management SSR defers only non-rendering profile bootstrap', () => {
  const layout = readWebSource('layouts/authenticated.vue')
  const page = readWebSource('pages/profile/authentication/two-factor.vue')
  const accessMiddleware = readWebSource('middleware/two-factor-access.ts')

  assert.match(layout, /const deferProfileBootstrap = route\.path === '\/profile\/authentication\/two-factor'/)
  assert.match(layout, /profileState = useProfile\(\{[\s\S]*lazy: deferProfileBootstrap[\s\S]*server: !deferProfileBootstrap/)
  assert.match(layout, /const \{ preferences, error: preferencesError \} = preferencesState/)
  assert.match(page, /const twoFactorStatusState = useSecurity\(\)[\s\S]*await twoFactorStatusState\.ready/)
  assert.match(accessMiddleware, /\/api\/bff\/auth\/2fa\/sensitive\/access/)
  assert.match(accessMiddleware, /return navigateTo\('\/profile\/authentication'/)
})

test('affected SSR loaders have stable ownership, hydration keys, and response-cookie forwarding', () => {
  const composables = [
    ['composables/useAuthMe.ts', 'AUTH_ME_KEY'],
    ['composables/useProfile.ts', 'PROFILE_CACHE_KEY'],
    ['composables/usePreferences.ts', 'PREFERENCES_CACHE_KEY'],
    ['composables/useSecurity.ts', 'TWO_FACTOR_STATUS_KEY'],
    ['composables/useSessions.ts', "key: 'profile-sessions'"],
  ] as const

  for (const [relativePath, key] of composables) {
    const source = readWebSource(relativePath)
    assert.match(source, new RegExp(key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), relativePath)
    assert.match(source, /nuxtApp\.isHydrating|useFetch/, relativePath)
    assert.match(source, /getSetCookie\?\.|getSetCookie\(/, relativePath)
  }
})

test('SSR page consumers await the first 2FA and sessions response', () => {
  const authentication = readWebSource('pages/profile/authentication/index.vue')
  const twoFactor = readWebSource('pages/profile/authentication/two-factor.vue')
  const password = readWebSource('pages/profile/password/index.vue')
  const sessions = readWebSource('pages/profile/sessions.vue')

  assert.match(authentication, /const securityState = useSecurity\(\)[\s\S]*await Promise\.all\([\s\S]*securityState\.ready/)
  assert.match(twoFactor, /const twoFactorStatusState = useSecurity\(\)[\s\S]*await twoFactorStatusState\.ready/)
  assert.match(password, /const securityState = useSecurity\(\)[\s\S]*await securityState\.ready/)
  assert.match(sessions, /const sessionsState = useSessions\(now\)[\s\S]*await sessionsState\.ready/)
})

test('Authentication bootstraps shared owners before CSR or hydration can render the page', () => {
  const authentication = readWebSource('pages/profile/authentication/index.vue')
  const bootstrap = authentication.match(
    /const securityState = useSecurity\(\)[\s\S]*?await Promise\.all\(\[[\s\S]*?securityState\.ready,[\s\S]*?authMeState\.ready,[\s\S]*?\]\)/,
  )?.[0] ?? ''

  assert.match(bootstrap, /const authMeState = useAuthMe\(\)/)
  assert.match(bootstrap, /securityState\.ready/)
  assert.match(bootstrap, /authMeState\.ready/)
  assert.doesNotMatch(bootstrap, /import\.meta\.server/)
})

test('Authentication retry refreshes only failed owners and ready Add opens the existing flow', () => {
  const authentication = readWebSource('pages/profile/authentication/index.vue')
  const handlerStart = authentication.indexOf('async function handleButton()')
  const handlerEnd = authentication.indexOf('async function handleAccessCompleted()', handlerStart)
  const handler = handlerStart >= 0 && handlerEnd > handlerStart
    ? authentication.slice(handlerStart, handlerEnd)
    : ''

  assert.match(handler, /if \(pageIsReady\.value && status\.value && confirmAccessMethod\.value\)/)
  assert.match(handler, /if \(statusHasError\.value\)\s*\{[\s\S]*refresh\(\)/)
  assert.match(handler, /if \(presentationHasError\.value\)\s*\{[\s\S]*refreshAuthMe\(\)/)
  assert.doesNotMatch(handler, /!statusIsKnown\.value \|\| !status\.value/)
  assert.doesNotMatch(handler, /!presentationIsKnown\.value/)
})

test('a valid current payload suppresses only its superseded async error', () => {
  const transient = new Error('superseded request failed')

  assert.equal(visibleAsyncError({ value: true }, transient), undefined)
  assert.equal(visibleAsyncError(undefined, transient), transient)
  assert.equal(visibleAsyncError(null, transient), transient)
})

test('profile bootstrap remains Web-owned and concurrency-safe', () => {
  const route = readWebSource('server/api/bff/profile/index.get.ts')
  const webDb = readWebSource('server/utils/web-db.ts')
  const oauthCallback = readWebSource('server/api/bff/auth/oauth/google/callback.get.ts')

  assert.match(route, /requireLiveSession\(event\)/)
  assert.match(route, /ensureProfile\(session\.id, displayAuthIdentity\(session\)\)/)
  assert.match(webDb, /INSERT INTO app_user_profiles[\s\S]*ON CONFLICT \(auth_user_id\) DO NOTHING/)
  assert.doesNotMatch(oauthCallback, /ensureProfile|app_user_profiles/)
})
