import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'

const WEB_ROOT = resolve(import.meta.dirname, '..', '..')

function readWebSource(relativePath: string): string {
  return readFileSync(resolve(WEB_ROOT, relativePath), 'utf8')
}

const profileGet = 'server/api/bff/profile/index.get.ts'
const profilePatch = 'server/api/bff/profile/index.patch.ts'
const preferencesGet = 'server/api/bff/preferences/index.get.ts'
const preferencesPatch = 'server/api/bff/preferences/index.patch.ts'

test('requireLiveSession performs an authoritative matching-identity probe', () => {
  const source = readWebSource('server/utils/require-live-session.ts')

  assert.match(source, /requireSession\(event\)/)
  assert.match(source, /withTokenRefresh\(event, session/)
  assert.match(source, /callAuthServer\(event, '\/auth\/me'/)
  assert.match(source, /validate: isUserObject/)
  assert.match(source, /user\.id !== session\.id/)
  assert.match(source, /clearBffSession\(event\)/)
  assert.match(source, /BffErrorCode\.SESSION_REVOKED/)
  assert.match(source, /return session/)
  assert.match(source, /mapAuthErrorToBff\(statusMessage\)/)
})

test('status loss uses the generic terminal session contract and is not browser authority', () => {
  const authClient = readWebSource('server/utils/auth-client.ts')
  const liveSession = readWebSource('server/utils/require-live-session.ts')
  const refresh = readWebSource('server/utils/withTokenRefresh.ts')
  const browserIdentity = readWebSource('utils/auth-identity.ts')

  assert.match(authClient, /invalid or expired session/)
  assert.match(authClient, /AuthErrorCode\.SESSION_REVOKED/)
  assert.match(liveSession, /clearBffSession\(event\)/)
  assert.match(liveSession, /BffErrorCode\.SESSION_REVOKED/)
  assert.match(refresh, /REFRESH_TOKEN_EXPIRED/)
  assert.match(refresh, /clearBffSession\(event\)/)

  // The browser identity projection must not become a second status authority.
  assert.doesNotMatch(browserIdentity, /status/)
  assert.doesNotMatch(authClient, /ACCOUNT_(?:DISABLED|LOCKED|SUSPENDED)/)
})

test('all web-owned profile and preferences routes enforce liveness before database access', () => {
  for (const relativePath of [profileGet, profilePatch, preferencesGet, preferencesPatch]) {
    const source = readWebSource(relativePath)
    assert.match(source, /import \{ requireLiveSession \} from '~\/server\/utils\/require-live-session'/, relativePath)
    assert.doesNotMatch(source, /requireSession\(/, relativePath)
    assert.match(source, /const session = await requireLiveSession\(event\)/, relativePath)

    const liveCheckOffset = source.indexOf('requireLiveSession(event)')
    const databaseOffset = Math.min(
      ...['ensureProfile(', 'ensurePreferences(', 'query<'].map(token => {
        const offset = source.indexOf(token)
        return offset === -1 ? Number.POSITIVE_INFINITY : offset
      }),
    )
    assert.ok(liveCheckOffset >= 0 && liveCheckOffset < databaseOffset, relativePath)
  }

  assert.match(readWebSource(profilePatch), /requireOrigin\(event\)[\s\S]*requireLiveSession\(event\)/)
  assert.match(readWebSource(preferencesPatch), /requireOrigin\(event\)[\s\S]*requireLiveSession\(event\)/)
})

test('live-session failures preserve refresh, hard-loss, and transient error boundaries', () => {
  const helper = readWebSource('server/utils/require-live-session.ts')
  const refresh = readWebSource('server/utils/withTokenRefresh.ts')

  assert.match(helper, /NETWORK_ERROR versus confirmed session loss/)
  assert.match(helper, /BffErrorCode\.UPSTREAM_AUTH_ERROR, 503/)
  assert.match(helper, /BffErrorCode\.SESSION_REVOKED/)
  assert.match(refresh, /coordinateRefresh\(event, session\)/)
  assert.match(refresh, /finalizeBffSession\(/)
  assert.match(refresh, /clearBffSession\(event\)/)
  assert.match(refresh, /REFRESH_TOKEN_EXPIRED/)
  assert.match(refresh, /REFRESH_REUSE_DETECTED/)
})

test('confirmed client session loss clears conditional navigation state and is wired to profile consumers', () => {
  const loss = readWebSource('composables/useAuthSessionLoss.ts')
  assert.match(loss, /profile-navigation-has-password/)
  assert.match(loss, /hasPasswordForNavigation\.value = null/)
  assert.match(loss, /code === 'SESSION_EXPIRED' \|\| code === 'SESSION_REVOKED'/)

  for (const relativePath of [
    'pages/profile/settings.vue',
    'pages/dashboard.vue',
    'layouts/authenticated.vue',
  ]) {
    const source = readWebSource(relativePath)
    assert.match(source, /isConfirmedSessionLoss/, relativePath)
    assert.match(source, /handleSessionLoss/, relativePath)
  }
})
