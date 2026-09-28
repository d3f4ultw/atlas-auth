import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'

const WEB_ROOT = resolve(import.meta.dirname, '..', '..')

function readWebSource(relativePath: string): string {
  return readFileSync(resolve(WEB_ROOT, relativePath), 'utf8')
}

test('authenticated layout keeps the shared profile layer available without making management SSR depend on it', () => {
  const layout = readWebSource('layouts/authenticated.vue')
  const oauthCallback = readWebSource('server/api/bff/auth/oauth/google/callback.get.ts')

  assert.match(layout, /const profileState = useProfile\(\{[\s\S]*lazy: deferProfileBootstrap[\s\S]*server: !deferProfileBootstrap/)
  assert.match(layout, /const \{ error: profileError \} = profileState/)
  assert.doesNotMatch(oauthCallback, /ensureProfile|app_user_profiles/)
})

test('profile composable preserves one stable owner while allowing route-specific SSR deferral', () => {
  const composable = readWebSource('composables/useProfile.ts')

  assert.match(composable, /PROFILE_CACHE_KEY = 'profile'/)
  assert.match(composable, /export function useProfile\(options: UseProfileOptions = \{\}\)/)
  assert.match(composable, /lazy: options\.lazy \?\? false/)
  assert.match(composable, /server: options\.server \?\? true/)
  assert.match(composable, /key: PROFILE_CACHE_KEY/)
})

test('GET profile owns lazy profile creation for the authenticated AuthServer user', () => {
  const route = readWebSource('server/api/bff/profile/index.get.ts')
  const db = readWebSource('server/utils/web-db.ts')

  assert.match(route, /requireLiveSession\(event\)/)
  assert.match(route, /ensureProfile\(session\.id, displayAuthIdentity\(session\)\)/)
  assert.match(route, /BffErrorCode\.WEB_DB_ERROR, 503/)
  assert.match(db, /INSERT INTO app_user_profiles[\s\S]*ON CONFLICT \(auth_user_id\) DO NOTHING/)
  assert.match(db, /SELECT \* FROM app_user_profiles WHERE auth_user_id = \$1/)
  assert.match(db, /auth_user_id: string/)
})

test('missing profile and real profile failures remain separate UI states', () => {
  const dashboard = readWebSource('pages/dashboard.vue')
  const route = readWebSource('server/api/bff/profile/index.get.ts')

  assert.match(dashboard, /const isProfileError = computed\(\(\) => !!profileError\.value\)/)
  assert.match(dashboard, /title="App profile unavailable"/)
  assert.match(route, /return \{[\s\S]*profile:/)
})
