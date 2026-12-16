import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'
import ts from 'typescript'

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

test('a profile write from a cleared account cannot repopulate shared data or cache', async () => {
  const source = readWebSource('composables/useProfile.ts').replaceAll('import.meta.client', 'true')
  const compiled = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText
  const previous = { profile: { display_name: 'Old profile fixture' } }
  const replacement = { profile: { display_name: 'New profile fixture' } }
  const data = { value: previous as typeof previous | undefined }
  const { promise: oldWrite, resolve: completeOldWrite } = Promise.withResolvers<typeof previous>()
  let nextWrite = oldWrite
  let getCachedData: ((key: string, app: { isHydrating: boolean }) => unknown) | undefined
  const exports: { useProfile?: () => { updateProfile: (payload: unknown) => Promise<unknown> }, clearProfile?: () => void } = {}
  const bindings = {
    exports,
    require: () => ({}),
    useRequestEvent: () => undefined,
    clearNuxtData: (key: string) => {
      assert.equal(key, 'profile')
      data.value = undefined
    },
    useFetch: (_path: string, options: { getCachedData: typeof getCachedData }) => {
      getCachedData = options.getCachedData
      return Object.assign(Promise.resolve(), { data, pending: { value: false }, error: { value: undefined } })
    },
    computed: () => undefined,
    $fetch: () => nextWrite,
  }
  new Function(...Object.keys(bindings), compiled)(...Object.values(bindings))
  assert.ok(exports.useProfile && exports.clearProfile)
  const profile = exports.useProfile()
  const pending = profile.updateProfile({ display_name: previous.profile.display_name })
  exports.clearProfile()
  completeOldWrite(previous)
  await pending
  assert.equal(data.value, undefined)
  assert.equal(getCachedData?.('profile', { isHydrating: false }), undefined)

  nextWrite = Promise.resolve(replacement)
  await profile.updateProfile({ display_name: replacement.profile.display_name })
  assert.deepEqual(data.value, replacement)
  assert.deepEqual(getCachedData?.('profile', { isHydrating: false }), replacement)
})

test('background verification scopes a shared result to its originating account', async () => {
  const compiled = ts.transpileModule(readWebSource('plugins/auth-refresh.client.ts'), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText
  const exports: { default?: (app: unknown) => void } = {}
  const observed = { value: { user: { id: 'actor-a' } } }
  const route = { meta: { middleware: 'auth' } }
  let beforeEach: ((to: typeof route) => void) | undefined
  let requests = 0
  let reloads = 0
  let losses = 0
  let oldVerification = Promise.withResolvers<unknown>()
  const bindings = {
    exports,
    require: () => ({
      useAuthSessionLoss: () => ({ handleSessionLoss: () => { losses++ } }),
      reloadForAccountChange: () => { reloads++ },
    }),
    defineNuxtPlugin: (callback: unknown) => callback,
    useAuth: () => ({ data: observed }),
    useRouter: () => ({
      currentRoute: { value: { meta: {} } },
      beforeEach: (callback: typeof beforeEach) => { beforeEach = callback },
      afterEach: () => {},
    }),
    $fetch: () => {
      requests++
      return oldVerification.promise
    },
  }
  new Function(...Object.keys(bindings), compiled)(...Object.values(bindings))
  assert.ok(exports.default)
  exports.default({ runWithContext: (callback: () => unknown) => callback() })
  assert.ok(beforeEach)
  beforeEach(route)
  observed.value.user.id = 'actor-b'
  beforeEach(route)
  oldVerification.resolve({ authenticated: false })
  await new Promise<void>(resolve => setImmediate(resolve))
  assert.equal(requests, 1)
  assert.equal(losses, 0, 'the old result cannot clear the replacement account')

  oldVerification = Promise.withResolvers()
  beforeEach(route)
  beforeEach(route)
  oldVerification.resolve({ user: { id: 'actor-c' } })
  await new Promise<void>(resolve => setImmediate(resolve))
  assert.equal(requests, 2)
  assert.equal(reloads, 1, 'a fresh verified account change should load one new document')
})
