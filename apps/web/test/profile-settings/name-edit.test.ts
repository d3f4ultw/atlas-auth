import assert from 'node:assert/strict'
import { test } from 'node:test'
import { normalizeRequiredNamePart } from '../../utils/name-validation'
import { normalizeAuthUser, shouldShowAuthIdentityLoadError } from '../../utils/auth-identity'
import { extractFunctionBody, readWebSource, transpileTs } from '../logout-session-sync/helpers'

test('shared name validation preserves Unicode, internal spaces and code-point limits', () => {
  for (const value of [null, undefined, '', '   ', 3, '𐐀'.repeat(101)]) {
    assert.equal(normalizeRequiredNamePart(value), undefined)
  }
  for (const value of ['Fernando Enrique', 'Montejo Herrera', 'Élodie', '李 明', 'Anne-Marie', '𐐀'.repeat(100)]) {
    assert.equal(normalizeRequiredNamePart(`  ${value}  `), value)
  }
})

function harness(body: unknown, options: { origin?: boolean, session?: boolean, upstreamId?: string, failure?: Error } = {}) {
  const calls: unknown[] = []
  const scope = {
    requireOrigin: () => { if (options.origin === false) throw new Error('origin') },
    requireSession: async () => {
      if (options.session === false) throw new Error('unauthorized')
      return { id: 'owner', accessToken: 'secret' }
    },
    readBody: async () => body,
    normalizeRequiredNamePart,
    normalizeAuthUser,
    BffErrorCode: { VALIDATION_ERROR: 'validation', SESSION_REVOKED: 'revoked' },
    sendBffError: (_event: unknown, code: string) => { throw new Error(code) },
    withTokenRefresh: async (_event: unknown, _session: unknown, operation: (token: string) => Promise<unknown>) => operation('refreshed-secret'),
    isUserObject: () => true,
    callAuthServer: async (_event: unknown, path: string, request: Record<string, unknown>) => {
      calls.push({ path, request })
      if (options.failure) throw options.failure
      return { id: options.upstreamId ?? 'owner', email: 'owner@example.com', first_name: 'Fernando', last_name: 'Montejo Herrera', name: 'Fernando Montejo Herrera', has_password: true, email_verified_at: null, access_token: 'never expose', refresh_token: 'never expose' }
    },
  }
  const snippet = transpileTs(extractFunctionBody(readWebSource('server/api/bff/auth/me.patch.ts'), 'async (event) =>'))
  const handler = new Function(...Object.keys(scope), `return (${snippet.trim().replace(/;$/, '')})`)(...Object.values(scope))
  return { run: () => handler({}), calls }
}

test('PATCH translates trimmed names and uses the refreshed server token without exposing tokens', async () => {
  const route = harness({ firstName: ' Fernando ', lastName: ' Montejo Herrera ' })
  const result = await route.run()
  const call = route.calls[0] as { path: string, request: Record<string, unknown> }
  assert.equal(call.path, '/auth/me')
  assert.equal(call.request.method, 'PATCH')
  assert.equal(call.request.token, 'refreshed-secret')
  assert.deepEqual(call.request.body, { first_name: 'Fernando', last_name: 'Montejo Herrera' })
  assert.equal(result.user.firstName, 'Fernando')
  assert.equal(JSON.stringify(result).includes('token'), false)
})

test('PATCH rejects invalid bodies and client-selected account IDs before upstream mutation', async () => {
  for (const body of [null, [], {}, { firstName: 'A' }, { firstName: ' ', lastName: 'B' }, { firstName: 'A', lastName: ' ' }, { firstName: 'A'.repeat(101), lastName: 'B' }, { firstName: 'A', lastName: 'B', id: 'victim' }]) {
    const route = harness(body)
    await assert.rejects(route.run(), /validation/)
    assert.equal(route.calls.length, 0)
  }
})

test('PATCH enforces origin, session, response ownership and propagates upstream failure', async () => {
  for (const options of [{ origin: false }, { session: false }]) {
    const route = harness({ firstName: 'A', lastName: 'B' }, options)
    await assert.rejects(route.run())
    assert.equal(route.calls.length, 0)
  }
  await assert.rejects(harness({ firstName: 'A', lastName: 'B' }, { upstreamId: 'victim' }).run(), /revoked/)
  await assert.rejects(harness({ firstName: 'A', lastName: 'B' }, { failure: new Error('NETWORK_ERROR') }).run(), /NETWORK_ERROR/)
})

test('settings modal leaves legacy fields empty and saves into the existing authoritative cache', async () => {
  const source = readWebSource('pages/profile/settings.vue')
  let fetchCalls = 0
  const scope = {
    authMeData: { value: { user: { firstName: null as string | null, lastName: null as string | null, name: 'Legacy User' } } },
    firstName: { value: '' }, lastName: { value: '' },
    nameSaveError: { value: null }, nameSubmitted: { value: false },
    isNameModalOpen: { value: false }, isSavingName: { value: false },
    normalizeRequiredNamePart,
    $fetch: async (_url: string, options: { body: { firstName: string, lastName: string } }) => {
      fetchCalls += 1
      return { user: { ...options.body, name: `${options.body.firstName} ${options.body.lastName}` } }
    },
    t: (key: string) => key, toast: { add: () => {} }, toastClass: '',
    handleConfirmedSessionLoss: async () => false,
    getBffErrorMessage: () => 'error',
  }
  const open = transpileTs(extractFunctionBody(source, 'function openNameModal()'))
  const save = transpileTs(extractFunctionBody(source, 'async function saveName()'))
  const handlers = new Function(...Object.keys(scope), `${open}; ${save}; return { openNameModal, saveName }`)(...Object.values(scope))
  handlers.openNameModal()
  assert.equal(scope.firstName.value, '')
  assert.equal(scope.lastName.value, '')
  assert.equal(scope.authMeData.value.user.name, 'Legacy User')
  await handlers.saveName()
  assert.equal(scope.isNameModalOpen.value, true)
  assert.equal(scope.authMeData.value.user.name, 'Legacy User')
  scope.firstName.value = 'Fernando'
  scope.lastName.value = ''
  await handlers.saveName()
  assert.equal(fetchCalls, 0)
  scope.firstName.value = ''
  scope.lastName.value = 'Montejo Herrera'
  await handlers.saveName()
  assert.equal(fetchCalls, 0)
  scope.firstName.value = ' Fernando '
  scope.lastName.value = ' Montejo Herrera '
  await handlers.saveName()
  assert.equal(scope.isNameModalOpen.value, false)
  assert.equal(scope.authMeData.value.user.name, 'Fernando Montejo Herrera')
  assert.equal(scope.isSavingName.value, false)
})

test('settings modal prefills persisted separated name fields', () => {
  const source = readWebSource('pages/profile/settings.vue')
  const scope = {
    authMeData: { value: { user: { firstName: 'Google', lastName: 'User', name: 'Google User' } } },
    firstName: { value: '' }, lastName: { value: '' },
    nameSaveError: { value: null }, nameSubmitted: { value: false },
    isNameModalOpen: { value: false },
  }
  const open = transpileTs(extractFunctionBody(source, 'function openNameModal()'))
  const handlers = new Function(...Object.keys(scope), `${open}; return { openNameModal }`)(...Object.values(scope))
  handlers.openNameModal()
  assert.equal(scope.firstName.value, 'Google')
  assert.equal(scope.lastName.value, 'User')
  assert.equal(scope.isNameModalOpen.value, true)
})

test('settings keeps the SSR-hydrated auth-me state across client navigation', () => {
  const authMe = readWebSource('composables/useAuthMe.ts')
  const layout = readWebSource('layouts/authenticated.vue')
  const settings = readWebSource('pages/profile/settings.vue')

  assert.match(authMe, /key: AUTH_ME_KEY/)
  assert.match(layout, /const authMe = useAuthMe\(\)[\s\S]*await authMe\.ready/)
  assert.match(settings, /const \{[\s\S]*data: authMeData[\s\S]*\} = useAuthMe\(\)/)
  assert.doesNotMatch(settings, /useFetch<.*auth\/me/)
})

test('loaded identity suppresses only the stale auth-me warning, not a real load failure', () => {
  assert.equal(shouldShowAuthIdentityLoadError({ user: { id: 'user-1', email: 'user@example.com' } }, new Error('transient')), false)
  assert.equal(shouldShowAuthIdentityLoadError({}, new Error('missing identity')), true)
  assert.equal(shouldShowAuthIdentityLoadError(undefined, undefined), false)
})

test('settings modal uses the existing translated registration name labels', () => {
  const source = readWebSource('pages/profile/settings.vue')
  assert.match(source, /auth\.register\.firstName/)
  assert.match(source, /auth\.register\.lastName/)
  assert.doesNotMatch(source, /auth\.fields\.(firstName|lastName)/)
})

test('settings Full name card follows the Email label/input/action grid', () => {
  const source = readWebSource('pages/profile/settings.vue')
  const cardStart = source.indexOf('<!-- Authoritative full name -->')
  const cardEnd = source.indexOf('</UCard>', cardStart)
  const card = source.slice(cardStart, cardEnd)
  assert.match(card, /sm:grid-cols-\[11rem_minmax\(0,1fr\)_8rem\]/)
  assert.match(card, /id="auth-full-name"[\s\S]*?disabled[\s\S]*?readonly/)
  assert.match(card, /settings.fullName.label[\s\S]*?auth-full-name[\s\S]*?settings.fullName.edit/)
})

test('settings uses authoritative password capability for name editing', () => {
  const source = readWebSource('pages/profile/settings.vue')

  assert.match(source, /authMeData\.value\?\.user\?\.has_password === true/)
  assert.match(source, /authMeData\.value\?\.user\?\.has_password === false/)
  assert.match(source, /<UButton[\s\S]*?v-if="canEditName"[\s\S]*?settings\.fullName\.edit/)
  assert.doesNotMatch(source, /:disabled="[^"]*authMeError[^"]*"/)
})
