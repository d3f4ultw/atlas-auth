import assert from 'node:assert/strict'
import test from 'node:test'
import { readWebSource } from '../logout-session-sync/helpers'

const composableSource = readWebSource('composables/useSessions.ts')
const pageSource = readWebSource('pages/profile/sessions.vue')
const cardSource = readWebSource('components/profile/SessionCard.vue')
const revokeBffSource = readWebSource('server/api/bff/sessions/[id].delete.ts')

test('revoke reconciliation requires an explicit revoked true response', () => {
  assert.match(composableSource, /if \(result\.revoked === true && data\.value\)/)
  assert.match(composableSource, /sessions: data\.value\.sessions\.filter\(session => session\.id !== id\)/)
  assert.match(revokeBffSource, /return result/)
  assert.doesNotMatch(revokeBffSource, /return \{ status: ['"]ok['"] \}/)
})

test('logout-others reconciliation retains only the identified current session', () => {
  assert.match(composableSource, /session => session\.is_current/)
  assert.match(pageSource, /await logoutOthers\(\)/)
  assert.match(pageSource, /await refreshSessionsList\(\)/)
})

test('session expiry filtering is driven by a reactive clock', () => {
  assert.match(composableSource, /useSessions\(now: Readonly<Ref<Date>>\)/)
  assert.match(composableSource, /expiresMs > now\.value\.getTime\(\)/)
  assert.match(pageSource, /now\.value = new Date\(\)/)
})

test('only SESSION_REVOKED reaches the auth session-loss coordinator', () => {
  assert.match(pageSource, /getBffErrorCode\(err\) === ['"]SESSION_REVOKED['"]/)
  assert.match(pageSource, /await handleSessionLoss\(\)/)
  assert.doesNotMatch(pageSource, /statusCode\s*===\s*401/)
  assert.doesNotMatch(pageSource, /code\s*===\s*['"]UNAUTHORIZED['"]/)
})

test('mutation controls expose complete busy/error paths', () => {
  assert.match(pageSource, /mutation = ref<'revoke' \| 'logout-others' \| null>/)
  assert.match(pageSource, /logoutOthersError/)
  assert.match(pageSource, /refreshError/)
  assert.match(pageSource, /retrySessionRefresh/)
  assert.match(cardSource, /actionsDisabled: boolean/)
  assert.match(cardSource, /revoking \|\| actionsDisabled/)
})

test('post-mutation refresh checks Nuxt async-data errors separately', () => {
  assert.match(pageSource, /await refresh\(\)\n\s+if \(error\.value\) throw error\.value/)
  assert.match(pageSource, /refreshError\.value = getBffErrorMessage/)
})
