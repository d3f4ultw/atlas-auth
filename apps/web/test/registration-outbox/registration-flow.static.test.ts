import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readWebSource } from '../logout-session-sync/helpers'

test('registration success sets only the dedicated generic continuation contract', () => {
  const route = readWebSource('server/api/bff/auth/register.post.ts')
  const cookie = readWebSource('server/utils/registration-continuation-cookie.ts')
  assert.match(route, /setRegistrationContinuationCookie\(event, response\.continuation_secret\)/)
  assert.match(route, /setResponseStatus\(event, 202\)/)
  assert.match(route, /Cache-Control', 'no-store'/)
  assert.match(route, /return \{ status: 'accepted' \}/)
  assert.doesNotMatch(route, /setChallengeCookie|clearChallengeCookie|challenge_token/)
  assert.match(cookie, /__Host-atlas-registration-continuation/)
  assert.match(cookie, /httpOnly: true/)
  assert.match(cookie, /secure: true/)
  assert.match(cookie, /sameSite: 'lax'/)
  assert.match(cookie, /path: '\/'/)
  assert.match(cookie, /maxAge: MAX_AGE_SECONDS/)
})

test('registration continuation verification preserves the normal session-finalization path', () => {
  const verify = readWebSource('server/api/bff/auth/registration-continuation-verify.post.ts')
  const page = readWebSource('pages/email-verification/challenge.vue')
  assert.match(verify, /\/auth\/registration-continuation\/verify/)
  assert.match(verify, /finalizeBffSession/)
  assert.match(verify, /clearRegistrationContinuationCookie/)
  assert.match(page, /verifyRegistrationContinuation\(code\.value\)/)
  assert.match(page, /navigateTo\(postAuthRoute\)/)
})

test('registration continuation status is generic and selected only for the registration page flow', () => {
  const plugin = readWebSource('server/plugins/challenge-status.ts')
  const statusRoute = readWebSource('server/api/bff/auth/registration-continuation-status.get.ts')
  assert.match(plugin, /searchParams\.get\('codeSent'\) === '1'/)
  assert.match(plugin, /\/auth\/registration-continuation\/status/)
  assert.match(plugin, /return \{ valid: registrationStatus\.valid \}/)
  assert.match(statusRoute, /return await callAuthServer/)
  assert.doesNotMatch(statusRoute, /type:|email:|continuation_state/)
})
