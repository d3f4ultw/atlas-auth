import assert from 'node:assert/strict'
import { test } from 'node:test'
import { extractFunctionBody, readWebSource } from '../logout-session-sync/helpers'

const source = readWebSource('pages/register.vue')
const submitSource = extractFunctionBody(source, 'async function onSubmit')

test('register routes every successful response to the neutral login continuation', () => {
  // Given: the production register submit function is the existing frontend routing seam.
  const neutralBranch = submitSource.indexOf("response.status === 'ok'")

  // When/Then: source-level routing assertions lock the single safe browser outcome.
  assert.ok(neutralBranch >= 0)
  assert.doesNotMatch(submitSource, /requiresEmailVerification/)
  assert.doesNotMatch(submitSource, /navigateTo\('\/email-verification\/challenge\?codeSent=1'\)/)
  assert.match(submitSource, /navigateTo\('\/login\?registered=1'\)/)
  assert.doesNotMatch(source, /challenge_token/)
})
