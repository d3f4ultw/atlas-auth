import assert from 'node:assert/strict'
import { test } from 'node:test'
import { extractFunctionBody, readWebSource } from '../logout-session-sync/helpers'

const source = readWebSource('pages/register.vue')
const submitSource = extractFunctionBody(source, 'async function onSubmit')

test('register routes challenge responses to email verification before neutral responses to login', () => {
  // Given: the production register submit function is the existing frontend routing seam.
  const challengeBranch = submitSource.indexOf('response.requiresEmailVerification === true')
  const neutralBranch = submitSource.indexOf("response.status === 'ok'")

  // When/Then: source-level routing assertions lock both safe browser outcomes without a browser.
  assert.ok(challengeBranch >= 0)
  assert.ok(neutralBranch > challengeBranch)
  assert.match(submitSource, /navigateTo\('\/email-verification\/challenge\?codeSent=1'\)/)
  assert.match(submitSource, /navigateTo\('\/login\?registered=1'\)/)
  assert.doesNotMatch(source, /challenge_token/)
})
