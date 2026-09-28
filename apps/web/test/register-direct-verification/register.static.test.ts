import assert from 'node:assert/strict'
import { test } from 'node:test'
import { extractFunctionBody, readWebSource } from '../logout-session-sync/helpers'

const source = readWebSource('pages/register.vue')
const submitSource = extractFunctionBody(source, 'async function onSubmit')

test('register routes every accepted request to the generic continuation page', () => {
  assert.ok(submitSource.includes("response.status === 'accepted'"))
  assert.match(submitSource, /navigateTo\('\/email-verification\/challenge\?codeSent=1'\)/)
  assert.doesNotMatch(source, /challenge_token/)
})
