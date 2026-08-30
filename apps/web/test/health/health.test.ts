import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readWebSource } from '../logout-session-sync/helpers'

const source = readWebSource('server/api/health.ts')

test('Web health exposes the neutral service identity without changing its payload shape', () => {
  assert.match(source, /const SERVICE_NAME\s*=\s*['"]web['"]/)
  assert.match(source, /status:\s*'ok'/)
  assert.match(source, /service:\s*SERVICE_NAME/)
  assert.doesNotMatch(source, /advanced-auth-web/)
})
