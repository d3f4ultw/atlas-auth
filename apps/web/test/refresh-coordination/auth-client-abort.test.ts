import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'

const WEB_ROOT = resolve(import.meta.dirname, '..', '..')
const source = readFileSync(resolve(WEB_ROOT, 'server/utils/auth-client.ts'), 'utf8')

test('callAuthServer accepts an AbortSignal at its server-only boundary', () => {
  assert.match(source, /signal\?: AbortSignal/)
})

test('callAuthServer forwards AbortSignal to the underlying fetch request', () => {
  assert.match(source, /fetch\(url,\s*\{[\s\S]*signal:\s*options\.signal,[\s\S]*\}\)/)
})

test('the refresh coordinator uses AbortController rather than abandoning an upstream request', () => {
  const coordinator = readFileSync(
    resolve(WEB_ROOT, 'server/utils/refresh-coordinator.ts'),
    'utf8',
  )
  assert.match(coordinator, /new AbortController\(\)/)
  assert.match(coordinator, /controller\.abort\(\)/)
  assert.doesNotMatch(coordinator, /Promise\.race\(/)
})

test('NUXT_SECRET has no empty fallback and is not configured under runtimeConfig.public', () => {
  const config = readFileSync(resolve(WEB_ROOT, 'nuxt.config.ts'), 'utf8')
  assert.match(config, /secret:\s*process\.env\.NUXT_SECRET,/)
  assert.doesNotMatch(config, /secret:\s*process\.env\.NUXT_SECRET\s*\|\|\s*''/)
  assert.doesNotMatch(config, /public:\s*\{[\s\S]*secret:/)
})
