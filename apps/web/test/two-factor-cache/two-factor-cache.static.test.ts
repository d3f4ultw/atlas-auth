import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'

const WEB_ROOT = resolve(import.meta.dirname, '..', '..')

function readWebSource(relativePath: string): string {
  return readFileSync(resolve(WEB_ROOT, relativePath), 'utf8')
}

test('Two-Factor status keeps the stable SSR-payload-to-client-memory lifecycle', () => {
  const security = readWebSource('composables/useSecurity.ts')

  assert.match(security, /TWO_FACTOR_STATUS_KEY = 'security-two-factor-status'/)
  assert.match(security, /new Map<string, \{ data: TwoFactorStatus \}>\(\)/)
  assert.match(security, /if \(!import\.meta\.client\) return/)
  assert.match(security, /if \(nuxtApp\.isHydrating\)/)
  assert.match(security, /nuxtApp\.payload\.data\[key\]/)
  assert.match(security, /cacheTwoFactorStatus\(key, payloadData\)/)
  assert.match(security, /twoFactorStatusCache\.get\(key\)/)
  assert.match(security, /clearNuxtData\(TWO_FACTOR_STATUS_KEY\)/)
  assert.doesNotMatch(security, /localStorage|sessionStorage/)
})

test('Two-Factor manual refresh clears client memory before the existing async-data refresh', () => {
  const security = readWebSource('composables/useSecurity.ts')
  const forceRefresh = security.match(/async function forceRefreshStatus\(\)[\s\S]*?\n\}/)?.[0] ?? ''

  assert.match(forceRefresh, /clearTwoFactorStatus\(\)/)
  assert.match(forceRefresh, /return refreshAsyncData\(\)/)
  assert.ok(forceRefresh.indexOf('clearTwoFactorStatus()') < forceRefresh.indexOf('refreshAsyncData()'))
})
