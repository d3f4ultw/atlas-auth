import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readWebSource } from '../logout-session-sync/helpers'

const source = readWebSource('components/NavSidebar.vue')

test('ordinary administrative menu refreshes on focus and visibility restoration', () => {
  assert.match(source, /window\.addEventListener\('focus', refreshOrdinaryNavigationContext\)/)
  assert.match(source, /document\.addEventListener\('visibilitychange', refreshOrdinaryNavigationContext\)/)
  assert.match(source, /document\.visibilityState !== 'visible'/)
})

test('ordinary menu refresh rejects stale identity responses and clears denied access', () => {
  assert.match(source, /controller\.signal\.aborted \|\| ordinaryActor\.value !== actor/)
  assert.match(source, /\.catch\(\(\) => \{\s*if \(!controller\.signal\.aborted && ordinaryActor\.value === actor\) ordinaryNavigationContext\.value = null/)
  assert.match(source, /ordinaryNavigationContext\.value = null/)
})

test('ordinary menu refresh listeners and identity changes cancel in-flight requests', () => {
  assert.match(source, /window\.removeEventListener\('focus', refreshOrdinaryNavigationContext\)/)
  assert.match(source, /document\.removeEventListener\('visibilitychange', refreshOrdinaryNavigationContext\)/)
  assert.match(source, /ordinaryContextController\?\.abort\(\)/)
  assert.match(source, /watch\(\[ordinaryActor, \(\) => session\.value\?\.adminSessionContinuity\]/)
})
