import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'
import { readWebSource } from '../logout-session-sync/helpers'
import { resolveAppLogo } from '../../utils/app-logo'

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../../../..')

test('resolveAppLogo accepts safe same-origin asset paths', () => {
  for (const value of [
    '/logo.svg',
    '/branding/logo.svg',
    '/images/product-logo.webp?version=1',
  ]) {
    assert.equal(resolveAppLogo(value), value)
  }
})

test('resolveAppLogo rejects missing, external, malformed, and unsafe values', () => {
  const invalidValues: unknown[] = [
    undefined,
    null,
    '',
    '   ',
    'https://example.test/logo.svg',
    'http://example.test/logo.svg',
    '//example.test/logo.svg',
    'javascript:alert(1)',
    'data:image/svg+xml,<svg></svg>',
    '/branding\\logo.svg',
    '/branding/logo.svg\nSet-Cookie: injected=true',
    '/branding/logo.svg#fragment',
    '/branding/../logo.svg',
    '/branding/%2e%2e/logo.svg',
    '/branding/%ZZ.svg',
    `/branding/${'a'.repeat(2048)}`,
  ]

  for (const value of invalidValues) {
    assert.equal(resolveAppLogo(value), '', `expected ${String(value)} to be rejected`)
  }
})

test('runtime configuration declares appLogo without an application-source fallback', () => {
  const config = readWebSource('nuxt.config.ts')

  assert.match(config, /public:\s*\{[\s\S]*appLogo:\s*['"]['"]/)
  assert.doesNotMatch(config, /appLogo\s*:\s*['"]\/logo\.svg['"]/)
})

test('NavSidebar and Dashboard use the same resolved runtime logo contract', () => {
  const navSidebar = readWebSource('components/NavSidebar.vue')
  const dashboard = readWebSource('pages/dashboard.vue')

  for (const source of [navSidebar, dashboard]) {
    assert.match(source, /resolveAppLogo\(runtimeConfig\.public\.appLogo\)/)
    assert.doesNotMatch(source, /src=["']\/logo\.svg["']/)
  }

  assert.match(navSidebar, /<NuxtImg v-if="appLogo" :src="appLogo" alt=""/)
  assert.match(navSidebar, /:aria-label="runtimeConfig\.public\.appName"/)
  assert.match(dashboard, /<NuxtImg v-if="appLogo" :src="appLogo" :alt="runtimeConfig\.public\.appName"/)
})

test('active and example web environments document the logo contract', () => {
  const activeEnvironment = readFileSync(resolve(repositoryRoot, '.env.web.production'), 'utf8')
  const examples = [
    readWebSource('.env.example'),
    readFileSync(resolve(repositoryRoot, '.env.web.production.example'), 'utf8'),
    readFileSync(resolve(repositoryRoot, '.env.production.example'), 'utf8'),
  ]

  assert.match(activeEnvironment, /^NUXT_PUBLIC_APP_LOGO="\/logo\.svg"$/m)
  for (const example of examples) {
    assert.match(example, /^NUXT_PUBLIC_APP_LOGO="\/logo\.svg"$/m)
  }
})
