import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readWebSource } from '../logout-session-sync/helpers'

test('web app identity remains environment-driven with a neutral fallback', () => {
  const config = readWebSource('nuxt.config.ts')

  assert.match(
    config,
    /appName:\s*process\.env\.NUXT_PUBLIC_APP_NAME\s*\|\|\s*['"]Application['"]/,
  )
  assert.doesNotMatch(config, /appName:[^\n]*AdvancedAuth/)
})

test('web-visible identity consumers read the same public runtime value', () => {
  for (const relativePath of [
    'app/app.vue',
    'layouts/default.vue',
    'layouts/authenticated.vue',
    'components/NavSidebar.vue',
  ]) {
    const source = readWebSource(relativePath)
    assert.match(
      source,
      /runtimeConfig\.public\.appName|useRuntimeConfig\(\)\.public\.appName/,
      relativePath,
    )
  }
})
