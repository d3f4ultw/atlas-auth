import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

const readLocale = (name: 'en' | 'es') => JSON.parse(
  readFileSync(new URL(`../../i18n/locales/${name}.json`, import.meta.url), 'utf8'),
) as { admin: { operationStatus: { dispatch: Record<string, unknown> } } }

const dispatchStates = ['pending', 'submitted', 'failed', 'dispatch_unknown', 'cancelled'] as const

test('email dispatch receipt labels exist in English and Spanish', () => {
  const english = readLocale('en').admin.operationStatus.dispatch
  const spanish = readLocale('es').admin.operationStatus.dispatch

  for (const state of dispatchStates) {
    assert.equal(typeof english[state], 'string', `English ${state} receipt label should be available`)
    assert.equal(typeof spanish[state], 'string', `Spanish ${state} receipt label should be available`)
    assert.ok(String(english[state]).trim().length > 0)
    assert.ok(String(spanish[state]).trim().length > 0)
  }

  assert.match(String(english.submitted), /inbox delivery is not confirmed/i)
  assert.match(String(spanish.submitted), /no se confirma su llegada/i)
})
