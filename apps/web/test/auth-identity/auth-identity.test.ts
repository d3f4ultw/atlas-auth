import assert from 'node:assert/strict'
import { test } from 'node:test'
import { displayAuthIdentity, normalizeAuthUser } from '../../utils/auth-identity'
import type { AuthIdentitySource } from '../../utils/auth-identity'

test('normalizes only the safe identity projection', () => {
  const upstream = {
    id: 'user-1',
    email: 'juan@example.com',
    first_name: 'Juan',
    last_name: 'Pérez',
    name: 'Juan Pérez',
    status: 'active',
    password_hash: 'must-not-cross-boundary',
  } satisfies AuthIdentitySource & Record<string, unknown>
  const normalized = normalizeAuthUser(upstream)

  assert.deepEqual(normalized, {
    id: 'user-1',
    email: 'juan@example.com',
    firstName: 'Juan',
    lastName: 'Pérez',
    name: 'Juan Pérez',
  })
  assert.equal('status' in normalized, false)
  assert.equal('password_hash' in normalized, false)
})

test('matches AuthServer display precedence and preserves Unicode/whitespace', () => {
  assert.equal(displayAuthIdentity({ firstName: 'Juan', lastName: 'Pérez', name: 'Legacy' }), 'Juan Pérez')
  assert.equal(displayAuthIdentity({ firstName: 'Ли', lastName: null, name: 'Legacy' }), 'Ли')
  assert.equal(displayAuthIdentity({ firstName: null, lastName: 'García', name: 'Legacy' }), 'García')
  assert.equal(displayAuthIdentity({ firstName: null, lastName: null, name: 'Legacy User' }), 'Legacy User')
  assert.equal(displayAuthIdentity({ firstName: '  Juan', lastName: 'Pérez  ' }), '  Juan Pérez  ')
  assert.equal(displayAuthIdentity({}), undefined)
})
