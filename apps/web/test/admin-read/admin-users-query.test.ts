import assert from 'node:assert/strict'
import { test } from 'node:test'
import { adminUsersLocationQuery, parseAdminUsersQuery } from '../../utils/admin-users-query'

test('administrative list return parameters round-trip search and offset', () => {
  const state = parseAdminUsersQuery({ search: '  a+b@example.test ', offset: '20' })
  assert.deepEqual(state, { search: 'a+b@example.test', offset: 20 })
  assert.deepEqual(parseAdminUsersQuery(adminUsersLocationQuery(state)), state)
  assert.deepEqual(adminUsersLocationQuery(parseAdminUsersQuery({})), {})
})

test('administrative list return parameters discard invalid values independently', () => {
  assert.deepEqual(parseAdminUsersQuery({ search: ['a', 'b'], offset: '100001' }), { search: '', offset: 0 })
  assert.deepEqual(parseAdminUsersQuery({ search: 'a\0b', offset: '40' }), { search: '', offset: 40 })
  assert.deepEqual(parseAdminUsersQuery({ search: 'a'.repeat(255), offset: '-1' }), { search: '', offset: 0 })
  assert.deepEqual(parseAdminUsersQuery({ search: 'ok', offset: '100000' }), { search: 'ok', offset: 100000 })
})
