import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AdminAssignedRole } from '../../server/utils/admin-mutation-contract'
import { createAdminRoleChangeIntent, getAdminRoleChoices } from '../../utils/admin-role-actions'

const target = {
  user_id: '00000000-0000-4000-8000-000000000123',
  assigned_role: 'user' as AdminAssignedRole,
  status: 'active' as const,
  email_verified: true,
  email: 'ordinary@example.test',
}

test('ordinary destinations exclude the current role and never include Owner', () => {
  assert.deepEqual(new Set(getAdminRoleChoices(target)), new Set(['support', 'admin']))
  assert.deepEqual(new Set(getAdminRoleChoices({ ...target, assigned_role: 'support' })), new Set(['user', 'admin']))
  assert.deepEqual(new Set(getAdminRoleChoices({ ...target, assigned_role: 'admin' })), new Set(['user', 'support']))
})

test('ineligible promotions are omitted while existing administrative roles may be demoted', () => {
  for (const restriction of [{ status: 'disabled' as const }, { email_verified: false }]) {
    assert.deepEqual(getAdminRoleChoices({ ...target, ...restriction }), [])
    for (const assigned_role of ['admin', 'support'] as const) {
      const account = { ...target, ...restriction, assigned_role }
      assert.deepEqual(getAdminRoleChoices(account), ['user'])
      const promotion = assigned_role === 'admin' ? 'support' : 'admin'
      assert.equal(createAdminRoleChangeIntent(account, promotion), null)
    }
  }
})

test('role change snapshots exact target state and binds both roles through the BFF intent', () => {
  const source = { ...target, assigned_role: 'support' as AdminAssignedRole }
  const intent = createAdminRoleChangeIntent(source, 'user')
  assert.deepEqual(intent, {
    action: 'change_role',
    target_user_id: target.user_id,
    expected_target: { assigned_role: 'support', status: 'active', email_verified: true, email: target.email },
    parameters: { previous_role: 'support', new_role: 'user' },
  })
  source.assigned_role = 'admin'
  source.email = 'changed@example.test'
  assert.equal(intent?.expected_target.assigned_role, 'support')
  assert.equal(intent?.expected_target.email, target.email)
  assert.equal(createAdminRoleChangeIntent(target, 'user'), null)
  assert.equal(createAdminRoleChangeIntent(target, 'owner' as AdminAssignedRole), null)
})
