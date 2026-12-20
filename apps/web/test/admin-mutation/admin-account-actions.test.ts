import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AdminOperationAction, AdminReads } from '../../utils/admin-read'
import { createAdminAccountStateIntent, getAdminAccountStateActions } from '../../utils/admin-account-actions'

type Account = AdminReads['user']

const account = (status: Account['status'], availableActions: Account['available_actions']): Account => ({
  user_id: '00000000-0000-4000-8000-000000000123',
  assigned_role: 'user',
  status,
  email_verified: true,
  email: 'target@example.test',
  available_actions: availableActions,
})

const operations = (...actions: AdminOperationAction[]) => actions

test('account-state controls match the three supported transitions', () => {
  const activeActions = ['suspend_account', 'disable_account'] as const
  assert.deepEqual(
    getAdminAccountStateActions(account('active', [...activeActions]), operations(...activeActions)),
    [...activeActions],
  )
  assert.deepEqual(
    getAdminAccountStateActions(account('suspended', ['reactivate_account']), operations('reactivate_account')),
    ['reactivate_account'],
  )
  assert.deepEqual(
    getAdminAccountStateActions(account('disabled', ['reactivate_account']), operations('reactivate_account')),
    ['reactivate_account'],
  )
})

test('pending and locked accounts have no state controls', () => {
  const actions = ['suspend_account', 'disable_account', 'reactivate_account'] as const
  for (const status of ['pending_verification', 'locked'] as const) {
    assert.deepEqual(
      getAdminAccountStateActions(account(status, [...actions]), operations(...actions)),
      [],
    )
  }
})

test('both actor authority and target availability must offer the transition', () => {
  const active = account('active', ['suspend_account', 'disable_account'])
  assert.deepEqual(getAdminAccountStateActions(active, operations('suspend_account')), ['suspend_account'])
  assert.deepEqual(
    getAdminAccountStateActions(account('active', ['disable_account']), operations('suspend_account')),
    [],
  )
  assert.deepEqual(
    getAdminAccountStateActions(account('suspended', ['reactivate_account']), operations('disable_account')),
    [],
  )
})

test('state intents snapshot exact target state and use empty action parameters', () => {
  const source = account('suspended', ['reactivate_account'])
  const intent = createAdminAccountStateIntent(source, 'reactivate_account', operations('reactivate_account'))
  assert.deepEqual(intent, {
    action: 'reactivate_account',
    target_user_id: source.user_id,
    expected_target: {
      assigned_role: 'user',
      status: 'suspended',
      email_verified: true,
      email: 'target@example.test',
    },
    parameters: {},
  })

  source.status = 'active'
  source.email = 'changed@example.test'
  assert.deepEqual(intent?.expected_target, {
    assigned_role: 'user',
    status: 'suspended',
    email_verified: true,
    email: 'target@example.test',
  })
  assert.equal(createAdminAccountStateIntent(source, 'reactivate_account', operations('reactivate_account')), null)
})
