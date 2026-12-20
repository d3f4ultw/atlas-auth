import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AdminOperationAction, AdminReads } from '../../utils/admin-read'
import { createAdminEmailIntent, getAdminEmailActions } from '../../utils/admin-email-actions'

type Account = AdminReads['user']

const account = (emailVerified: boolean, availableActions: Account['available_actions']): Account => ({
  user_id: '00000000-0000-4000-8000-000000000123',
  assigned_role: 'user',
  status: 'active',
  email_verified: emailVerified,
  email: 'target@example.test',
  available_actions: availableActions,
})

const operations = (...actions: AdminOperationAction[]) => actions

test('email controls require both actor authority and target-offered actions', () => {
  const actions = ['send_password_recovery_email', 'resend_email_verification'] as const
  assert.deepEqual(getAdminEmailActions(account(false, [...actions]), operations(...actions)), [...actions])
  assert.deepEqual(
    getAdminEmailActions(account(false, [...actions]), operations('send_password_recovery_email')),
    ['send_password_recovery_email'],
  )
  assert.deepEqual(
    getAdminEmailActions(account(false, ['resend_email_verification']), operations('send_password_recovery_email')),
    [],
  )
})

test('verification resend is omitted for an already verified address', () => {
  assert.deepEqual(
    getAdminEmailActions(account(true, ['send_password_recovery_email', 'resend_email_verification']),
      operations('send_password_recovery_email', 'resend_email_verification')),
    ['send_password_recovery_email'],
  )
})

test('email intents bind an exact target snapshot and use empty parameters', () => {
  const source = account(false, ['send_password_recovery_email', 'resend_email_verification'])
  const intent = createAdminEmailIntent(source, 'resend_email_verification', operations('resend_email_verification'))
  assert.deepEqual(intent, {
    action: 'resend_email_verification',
    target_user_id: source.user_id,
    expected_target: {
      assigned_role: 'user',
      status: 'active',
      email_verified: false,
      email: 'target@example.test',
    },
    parameters: {},
  })

  source.email = 'changed@example.test'
  source.email_verified = true
  assert.equal(intent?.expected_target.email, 'target@example.test')
  assert.equal(intent?.expected_target.email_verified, false)
  assert.equal(createAdminEmailIntent(source, 'resend_email_verification', operations('resend_email_verification')), null)
})
