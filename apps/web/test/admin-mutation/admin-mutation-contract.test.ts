import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  parseAdminConfirmationCredentials,
  parseAdminMutationError,
  parseAdminMutationIntent,
  parseAdminMutationResult,
  parseAdminOperationReference,
} from '../../server/utils/admin-mutation-contract'

const targetId = '00000000-0000-4000-8000-000000000002'
const operationId = '00000000-0000-4000-8000-000000000003'
const expiresAt = '2026-12-15T12:05:00Z'

function validIntent() {
  return {
    action: 'suspend_account',
    target_user_id: targetId,
    expected_target: {
      assigned_role: 'user',
      status: 'active',
      email_verified: true,
      email: 'target@example.test',
    },
    parameters: {},
  }
}

test('operation intent accepts the exact action-correlated preparation DTO', () => {
  assert.deepEqual(parseAdminMutationIntent(validIntent()), validIntent())
  assert.equal(parseAdminMutationIntent({ ...validIntent(), actor_user_id: targetId }), null)
  assert.equal(parseAdminMutationIntent({ ...validIntent(), target_user_id: 'invalid' }), null)
  assert.equal(parseAdminMutationIntent({
    ...validIntent(),
    expected_target: { ...validIntent().expected_target, session_id: operationId },
  }), null)
  assert.equal(parseAdminMutationIntent({
    ...validIntent(),
    parameters: { operation_id: operationId },
  }), null)
  assert.equal(parseAdminMutationIntent({ ...validIntent(), action: 'make_owner' }), null)
})

test('reference parsing permits only a valid opaque operation reference', () => {
  const reference = { operation_id: operationId, expires_at: expiresAt, tag: 'a'.repeat(64) }
  assert.deepEqual(parseAdminOperationReference(reference), reference)
  assert.deepEqual(
    parseAdminOperationReference({ ...reference, operation_id: '0000000A-0000-4000-8000-000000000003' }),
    { ...reference, operation_id: '0000000a-0000-4000-8000-000000000003' },
  )
  assert.equal(parseAdminOperationReference({ ...reference, tag: 'g'.repeat(64) }), null)
  assert.equal(parseAdminOperationReference({ ...reference, operation_id: '00000000-0000-0000-0000-000000000000' }), null)
  assert.equal(parseAdminOperationReference({ ...reference, extra: 'secret' }), null)
})

test('confirmation credentials and mutation results reject malformed or extra fields', () => {
  assert.deepEqual(parseAdminConfirmationCredentials({ password: 'synthetic-password', totp_code: '123456' }), {
    password: 'synthetic-password', totp_code: '123456',
  })
  assert.equal(parseAdminConfirmationCredentials({ password: '', totp_code: '123456' }), null)
  assert.equal(parseAdminConfirmationCredentials({ password: 'x', totp_code: '12345' }), null)
  assert.equal(parseAdminConfirmationCredentials({ password: 'x', totp_code: '123456', proof_secret: 'leak' }), null)

  const result = { operation_id: operationId, outcome: 'committed' }
  assert.deepEqual(parseAdminMutationResult(result), result)
  assert.equal(parseAdminMutationResult({ ...result, proof_secret: 'leak' }), null)
  assert.equal(parseAdminMutationResult({ operation_id: operationId, outcome: 'unknown' }), null)
  assert.equal(parseAdminMutationError(503, {
    status: 'error',
    error: { code: 'ADMIN_CONFIRMATION_UNAVAILABLE', message: 'BFF-local marker' },
  }), null)
})
