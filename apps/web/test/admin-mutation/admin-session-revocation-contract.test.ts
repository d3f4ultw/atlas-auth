import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseAdminSessionRevocation } from '../../server/utils/admin-mutation-contract'

const targetId = '00000000-0000-4000-8000-000000000002'
const managementId = '00000000-0000-4000-8000-000000000003'
const operationId = '00000000-0000-4000-8000-000000000004'
const expiresAt = '2026-12-15T12:05:00Z'

function validBody() {
  return {
    operation_reference: { operation_id: operationId, expires_at: expiresAt, tag: 'a'.repeat(64) },
    expected_target: {
      assigned_role: 'user', status: 'active', email_verified: true, email: 'target@example.test',
    },
    confirmation: { password: 'test-password', totp_code: '123456' },
  }
}

test('session revocation binds the route target and management selector to revoke_session', () => {
  assert.deepEqual(parseAdminSessionRevocation(targetId, managementId, validBody()), {
    intent: {
      action: 'revoke_session', target_user_id: targetId,
      expected_target: validBody().expected_target,
      parameters: { management_id: managementId },
    },
    reference: validBody().operation_reference,
    credentials: validBody().confirmation,
  })
  assert.equal(parseAdminSessionRevocation(undefined, managementId, validBody()), null)
  assert.equal(parseAdminSessionRevocation(targetId, undefined, validBody()), null)
  assert.equal(parseAdminSessionRevocation(targetId, 'malformed', validBody()), null)
  assert.equal(parseAdminSessionRevocation(targetId, '00000000-0000-0000-0000-000000000000', validBody()), null)
})

test('session revocation rejects client-controlled selectors, targets, actions, and proof fields', () => {
  for (const extra of [
    { management_id: managementId }, { target_user_id: targetId }, { action: 'revoke_session' },
    { proof: { proof_id: operationId } }, { proof_id: operationId },
  ]) assert.equal(parseAdminSessionRevocation(targetId, managementId, { ...validBody(), ...extra }), null)
  assert.equal(parseAdminSessionRevocation(targetId, managementId, {
    ...validBody(), expected_target: { ...validBody().expected_target, management_id: managementId },
  }), null)
})

test('session revocation strictly validates reference and confirmation credentials', () => {
  assert.equal(parseAdminSessionRevocation(targetId, managementId, {
    ...validBody(), operation_reference: { ...validBody().operation_reference, extra: true },
  }), null)
  assert.equal(parseAdminSessionRevocation(targetId, managementId, {
    ...validBody(), confirmation: { password: 'x', totp_code: '123456', extra: true },
  }), null)
  assert.equal(parseAdminSessionRevocation(targetId, managementId, {
    ...validBody(), confirmation: { password: 'x', totp_code: '12345' },
  }), null)
})
