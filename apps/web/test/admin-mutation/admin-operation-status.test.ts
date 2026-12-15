import test from 'node:test'
import assert from 'node:assert/strict'
import { isAdminOperationId, parseAdminOperationStatus } from '../../shared/utils/admin-operation-status'

const id = '9f38f729-7d27-40df-9da3-ade9a3f79a21'

test('operation status accepts exact matching minimized Rust projections', () => {
  assert.equal(isAdminOperationId(id), true)
  assert.deepEqual(parseAdminOperationStatus({ operation_id: id, outcome: 'unknown' }, id), {
    operation_id: id, outcome: 'unknown',
  })
  for (const dispatch_state of ['pending', 'submitted', 'failed', 'dispatch_unknown', 'cancelled']) {
    assert.deepEqual(parseAdminOperationStatus({ operation_id: id, outcome: 'committed', dispatch_state }, id), {
      operation_id: id, outcome: 'committed', dispatch_state,
    })
  }
})

test('operation status rejects mismatched IDs, malformed outcomes, and extra fields', () => {
  assert.equal(parseAdminOperationStatus({ operation_id: id, outcome: 'unknown' }, id.toUpperCase()), null)
  assert.equal(parseAdminOperationStatus({ operation_id: id, outcome: 'unknown', dispatch_state: 'pending' }, id), null)
  assert.equal(parseAdminOperationStatus({ operation_id: id, outcome: 'committed', secret: 'x' }, id), null)
  assert.equal(parseAdminOperationStatus({ operation_id: id, outcome: 'committed', dispatch_state: 'unknown' }, id), null)
  assert.equal(isAdminOperationId('00000000-0000-0000-0000-000000000000'), false)
})
