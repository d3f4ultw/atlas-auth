import test from 'node:test'
import assert from 'node:assert/strict'
import { isAdminOperationId, parseAdminOperationStatus, parseVersionedAdminOperationStatus } from '../../shared/utils/admin-operation-status'
import { parseAdminOperationLedgerPage, parseAdminRegisteredOperationReference } from '../../shared/utils/admin-operation-ledger'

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

test('versioned operation status accepts only the exact lifecycle union with committed-only dispatch state', () => {
  for (const outcome of ['pending', 'not_executed', 'unknown'] as const) {
    assert.deepEqual(parseVersionedAdminOperationStatus({ operation_id: id, outcome }, id), { operation_id: id, outcome })
  }
  assert.deepEqual(parseVersionedAdminOperationStatus({ operation_id: id, outcome: 'committed', dispatch_state: 'pending' }, id), {
    operation_id: id, outcome: 'committed', dispatch_state: 'pending',
  })
  assert.equal(parseVersionedAdminOperationStatus({ operation_id: id, outcome: 'pending', dispatch_state: 'pending' }, id), null)
  assert.equal(parseVersionedAdminOperationStatus({ operation_id: id, outcome: 'committed', extra: true }, id), null)
  assert.equal(parseVersionedAdminOperationStatus({ operation_id: '00000000-0000-4000-8000-000000000001', outcome: 'pending' }, id), null)
  assert.equal(parseAdminOperationStatus({ operation_id: id, outcome: 'pending' }, id), null)
})

test('registered references and owned ledger pages reject extra, malformed, and mismatched fields', () => {
  const reference = { version: 2, operation_id: id, expires_at: '2026-12-17T12:05:00Z', tag: 'a'.repeat(64) }
  assert.deepEqual(parseAdminRegisteredOperationReference(reference), reference)
  assert.equal(parseAdminRegisteredOperationReference({ ...reference, extra: true }), null)
  assert.equal(parseAdminRegisteredOperationReference({ ...reference, version: 1 }), null)
  assert.equal(parseAdminRegisteredOperationReference({ ...reference, operation_id: id.toUpperCase() }), null)

  const page = {
    items: [{ operation_id: id, status: 'registered', registered_at: '2026-12-17T12:00:00Z', expires_at: reference.expires_at }],
    next_cursor: { registered_at: '2026-12-17T12:00:00Z', operation_id: id },
  }
  assert.deepEqual(parseAdminOperationLedgerPage(page), page)
  assert.equal(parseAdminOperationLedgerPage({ ...page, unknown: true }), null)
  assert.equal(parseAdminOperationLedgerPage({ ...page, items: [{ ...page.items[0], operation_id: 'bad' }] }), null)
  assert.equal(parseAdminOperationLedgerPage({ ...page, next_cursor: { ...page.next_cursor, extra: 1 } }), null)
  assert.equal(parseAdminOperationLedgerPage({ items: [], next_cursor: undefined }), null)
})
