import assert from 'node:assert/strict'
import { test } from 'node:test'
import { adminReadChecks } from '../../server/utils/admin-read-contract'

const managementId = '00000000-0000-4000-8000-000000000002'

test('manageable session DTO requires management_id and rejects hidden fields', () => {
  const payload = {
    items: [{
      management_id: managementId,
      device_category: 'desktop',
      created_at: '2026-12-14T12:00:00Z',
      last_seen_at: null,
      expires_at: '2026-12-15T12:00:00Z',
      state: 'active',
    }],
    limit: 25,
    offset: 0,
    has_more: false,
  }
  assert.equal(adminReadChecks.manageableSessions(payload), true)

  const withoutManagementId = structuredClone(payload)
  delete (withoutManagementId.items[0] as Record<string, unknown>).management_id
  const withHiddenIdentifier = structuredClone(payload)
  ;(withHiddenIdentifier.items[0] as Record<string, unknown>).session_id = managementId
  const withUiMetadata = structuredClone(payload)
  Object.assign(withUiMetadata.items[0] as object, {
    user_agent: 'synthetic user agent', ip_address: '192.0.2.1',
  })
  const revokedSession = structuredClone(payload)
  revokedSession.items[0]!.state = 'revoked'
  assert.equal(adminReadChecks.manageableSessions(withoutManagementId), false)
  assert.equal(adminReadChecks.manageableSessions(withHiddenIdentifier), false)
  assert.equal(adminReadChecks.manageableSessions(withUiMetadata), false)
  assert.equal(adminReadChecks.manageableSessions(revokedSession), false)
})
