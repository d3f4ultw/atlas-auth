import assert from 'node:assert/strict'
import { test } from 'node:test'
import { adminReadChecks, isAdminUuid } from '../../server/utils/admin-read-contract'

const actorId = '00000000-0000-4000-8000-000000000001'
const targetId = '00000000-0000-4000-8000-000000000002'
const eventId = '00000000-0000-4000-8000-000000000003'

function contextPayload() {
  return {
    actor_user_id: actorId,
    assigned_role: 'admin',
    effective_role: 'admin',
    account_eligible: true,
    session_assurance: 'local_password_totp_current_epoch',
    capabilities: ['access_administrative_panel', 'list_users', 'view_account_details'],
    available_operations: ['change_role'],
  }
}

function accountPayload(userId = targetId) {
  return {
    user_id: userId,
    email: 'target@example.test',
    assigned_role: 'user',
    status: 'active',
    email_verified: true,
  }
}

function usersPayload() {
  return { items: [accountPayload()], limit: 25, offset: 0, total: 1 }
}

function userPayload() {
  return { ...accountPayload(), available_actions: ['suspend_account'] }
}

function sessionsPayload() {
  return {
    items: [{
      device_category: 'desktop',
      created_at: '2026-12-14T12:00:00Z',
      last_seen_at: null,
      expires_at: '2026-12-15T12:00:00.000Z',
      state: 'active',
    }],
    limit: 25,
    offset: 0,
    has_more: false,
  }
}

function auditPayload() {
  return {
    items: [{
      event_id: eventId,
      happened_at: '2026-12-14T12:00:00Z',
      actor_kind: 'user',
      actor_user_id: actorId,
      target_user_id: targetId,
      action: 'role_changed',
      outcome: 'success',
      reason: 'role_assignment',
      before_role: 'user',
      after_role: 'admin',
      before_status: null,
      after_status: null,
      actor_effective_role_at_event: 'admin',
      actor_current_identity: { display_name: 'Admin User', email: 'admin@example.test' },
      target_current_identity: { display_name: null, email: 'target@example.test' },
    }],
    limit: 25,
    offset: 0,
    has_more: false,
  }
}

test('administrative UUID validation accepts canonical IDs and rejects malformed or reserved values', () => {
  assert.equal(isAdminUuid(actorId), true)
  assert.equal(isAdminUuid(actorId.toUpperCase()), true)
  for (const value of [
    null,
    7,
    '00000000-0000-0000-0000-000000000000',
    '00000000-0000-4000-8000-00000000000g',
    '00000000000040008000000000000001',
    ` ${actorId}`,
  ]) {
    assert.equal(isAdminUuid(value), false, `expected rejection for ${String(value)}`)
  }
})

test('context accepts only the allowlisted admission contract', () => {
  assert.equal(adminReadChecks.context(contextPayload()), true)

  const extraAuthorityField = { ...contextPayload(), role_source: 'database' }
  const invalidRole = { ...contextPayload(), assigned_role: 'owner' }
  const notEligible = { ...contextPayload(), account_eligible: false }
  const unknownCapability = { ...contextPayload(), capabilities: ['view_users'] }
  assert.equal(adminReadChecks.context(extraAuthorityField), false)
  assert.equal(adminReadChecks.context(invalidRole), false)
  assert.equal(adminReadChecks.context(notEligible), false)
  assert.equal(adminReadChecks.context(unknownCapability), false)
})

test('user list and detail validators enforce exact account fields and bounded paging', () => {
  assert.equal(adminReadChecks.users(usersPayload()), true)
  assert.equal(adminReadChecks.user(userPayload()), true)

  const listWithSensitiveField = usersPayload()
  ;(listWithSensitiveField.items[0] as Record<string, unknown>).session_epoch = 9
  const detailWithUnknownAction = { ...userPayload(), available_actions: ['make_owner'] }
  const oversizedPage = { ...usersPayload(), limit: 101 }
  const unsafeOffset = { ...usersPayload(), offset: Number.MAX_SAFE_INTEGER + 1 }
  assert.equal(adminReadChecks.users(listWithSensitiveField), false)
  assert.equal(adminReadChecks.user(detailWithUnknownAction), false)
  assert.equal(adminReadChecks.users(oversizedPage), false)
  assert.equal(adminReadChecks.users(unsafeOffset), false)
})

test('session validator rejects unexpected identifying data and malformed paging or timestamps', () => {
  assert.equal(adminReadChecks.sessions(sessionsPayload()), true)

  const revokedSession = sessionsPayload()
  revokedSession.items[0]!.state = 'revoked'
  assert.equal(adminReadChecks.sessions(revokedSession), true)

  const sessionWithAddress = sessionsPayload()
  const sessionWithAddressItem = sessionWithAddress.items[0] as Record<string, unknown>
  sessionWithAddressItem.ip_address = '192.0.2.4'
  const invalidTimestamp = sessionsPayload()
  const invalidTimestampItem = invalidTimestamp.items[0] as Record<string, unknown>
  invalidTimestampItem.created_at = '2026-02-30T12:00:00Z'
  const excessiveSessions = { ...sessionsPayload(), limit: 51 }
  const excessiveOffset = { ...sessionsPayload(), offset: 100001 }
  assert.equal(adminReadChecks.sessions(sessionWithAddress), false)
  assert.equal(adminReadChecks.sessions(excessiveSessions), false)
  assert.equal(adminReadChecks.sessions(excessiveOffset), false)
  assert.equal(adminReadChecks.sessions(invalidTimestamp), false)
})

test('C04 does not admit management selectors, inferred states, or estimated totals', () => {
  const page = sessionsPayload()
  const [session] = page.items
  assert.equal(adminReadChecks.sessions({ ...page, has_more: true }), true)
  assert.equal(adminReadChecks.sessions({ ...page, total: 20 }), false)
  assert.equal(adminReadChecks.sessions({ ...page, items: [{ ...session, state: 'expired' }] }), false)
  assert.equal(adminReadChecks.sessions({
    ...page,
    items: [{ ...session, management_id: '00000000-0000-4000-8000-000000000001' }],
  }), false)
})

test('audit validator rejects unallowlisted nested identity fields and unsupported events', () => {
  assert.equal(adminReadChecks.audit(auditPayload()), true)

  const auditWithSelector = auditPayload()
  const targetIdentity = auditWithSelector.items[0]!.target_current_identity as Record<string, unknown>
  targetIdentity.session_selector = 'private'
  const unsupportedAction = auditPayload()
  const unsupportedActionItem = unsupportedAction.items[0] as Record<string, unknown>
  unsupportedActionItem.action = 'impersonate_user'
  const invalidActorId = auditPayload()
  const invalidActorItem = invalidActorId.items[0] as Record<string, unknown>
  invalidActorItem.actor_user_id = '00000000-0000-0000-0000-000000000000'
  assert.equal(adminReadChecks.audit(auditWithSelector), false)
  assert.equal(adminReadChecks.audit(unsupportedAction), false)
  assert.equal(adminReadChecks.audit(invalidActorId), false)
})

test('C05 preserves null current identities and historical role snapshots on bounded pages', () => {
  const page = auditPayload()
  const event = page.items[0]!
  const history = {
    ...page,
    limit: 20,
    offset: 20,
    has_more: true,
    items: [{
      ...event,
      actor_kind: 'private_provisioner',
      actor_user_id: null,
      actor_current_identity: null,
      actor_effective_role_at_event: null,
      target_current_identity: null,
      action: 'owner_provisioned',
      reason: 'owner_provisioning',
      after_role: 'owner',
    }],
  }
  assert.equal(adminReadChecks.audit(history), true)
  assert.equal(adminReadChecks.audit({ ...history, total: 42 }), false)
  assert.equal(adminReadChecks.audit({ ...history, offset: 100001 }), false)
})
