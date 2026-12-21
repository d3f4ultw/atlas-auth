import { isAdminUuid } from '../../utils/admin-id'

export { isAdminUuid }

// Reject unexpected keys at every depth so newly added Rust fields cannot silently become public
type Check = (value: unknown) => boolean
const exact = (fields: Record<string, Check>): Check => (value) =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).length === Object.keys(fields).length
  && Object.entries(fields).every(([key, check]) =>
    Object.hasOwn(value, key) && check((value as Record<string, unknown>)[key]))

const choice = (...allowed: string[]): Check => value =>
  typeof value === 'string' && allowed.includes(value)
const nullable = (check: Check): Check => value => value === null || check(value)
const list = (check: Check, max: number): Check => value =>
  Array.isArray(value) && value.length <= max && value.every(check)
const integer = (min: number, max = Number.MAX_SAFE_INTEGER): Check => value =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max
const bool: Check = value => typeof value === 'boolean'
const text: Check = value => typeof value === 'string'
const timestamp: Check = value => typeof value === 'string'
  && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(value)
  && Number.isFinite(Date.parse(value))
  // Date.parse normalizes invalid calendar dates and midnight overflow
  && new Date(value).toISOString().slice(0, 19) === value.slice(0, 19)
const operationTimestamp: Check = value => typeof value === 'string'
  && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(value)
  && Number.isFinite(Date.parse(value))
  && new Date(value).toISOString().slice(0, 19) === value.slice(0, 19)
const assigned = choice('user', 'admin', 'support')
const snapshot = nullable(choice('user', 'admin', 'support', 'owner'))
const status = choice('active', 'pending_verification', 'disabled', 'locked', 'suspended')
const operations = list(choice(
  'change_role', 'suspend_account', 'disable_account', 'reactivate_account', 'revoke_session',
  'send_password_recovery_email', 'resend_email_verification',
), 7)
const account = {
  user_id: isAdminUuid, email: text, assigned_role: assigned, status, email_verified: bool,
}
const identity = nullable(exact({ display_name: nullable(text), email: text }))
const offset = integer(0, 100000)
const smallPage = { limit: integer(1, 50), offset, has_more: bool }

export const adminReadChecks = {
  context: exact({
    actor_user_id: isAdminUuid, assigned_role: assigned, effective_role: choice('owner', 'admin', 'support'),
    account_eligible: value => value === true,
    session_assurance: choice('local_password_totp_current_epoch'),
    capabilities: list(choice(
      'access_administrative_panel', 'list_users', 'view_account_details',
      'send_password_recovery_email', 'resend_email_verification', 'view_third_party_sessions',
      'revoke_third_party_sessions', 'suspend_accounts', 'disable_accounts', 'reactivate_accounts',
      'assign_admin_role', 'assign_support_role', 'view_administrative_audit',
    ), 13),
    available_operations: operations,
  }),
  users: exact({ items: list(exact(account), 100), limit: integer(1, 100), offset, total: integer(0) }),
  user: exact({ ...account, available_actions: operations }),
  sessions: exact({
    ...smallPage,
    items: list(exact({
      device_category: choice('desktop', 'mobile', 'tablet', 'unknown'),
      created_at: timestamp, last_seen_at: nullable(timestamp), expires_at: timestamp,
      state: choice('active', 'revoked'),
    }), 50),
  }),
  manageableSessions: exact({
    ...smallPage,
    items: list(exact({
      management_id: isAdminUuid,
      device_category: choice('desktop', 'mobile', 'tablet', 'unknown'),
      created_at: timestamp, last_seen_at: nullable(timestamp), expires_at: timestamp,
      state: choice('active'),
    }), 50),
  }),
  audit: exact({
    ...smallPage,
    items: list(exact({
      event_id: isAdminUuid, happened_at: timestamp, actor_kind: choice('user', 'private_provisioner'),
      actor_user_id: nullable(isAdminUuid), target_user_id: isAdminUuid,
      action: choice(
        'owner_provisioned', 'role_changed', 'user_suspended', 'user_disabled', 'user_reactivated',
        'sessions_revoked', 'administrative_recovery_dispatched', 'email_verification_dispatched',
        'password_recovery_requested', 'email_verification_requested',
      ),
      outcome: choice('success', 'denied'),
      reason: choice(
        'owner_provisioning', 'role_assignment', 'status_change', 'session_revocation',
        'recovery_dispatch', 'verification_dispatch', 'unauthorized', 'invalid_target',
        'invalid_state', 'protected_owner',
      ),
      before_role: snapshot, after_role: snapshot, before_status: nullable(status),
      after_status: nullable(status), actor_effective_role_at_event: snapshot,
      actor_current_identity: identity, target_current_identity: identity,
    }), 50),
  }),
  operationLedger: exact({
    items: list(exact({
      operation_id: isAdminUuid,
      status: choice('registered', 'prepared'),
      registered_at: operationTimestamp,
      expires_at: operationTimestamp,
    }), 100),
    next_cursor: nullable(exact({
      registered_at: operationTimestamp,
      operation_id: isAdminUuid,
    })),
  }),
}
