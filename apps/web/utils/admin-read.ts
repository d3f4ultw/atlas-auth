import { getResponseHeader, setResponseHeader, splitCookiesString } from 'h3'
import { synchronizeRequestCookies } from './admin-cookie-propagation'

type AssignedRole = 'user' | 'support' | 'admin'
type Role = AssignedRole | 'owner'
type Status = 'active' | 'pending_verification' | 'disabled' | 'locked' | 'suspended'
export type AdminOperationAction = 'change_role' | 'suspend_account' | 'disable_account' | 'reactivate_account'
  | 'revoke_session' | 'send_password_recovery_email' | 'resend_email_verification'
type Operation = AdminOperationAction
type Capability = 'access_administrative_panel' | 'list_users' | 'view_account_details'
  | 'send_password_recovery_email' | 'resend_email_verification' | 'view_third_party_sessions'
  | 'revoke_third_party_sessions' | 'suspend_accounts' | 'disable_accounts' | 'reactivate_accounts'
  | 'assign_admin_role' | 'assign_support_role' | 'view_administrative_audit'

export interface AdminContext {
  actor_user_id: string
  assigned_role: AssignedRole
  effective_role: Exclude<Role, 'user'>
  account_eligible: true
  session_assurance: 'local_password_totp_current_epoch'
  capabilities: Capability[]
  available_operations: Operation[]
}

export interface AdminAccount {
  user_id: string
  email: string
  assigned_role: AssignedRole
  status: Status
  email_verified: boolean
}

interface SessionView {
  device_category: 'desktop' | 'mobile' | 'tablet' | 'unknown'
  created_at: string
  last_seen_at: string | null
  expires_at: string
  state: 'active' | 'revoked'
}

interface ManageableSessionView {
  management_id: string
  device_category: 'desktop' | 'mobile' | 'tablet' | 'unknown'
  created_at: string
  last_seen_at: string | null
  expires_at: string
  state: 'active'
}

type Identity = { display_name: string | null, email: string } | null
interface AuditView {
  event_id: string
  happened_at: string
  actor_kind: 'user' | 'private_provisioner'
  actor_user_id: string | null
  target_user_id: string
  action: 'owner_provisioned' | 'role_changed' | 'user_suspended' | 'user_disabled'
    | 'user_reactivated' | 'sessions_revoked' | 'administrative_recovery_dispatched'
    | 'email_verification_dispatched' | 'password_recovery_requested' | 'email_verification_requested'
  outcome: 'success' | 'denied'
  reason: 'owner_provisioning' | 'role_assignment' | 'status_change' | 'session_revocation'
    | 'recovery_dispatch' | 'verification_dispatch' | 'unauthorized' | 'invalid_target'
    | 'invalid_state' | 'protected_owner'
  before_role: Role | null
  after_role: Role | null
  before_status: Status | null
  after_status: Status | null
  actor_effective_role_at_event: Role | null
  actor_current_identity: Identity
  target_current_identity: Identity
}

export interface PageQuery { limit?: number, offset?: number }
type Page<T> = { items: T[], limit: number, offset: number }
export interface AdminReads {
  context: AdminContext
  users: Page<AdminAccount> & { total: number }
  user: AdminAccount & { available_actions: Operation[] }
  sessions: Page<SessionView> & { has_more: boolean }
  manageableSessions: Page<ManageableSessionView> & { has_more: boolean }
  audit: Page<AuditView> & { has_more: boolean }
}

export function createAdminReader() {
  const request = useRequestFetch()
  const event = useRequestEvent()
  return function read<K extends keyof AdminReads>(
    kind: K, id: string, query: PageQuery, signal: AbortSignal,
  ) {
    const target = kind === 'user' || kind === 'sessions' || kind === 'manageableSessions'
    if (target && (id === '00000000-0000-0000-0000-000000000000'
      || !/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(id))) {
      throw createError({ statusCode: 400 })
    }
    const path = target ? 'users/' + id + (kind === 'sessions' ? '/sessions'
      : kind === 'manageableSessions' ? '/manageable-sessions' : '') : kind
    return request<AdminReads[K]>('/api/bff/admin/' + path, {
      query, signal, retry: 0, cache: 'no-store',
      onResponse({ response }) {
        if (!event || signal.aborted) return
        // Subsequent SSR reads (including the authenticated shell) need the rotated session
        const jar = new Map<string, string>()
        for (const pair of event.node.req.headers.cookie?.split(/;\s*/) ?? []) {
          jar.set(pair.split('=', 1)[0]!, pair)
        }
        const updates = new Map<string, string>()
        for (const cookie of response.headers.getSetCookie().flatMap(value => splitCookiesString(value))) {
          const pair = cookie.split(';', 1)[0]!
          const name = pair.split('=', 1)[0]!
          const session = /^(?:__Secure-)?next-auth\.session-token(?:\.\d+)?$/.test(name)
          const auxiliary = /^(?:(?:__Host-)?next-auth\.csrf-token|(?:__Secure-)?next-auth\.callback-url)$/.test(name)
          const logout = pair === name + '=' && /^(?:__Secure-)?next-auth\.(?:pkce\.code_verifier|state|nonce)$/.test(name)
          if (!session && !auxiliary && !logout) continue
          updates.set(name, cookie)
          if (pair === name + '=') jar.delete(name)
          else jar.set(name, pair)
        }
        if (!updates.size) return
        // Sidebase may have staged a pre-rotation session during SSR bootstrap
        const existing = getResponseHeader(event, 'set-cookie')
        const retained = splitCookiesString(existing == null ? [] : [existing].flat().map(String))
          .filter(cookie => !updates.has(cookie.split('=', 1)[0]!))
        setResponseHeader(event, 'set-cookie', [...retained, ...updates.values()])
        synchronizeRequestCookies(event, [...jar.values()].join('; '))
      },
    }) as Promise<AdminReads[K]>
  }
}
