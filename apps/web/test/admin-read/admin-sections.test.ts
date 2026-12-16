import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AdminContext } from '../../utils/admin-read'
import { canAccessAdminSection, getAdminNavigation, getAdminSection } from '../../utils/admin-sections'

const support: AdminContext = {
  actor_user_id: 'synthetic-support',
  assigned_role: 'support',
  effective_role: 'support',
  account_eligible: true,
  session_assurance: 'local_password_totp_current_epoch',
  capabilities: ['access_administrative_panel', 'list_users'],
  available_operations: [],
}

type Destination = Parameters<typeof getAdminNavigation>[0][number]
const audit: Destination = {
  path: '/admin/a01-audit',
  meta: { middleware: 'admin', adminSection: 'audit' },
  aliasOf: undefined,
  redirect: undefined,
}
const users: Destination = {
  path: '/admin/a01-users',
  meta: { middleware: ['admin', 'auth'], adminSection: 'users' },
  aliasOf: undefined,
  redirect: undefined,
}

test('navigation requires registered protected destinations and their C01 capabilities', () => {
  assert.deepEqual(getAdminNavigation([], support), [])
  assert.deepEqual(getAdminNavigation([
    { ...users, path: '/admin/:id' },
    { ...users, path: '/admin/redirect', redirect: '/admin/a01-users' },
    { ...users, path: '/dashboard', meta: { adminSection: 'users' } },
    audit,
    users,
  ], support).map(link => link.to), [users.path])

  const admin: AdminContext = {
    ...support,
    assigned_role: 'admin',
    effective_role: 'admin',
    capabilities: [...support.capabilities, 'view_administrative_audit'],
  }
  assert.deepEqual(getAdminNavigation([audit, users], admin).map(link => link.to), [users.path, audit.path])
  assert.deepEqual(getAdminNavigation([users, audit], { ...admin, capabilities: [] }), [])
})

test('section admission derives its requirement from protected route metadata', () => {
  assert.equal(getAdminSection(audit.meta), 'audit')
  assert.equal(getAdminSection({ middleware: 'auth', adminSection: 'audit' }), undefined)
  assert.equal(getAdminSection({ middleware: 'admin', adminSection: 'unknown' }), undefined)
  assert.equal(canAccessAdminSection(support, 'audit'), false)
  assert.equal(canAccessAdminSection(support, 'users'), true)
})

test('production Users and Audit entries require their respective capabilities', () => {
  const productionUsers: Destination = { ...users, path: '/admin/users' }
  const productionAudit: Destination = { ...audit, path: '/admin/audit' }
  const entry: Destination = { ...users, path: '/admin', meta: { middleware: 'admin' } }
  const routes = [entry, productionAudit, productionUsers]
  assert.deepEqual(getAdminNavigation(routes, support).map(link => link.to), ['/admin/users'])
  assert.deepEqual(getAdminNavigation(routes, { ...support, capabilities: ['access_administrative_panel'] }), [])
  const admin: AdminContext = {
    ...support,
    assigned_role: 'admin',
    effective_role: 'admin',
    capabilities: [...support.capabilities, 'view_administrative_audit'],
  }
  assert.deepEqual(getAdminNavigation(routes, admin).map(link => link.to), ['/admin/users', '/admin/audit'])
  assert.deepEqual(getAdminNavigation(routes, {
    ...admin, capabilities: ['access_administrative_panel', 'view_administrative_audit'],
  }).map(link => link.to), ['/admin/audit'])
})
