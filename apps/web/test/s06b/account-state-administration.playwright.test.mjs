import assert from 'node:assert/strict'
import { createHash, createHmac, randomUUID } from 'node:crypto'
import { lstatSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import { Pool } from 'pg'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const webOrigin = process.env.B04_WEB_BASE_URL
const apiOrigin = process.env.B04_API_BASE_URL
const fixturePath = process.env.B04_FIXTURE_PATH
const authJsSecretPath = process.env.B04_AUTHJS_SECRET_FILE
const apiDatabaseName = process.env.B04_API_DB
const readbackUrl = process.env.B04_API_READBACK_URL
const setupUrl = process.env.B04_API_SETUP_URL
const screenshotDirectory = process.env.B04_SCREENSHOT_DIR
const cookieName = 'next-auth.session-token'
const english = JSON.parse(readFileSync(resolve(process.cwd(), 'i18n/locales/en.json'), 'utf8'))
const spanish = JSON.parse(readFileSync(resolve(process.cwd(), 'i18n/locales/es.json'), 'utf8'))
let visualRunDirectory

const actionCases = [
  {
    fixture: 'b04Suspend',
    action: 'suspend_account',
    button: 'admin-user-suspend-account',
    route: 'suspend',
    beforeStatus: 'active',
    afterStatus: 'suspended',
    consequence: 'suspend',
    auditAction: 'user_suspended',
  },
  {
    fixture: 'b04Disable',
    action: 'disable_account',
    button: 'admin-user-disable-account',
    route: 'disable',
    beforeStatus: 'active',
    afterStatus: 'disabled',
    consequence: 'disable',
    auditAction: 'user_disabled',
  },
  {
    fixture: 'b04Suspended',
    action: 'reactivate_account',
    button: 'admin-user-reactivate-account',
    route: 'reactivate',
    beforeStatus: 'suspended',
    afterStatus: 'active',
    consequence: 'reactivate',
    auditAction: 'user_reactivated',
  },
  {
    fixture: 'b04Disabled',
    action: 'reactivate_account',
    button: 'admin-user-reactivate-account',
    route: 'reactivate',
    beforeStatus: 'disabled',
    afterStatus: 'active',
    consequence: 'reactivate',
    auditAction: 'user_reactivated',
  },
]

const REFRESH_RATE_LIMIT_WINDOW_MS = 60_000
const REFRESH_RATE_LIMIT_SETTLE_MS = 1_000

let fixtures
let authJsSecret
let browser
let readback
let setup
let lastDirectRefreshAttemptAt

function assertSafe(condition, message) {
  assert.ok(condition, message)
}

function assertExactKeys(value, keys, message) {
  assertSafe(value !== null && typeof value === 'object' && !Array.isArray(value), message)
  const actual = Object.keys(value)
  assertSafe(actual.length === keys.length && keys.every(key => actual.includes(key)), message)
}

function fixture(label) {
  const value = fixtures?.[label]
  assertSafe(value !== null && typeof value === 'object' && !Array.isArray(value), `The ${label} fixture should exist`)
  for (const key of ['id', 'session', 'access', 'refresh', 'email', 'password', 'totpSecret']) {
    assertSafe(typeof value[key] === 'string' && value[key].length > 0, `The ${label} fixture should include ${key}`)
  }
  assertSafe(['user', 'admin', 'support'].includes(value.assigned_role), `The ${label} fixture should have an ordinary assigned role`)
  assertSafe(['active', 'pending_verification', 'disabled', 'locked', 'suspended'].includes(value.status), `The ${label} fixture should have a valid account status`)
  assertSafe(typeof value.email_verified === 'boolean', `The ${label} fixture should include email verification state`)
  return value
}

function staleSessions(label) {
  const entries = fixtures?.stale_sessions?.[label]
  assertSafe(Array.isArray(entries), `The ${label} fixture should include stale sessions`)
  assertSafe(entries.length === 2, `The ${label} fixture should contain expired and revoked session cases`)
  const states = entries.map(entry => entry?.state).sort()
  assertSafe(states.length === 2 && states[0] === 'expired' && states[1] === 'revoked', `The ${label} fixture should include both stale session states`)
  for (const entry of entries) {
    assertSafe(typeof entry.access === 'string' && entry.access.length > 0, `The ${label} stale session should include an access token`)
    assertSafe(typeof entry.refresh === 'string' && entry.refresh.length > 0, `The ${label} stale session should include a refresh token`)
  }
  return entries
}

function totp(secretHex, now = Date.now()) {
  const key = Buffer.from(secretHex, 'hex')
  assertSafe(key.length >= 10, 'The isolated TOTP seed should contain valid hex bytes')
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 30_000)))
  const digest = createHmac('sha1', key).update(counter).digest()
  const offset = digest[digest.length - 1] & 0x0f
  const binary = digest.readUInt32BE(offset) & 0x7fffffff
  return String(binary % 1_000_000).padStart(6, '0')
}

function expectedTarget(target) {
  return {
    assigned_role: target.assigned_role,
    status: target.status,
    email_verified: target.email_verified,
    email: target.email,
  }
}

function accountStateIntent(target, action) {
  return {
    action,
    target_user_id: target.id,
    expected_target: expectedTarget(target),
    parameters: {},
  }
}

function assertStateIntent(value, target, action, message) {
  assertExactKeys(value, ['action', 'target_user_id', 'expected_target', 'parameters'], message)
  assertSafe(value.action === action, message)
  assertSafe(value.target_user_id === target.id, message)
  assertExactKeys(value.expected_target, ['assigned_role', 'status', 'email_verified', 'email'], message)
  assertSafe(value.expected_target.assigned_role === target.assigned_role, message)
  assertSafe(value.expected_target.status === target.status, message)
  assertSafe(value.expected_target.email_verified === target.email_verified, message)
  assertSafe(value.expected_target.email === target.email, message)
  assertExactKeys(value.parameters, [], message)
}

async function attachDiagnostics(page) {
  const diagnostics = { pageErrors: 0, consoleErrors: [], hydrationWarnings: 0, requests: [], responses: [], finishedRequests: [], failedRequests: [] }
  await page.addInitScript(() => {
    const lifecycleEvents = []
    const interactionEvents = []
    Object.defineProperty(window, '__b04LifecycleEvents', { value: lifecycleEvents })
    Object.defineProperty(window, '__b04InteractionEvents', { value: interactionEvents })
    const trackedControls = [
      'admin-user-suspend-account',
      'admin-user-disable-account',
      'admin-user-reactivate-account',
      'admin-confirm-access-submit',
    ]
    const allowedActions = [
      'change_role',
      'suspend_account',
      'disable_account',
      'reactivate_account',
      'revoke_session',
      'send_password_recovery_email',
      'resend_email_verification',
    ]
    const unwrap = value => value && typeof value === 'object' && 'value' in value ? value.value : value
    const hasSetupKeys = (value, keys) => value && typeof value === 'object'
      && keys.every(key => key in value)
    const findSetup = (node, keys, visited = new Set()) => {
      if (!node || typeof node !== 'object' || visited.has(node)) return null
      visited.add(node)
      const instance = node.component
      if (instance) {
        if (hasSetupKeys(instance.setupState, keys)) return instance.setupState
        const nested = findSetup(instance.subTree, keys, visited)
        if (nested) return nested
        const activeBranch = findSetup(instance.subTree?.suspense?.activeBranch, keys, visited)
        if (activeBranch) return activeBranch
      }
      if (Array.isArray(node.children)) {
        for (const child of node.children) {
          const nested = findSetup(child, keys, visited)
          if (nested) return nested
        }
      }
      return findSetup(node.suspense?.activeBranch, keys, visited)
    }
    const readAuthorityState = () => {
      try {
        const app = document.querySelector('#__nuxt')?.__vue_app__
        const root = app?._instance
        if (!root) return {
          capture: 'vue-root-unavailable',
          vueAppPresent: Boolean(app),
          vueRootMounted: false,
        }
        const page = findSetup(root.subTree,
          ['user', 'adminContext'])
        const modal = findSetup(root.subTree,
          ['authSession', 'authStatus', 'currentIntent'])
        const user = unwrap(page?.user)
        const target = unwrap(user?.data)
        const globalAdmin = app?._context?.config?.globalProperties?.$admin
        const sharedContext = unwrap(globalAdmin?.context)
        const context = unwrap(page?.adminContext) ?? sharedContext
        const actionIntent = unwrap(page?.actionIntent)
        const administrativeActionsReady = unwrap(page?.administrativeActionsReady)
        const revalidationPending = unwrap(page?.revalidationPending)
        const authSession = unwrap(modal?.authSession)
        const modalContext = unwrap(modal?.app?.$admin?.context) ?? sharedContext
        const actorUserId = modalContext?.actor_user_id
        const sessionUserId = authSession?.user?.id
        const authStatus = unwrap(modal?.authStatus)
        const continuity = authSession?.adminSessionContinuity
        const signature = unwrap(modal?.authoritySignature)
        const reviewSignature = unwrap(modal?.authorityAtReview)
        const targetStatus = target?.status
        const targetRole = target?.assigned_role
        const actorRole = context?.effective_role
        const readPending = unwrap(user?.pending)
        const readError = unwrap(user?.error)
        const modalAction = unwrap(modal?.currentIntent)?.action
        const targetAvailable = target?.available_actions
        const offeredActions = unwrap(page?.accountStateActions)
        const operations = context?.available_operations
        const actionAllowed = (values, action) => Array.isArray(values) && values.includes(action)
        const count = testId => document.querySelectorAll(`[data-testid="${testId}"]`).length
        const visible = testId => {
          const element = document.querySelector(`[data-testid="${testId}"]`)
          if (!(element instanceof Element)) return false
          const style = window.getComputedStyle(element)
          return element.getClientRects().length > 0 && style.display !== 'none'
            && style.visibility !== 'hidden' && element.getAttribute('aria-hidden') !== 'true'
        }
        return {
          capture: page && modal ? 'vue-runtime-shape' : 'vue-runtime-shape-partial',
          vueAppPresent: true,
          vueRootMounted: true,
          detailSetupPresent: Boolean(page),
          modalSetupPresent: Boolean(modal),
          authStatus: ['authenticated', 'loading', 'unauthenticated'].includes(authStatus)
            ? authStatus
            : 'unavailable',
          continuityValid: typeof continuity === 'string' && /^[A-Za-z0-9_-]{43}$/.test(continuity),
          contextPresent: Boolean(modalContext),
          contextMatchesActor: typeof actorUserId === 'string' && typeof sessionUserId === 'string'
            ? actorUserId === sessionUserId
            : null,
          authoritySignaturePresent: typeof signature === 'string',
          authorityMatchesReview: typeof signature === 'string' && typeof reviewSignature === 'string'
            ? signature === reviewSignature
            : null,
          actionIntentPresent: Boolean(actionIntent),
          actionIntent: allowedActions.includes(actionIntent?.action) ? actionIntent.action : null,
          administrativeActionsReady: typeof administrativeActionsReady === 'boolean'
            ? administrativeActionsReady
            : null,
          revalidationPending: typeof revalidationPending === 'boolean' ? revalidationPending : null,
          canConfirmAction: typeof unwrap(page?.canConfirmAction) === 'boolean'
            ? unwrap(page.canConfirmAction)
            : null,
          targetDataPresent: Boolean(target),
          targetStatus: ['active', 'pending_verification', 'disabled', 'locked', 'suspended'].includes(targetStatus)
            ? targetStatus
            : 'unavailable',
          targetRole: ['user', 'admin', 'support'].includes(targetRole) ? targetRole : 'unavailable',
          targetReadPending: typeof readPending === 'boolean' ? readPending : null,
          targetReadError: readError === null
            ? 'none'
            : typeof readError === 'number' && readError >= 500
              ? 'server'
              : typeof readError === 'number' && readError >= 400
                ? 'client'
                : 'unavailable',
          actorContextPresent: Boolean(context),
          actorRole: ['owner', 'admin', 'support', 'user'].includes(actorRole) ? actorRole : 'unavailable',
          targetActionAvailable: {
            suspend: actionAllowed(targetAvailable, 'suspend_account'),
            disable: actionAllowed(targetAvailable, 'disable_account'),
          },
          actorOperationAvailable: {
            suspend: actionAllowed(operations, 'suspend_account'),
            disable: actionAllowed(operations, 'disable_account'),
          },
          computedActionAvailable: {
            suspend: actionAllowed(offeredActions, 'suspend_account'),
            disable: actionAllowed(offeredActions, 'disable_account'),
          },
          modalIntentPresent: Boolean(unwrap(modal?.currentIntent)),
          modalAction: allowedActions.includes(modalAction) ? modalAction : null,
          dom: {
            loadingVisible: visible('admin-user-detail-loading'),
            retryNoticeVisible: visible('admin-user-revalidation-retry-notice'),
            statusPresent: count('admin-user-detail-status') > 0,
            suspendCount: count('admin-user-suspend-account'),
            disableCount: count('admin-user-disable-account'),
            dialogVisible: visible('admin-confirm-access-dialog'),
            summaryVisible: visible('admin-confirm-access-summary'),
            passwordInputVisible: visible('admin-confirm-access-password'),
            totpInputVisible: visible('admin-confirm-access-totp'),
          },
        }
      } catch {
        return { capture: 'unavailable' }
      }
    }
    const record = (type, event, control = null) => {
      if (lifecycleEvents.length === 32) lifecycleEvents.shift()
      lifecycleEvents.push({
        type,
        elapsedMs: Math.round(performance.now()),
        hidden: document.hidden,
        trusted: event instanceof Event ? event.isTrusted : null,
        ...(control ? { control } : {}),
      })
    }
    window.addEventListener('focus', event => record('focus', event), true)
    window.addEventListener('blur', event => record('blur', event), true)
    document.addEventListener('visibilitychange', event => record('visibilitychange', event), true)
    document.addEventListener('click', event => {
      const target = event.target instanceof Element ? event.target.closest('[data-testid]') : null
      const control = target?.getAttribute('data-testid')
      if (!trackedControls.includes(control)) return
      const click = {
        control,
        elapsedMs: Math.round(performance.now()),
        hidden: document.hidden,
        trusted: event.isTrusted,
        readinessBefore: readAuthorityState(),
        readinessAfter: null,
      }
      if (interactionEvents.length === 4) interactionEvents.shift()
      interactionEvents.push(click)
      record('click', event, control)
      window.setTimeout(() => {
        click.readinessAfterElapsedMs = Math.round(performance.now())
        click.readinessAfter = readAuthorityState()
      }, 0)
    }, true)
  })
  page.on('pageerror', () => { diagnostics.pageErrors++ })
  page.on('console', message => {
    if (message.type() === 'error') {
      diagnostics.consoleErrors.push(classifyConsoleError(message))
    }
    if (['error', 'warning'].includes(message.type())
      && /hydration|hydrated|server rendered/i.test(message.text())) diagnostics.hydrationWarnings++
  })
  page.on('request', request => {
    const url = new URL(request.url())
    if (url.pathname.startsWith('/api/bff/admin/')) {
      diagnostics.requests.push({ method: request.method(), path: url.pathname, search: url.search })
    }
  })
  page.on('response', response => {
    const url = new URL(response.url())
    if (url.pathname.startsWith('/api/bff/admin/')) {
      diagnostics.responses.push({ method: response.request().method(), path: url.pathname, search: url.search, status: response.status() })
    }
  })
  page.on('requestfinished', request => {
    const url = new URL(request.url())
    if (url.pathname.startsWith('/api/bff/admin/')) {
      diagnostics.finishedRequests.push({ method: request.method(), path: url.pathname, search: url.search })
    }
  })
  page.on('requestfailed', request => {
    const url = new URL(request.url())
    if (url.pathname.startsWith('/api/bff/admin/')) {
      diagnostics.failedRequests.push({ method: request.method(), path: url.pathname, search: url.search })
    }
  })
  return diagnostics
}

async function capturePageLifecycleEvents(page) {
  try {
    return await page.evaluate(() => {
      const events = window.__b04LifecycleEvents
      const interactions = window.__b04InteractionEvents
      const allowedTypes = ['focus', 'blur', 'visibilitychange', 'click']
      const allowedControls = [
        'admin-user-suspend-account',
        'admin-user-disable-account',
        'admin-user-reactivate-account',
        'admin-confirm-access-submit',
      ]
      const safeElapsedMs = value => Number.isSafeInteger(value) && value >= 0
        ? Math.min(value, Number.MAX_SAFE_INTEGER)
        : null
      const safeReadiness = value => {
        if (!value || typeof value !== 'object') return { capture: 'unavailable' }
        const allowedStatuses = ['active', 'pending_verification', 'disabled', 'locked', 'suspended']
        const allowedRoles = ['user', 'admin', 'support', 'owner']
        const allowedAuthStatuses = ['authenticated', 'loading', 'unauthenticated', 'unavailable']
        const allowedActions = [
          'change_role', 'suspend_account', 'disable_account', 'reactivate_account',
          'revoke_session', 'send_password_recovery_email', 'resend_email_verification',
        ]
        const safeActionFlags = flags => flags && typeof flags === 'object'
          ? {
              suspend: typeof flags.suspend === 'boolean' ? flags.suspend : null,
              disable: typeof flags.disable === 'boolean' ? flags.disable : null,
            }
          : null
        return {
          capture: ['vue-root-unavailable', 'vue-runtime-shape', 'vue-runtime-shape-partial', 'unavailable']
            .includes(value.capture) ? value.capture : 'unavailable',
          vueAppPresent: typeof value.vueAppPresent === 'boolean' ? value.vueAppPresent : null,
          vueRootMounted: typeof value.vueRootMounted === 'boolean' ? value.vueRootMounted : null,
          detailSetupPresent: typeof value.detailSetupPresent === 'boolean' ? value.detailSetupPresent : null,
          modalSetupPresent: typeof value.modalSetupPresent === 'boolean' ? value.modalSetupPresent : null,
          authStatus: allowedAuthStatuses.includes(value.authStatus) ? value.authStatus : 'unavailable',
          continuityValid: typeof value.continuityValid === 'boolean' ? value.continuityValid : null,
          contextPresent: typeof value.contextPresent === 'boolean' ? value.contextPresent : null,
          contextMatchesActor: typeof value.contextMatchesActor === 'boolean' ? value.contextMatchesActor : null,
          authoritySignaturePresent: typeof value.authoritySignaturePresent === 'boolean'
            ? value.authoritySignaturePresent : null,
          authorityMatchesReview: typeof value.authorityMatchesReview === 'boolean'
            ? value.authorityMatchesReview : null,
          actionIntentPresent: typeof value.actionIntentPresent === 'boolean' ? value.actionIntentPresent : null,
          actionIntent: allowedActions.includes(value.actionIntent) ? value.actionIntent : null,
          administrativeActionsReady: typeof value.administrativeActionsReady === 'boolean'
            ? value.administrativeActionsReady
            : null,
          revalidationPending: typeof value.revalidationPending === 'boolean'
            ? value.revalidationPending
            : null,
          canConfirmAction: typeof value.canConfirmAction === 'boolean' ? value.canConfirmAction : null,
          targetDataPresent: typeof value.targetDataPresent === 'boolean' ? value.targetDataPresent : null,
          targetStatus: allowedStatuses.includes(value.targetStatus) ? value.targetStatus : 'unavailable',
          targetRole: ['user', 'admin', 'support'].includes(value.targetRole) ? value.targetRole : 'unavailable',
          targetReadPending: typeof value.targetReadPending === 'boolean' ? value.targetReadPending : null,
          targetReadError: ['none', 'client', 'server', 'unavailable'].includes(value.targetReadError)
            ? value.targetReadError : 'unavailable',
          actorContextPresent: typeof value.actorContextPresent === 'boolean' ? value.actorContextPresent : null,
          actorRole: allowedRoles.includes(value.actorRole) ? value.actorRole : 'unavailable',
          targetActionAvailable: safeActionFlags(value.targetActionAvailable),
          actorOperationAvailable: safeActionFlags(value.actorOperationAvailable),
          computedActionAvailable: safeActionFlags(value.computedActionAvailable),
          modalIntentPresent: typeof value.modalIntentPresent === 'boolean' ? value.modalIntentPresent : null,
          modalAction: allowedActions.includes(value.modalAction) ? value.modalAction : null,
          dom: value.dom && typeof value.dom === 'object'
            ? {
                loadingVisible: typeof value.dom.loadingVisible === 'boolean' ? value.dom.loadingVisible : null,
                retryNoticeVisible: typeof value.dom.retryNoticeVisible === 'boolean'
                  ? value.dom.retryNoticeVisible
                  : null,
                statusPresent: typeof value.dom.statusPresent === 'boolean' ? value.dom.statusPresent : null,
                suspendCount: Number.isSafeInteger(value.dom.suspendCount) && value.dom.suspendCount >= 0
                  ? Math.min(value.dom.suspendCount, 100) : null,
                disableCount: Number.isSafeInteger(value.dom.disableCount) && value.dom.disableCount >= 0
                  ? Math.min(value.dom.disableCount, 100) : null,
                dialogVisible: typeof value.dom.dialogVisible === 'boolean' ? value.dom.dialogVisible : null,
                summaryVisible: typeof value.dom.summaryVisible === 'boolean' ? value.dom.summaryVisible : null,
                passwordInputVisible: typeof value.dom.passwordInputVisible === 'boolean'
                  ? value.dom.passwordInputVisible : null,
                totpInputVisible: typeof value.dom.totpInputVisible === 'boolean'
                  ? value.dom.totpInputVisible : null,
              }
            : null,
        }
      }
      return {
        capturedAtElapsedMs: Math.round(performance.now()),
        recentEvents: Array.isArray(events)
          ? events.slice(-8).map(event => ({
              type: allowedTypes.includes(event?.type) ? event.type : 'unavailable',
              elapsedMs: safeElapsedMs(event?.elapsedMs),
              hidden: typeof event?.hidden === 'boolean' ? event.hidden : null,
              trusted: typeof event?.trusted === 'boolean' ? event.trusted : null,
              control: allowedControls.includes(event?.control) ? event.control : null,
            }))
          : null,
        recentInteractions: Array.isArray(interactions)
          ? interactions.slice(-4).map(event => ({
              control: allowedControls.includes(event?.control) ? event.control : 'unavailable',
              elapsedMs: safeElapsedMs(event?.elapsedMs),
              postClickElapsedMs: safeElapsedMs(event?.readinessAfterElapsedMs),
              hidden: typeof event?.hidden === 'boolean' ? event.hidden : null,
              trusted: typeof event?.trusted === 'boolean' ? event.trusted : null,
              readinessBefore: safeReadiness(event?.readinessBefore),
              readinessAfter: safeReadiness(event?.readinessAfter),
            }))
          : null,
      }
    })
  } catch {
    return { capture: 'unavailable' }
  }
}

function assertClean(diagnostics, label, expectedConflictResponse = null, expectedAbortedRequest = null) {
  assertSafe(diagnostics.pageErrors === 0, `${label} should not throw in the browser`)
  const correlatedResponses = expectedConflictResponse
    ? diagnostics.responses.filter(response => response.method === 'POST'
      && response.path === expectedConflictResponse.path && response.search === expectedConflictResponse.search
      && response.status === 409)
    : []
  const correlatedConsoleErrors = expectedConflictResponse && correlatedResponses.length === 1
    ? diagnostics.consoleErrors.filter(error => error.kind === 'browser-resource-http-409'
      && error.location?.origin === expectedConflictResponse.origin
      && error.location.path === expectedConflictResponse.path
      && error.location.search === expectedConflictResponse.search)
    : []
  const allowedConflictConsoleError = diagnostics.consoleErrors.length === 1 && correlatedConsoleErrors.length === 1
    ? correlatedConsoleErrors[0]
    : null
  const correlatedAbortFailedRequests = expectedAbortedRequest
    ? diagnostics.failedRequests.filter(request => request.method === 'POST'
      && request.path === expectedAbortedRequest.path && request.search === expectedAbortedRequest.search)
    : []
  const correlatedAbortResponses = expectedAbortedRequest
    ? diagnostics.responses.filter(response => response.method === 'POST'
      && response.path === expectedAbortedRequest.path && response.search === expectedAbortedRequest.search)
    : []
  const correlatedAbortConsoleErrors = expectedAbortedRequest
    ? diagnostics.consoleErrors.filter(error => error.kind === 'browser-resource-load'
      && error.location?.origin === expectedAbortedRequest.origin
      && error.location.path === expectedAbortedRequest.path
      && error.location.search === expectedAbortedRequest.search)
    : []
  const allowedAbortConsoleError = expectedAbortedRequest
    && diagnostics.consoleErrors.length === 1
    && diagnostics.failedRequests.length === 1
    && correlatedAbortFailedRequests.length === 1
    && correlatedAbortResponses.length === 0
    && correlatedAbortConsoleErrors.length === 1
    ? correlatedAbortConsoleErrors[0]
    : null
  const allowedConsoleErrors = [allowedConflictConsoleError, allowedAbortConsoleError].filter(Boolean)
  const unexpectedConsoleErrors = diagnostics.consoleErrors.filter(error => !allowedConsoleErrors.includes(error))
  const unexpectedFailedRequests = diagnostics.failedRequests.filter(request => !(expectedAbortedRequest
    && request.method === 'POST' && request.path === expectedAbortedRequest.path
    && request.search === expectedAbortedRequest.search))
  const categories = diagnostics.consoleErrors.map(error => error.kind).join(',') || 'none'
  assertSafe(unexpectedConsoleErrors.length === 0, `${label} should not emit unexpected console errors (${categories})`)
  const abortDiagnosticCounts = expectedAbortedRequest
    ? `, abortConsoleMatches=${correlatedAbortConsoleErrors.length}, failedRequestMatches=${correlatedAbortFailedRequests.length}, effectResponses=${correlatedAbortResponses.length}`
    : ''
  assertSafe(diagnostics.consoleErrors.length === allowedConsoleErrors.length,
    `${label} may emit only exactly correlated expected resource errors (${categories}${abortDiagnosticCounts})`)
  assertSafe(unexpectedFailedRequests.length === 0
    && (diagnostics.failedRequests.length === 0 || allowedAbortConsoleError !== null),
  `${label} should have no unexpected failed requests (failures=${diagnostics.failedRequests.length}${abortDiagnosticCounts})`)
  assertSafe(diagnostics.hydrationWarnings === 0, `${label} should not emit hydration warnings`)
}

function classifyConsoleError(message) {
  const text = message.text()
  let kind = 'other-console-error'
  if (/failed to load resource/i.test(text) && /\b409\b/.test(text)) kind = 'browser-resource-http-409'
  else if (/failed to load resource/i.test(text) && /\b\d{3}\b/.test(text)) kind = 'browser-resource-http-status'
  else if (/failed to load resource/i.test(text)) kind = 'browser-resource-load'
  else if (/uncaught|unhandled/i.test(text)) kind = 'javascript-unhandled'
  else if (/net::ERR|failed to fetch|network error/i.test(text)) kind = 'network-failure'
  else if (/hydration|hydrated|server rendered/i.test(text)) kind = 'hydration-console-error'
  let location
  try {
    const source = new URL(message.location().url)
    location = { origin: source.origin, path: source.pathname, search: source.search }
  } catch {
    return { kind, location: null }
  }
  return { kind, location }
}

function assertLoopbackOrigin(origin, label) {
  let parsed
  try {
    parsed = new URL(origin)
  } catch {
    assertSafe(false, `${label} should be a valid URL`)
    return
  }
  assertSafe(parsed.protocol === 'http:' && parsed.hostname === '127.0.0.1' && parsed.port.length > 0, `${label} should use an explicit loopback port`)
}

function assertLoopbackDatabaseUrl(connectionString, label) {
  let parsed
  try {
    parsed = new URL(connectionString)
  } catch {
    assertSafe(false, `${label} should be a valid PostgreSQL URL`)
    return
  }
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase()
  assertSafe(['postgres:', 'postgresql:'].includes(parsed.protocol), `${label} should use PostgreSQL`)
  assertSafe(hostname === 'localhost' || hostname === '::1' || hostname.startsWith('127.'), `${label} should use a loopback host`)
}

function assertLoopbackServerAddress(address, label) {
  const [host, mask, ...extra] = typeof address === 'string' ? address.split('/') : []
  const ipv4Parts = host?.split('.').map(Number)
  const ipv4Loopback = ipv4Parts?.length === 4
    && ipv4Parts.every(part => Number.isInteger(part) && part >= 0 && part <= 255)
    && ipv4Parts[0] === 127 && (mask === undefined || mask === '32')
  const ipv6Loopback = (host === '::1' || host === '0:0:0:0:0:0:0:1')
    && (mask === undefined || mask === '128')
  assertSafe(extra.length === 0 && (ipv4Loopback || ipv6Loopback), `${label} should resolve to a loopback PostgreSQL server`)
}

function initializeVisualEvidenceDirectory() {
  assertSafe(typeof screenshotDirectory === 'string' && screenshotDirectory.length > 0,
    'B04_SCREENSHOT_DIR should point to the private screenshot directory')
  const parent = resolve(screenshotDirectory)
  assertSafe(parent.startsWith('/tmp/aa-b04.'), 'The screenshot directory should be inside the private B04 run directory')
  const parentInfo = lstatSync(parent)
  assertSafe(parentInfo.isDirectory() && (parentInfo.mode & 0o077) === 0,
    'The screenshot directory should be a private directory without group or other permissions')
  visualRunDirectory = resolve(parent, `visual-${randomUUID()}`)
  mkdirSync(visualRunDirectory, { mode: 0o700 })
  const runInfo = lstatSync(visualRunDirectory)
  assertSafe(runInfo.isDirectory() && (runInfo.mode & 0o077) === 0,
    'The B04 visual evidence directory should be private')
}

async function redactVisualIdentifiers(page, targetEmail) {
  const originalText = await page.locator('body').innerText()
  assertSafe(originalText.includes(targetEmail), 'The synthetic target email should appear before screenshot redaction')
  await page.evaluate(() => {
    const emailPattern = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi
    const uuidPattern = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
    const nodes = []
    while (walker.nextNode()) nodes.push(walker.currentNode)
    for (const node of nodes) {
      node.nodeValue = node.nodeValue?.replace(emailPattern, '[email redacted]')
        .replace(uuidPattern, 'synthetic-account-id') ?? ''
    }
    for (const element of document.body.querySelectorAll('*')) {
      for (const name of element.getAttributeNames()) {
        const value = element.getAttribute(name)
        if (!value) continue
        element.setAttribute(name, value.replace(emailPattern, '[email redacted]')
          .replace(uuidPattern, 'synthetic-account-id'))
      }
      if (element instanceof HTMLInputElement || element instanceof HTMLTextAreaElement) element.value = ''
    }
  })
  const visibleText = await page.locator('body').innerText()
  assertSafe(visibleText.includes('[email redacted]'), 'The screenshot should display the email redaction marker')
  assertSafe(!/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i.test(visibleText),
    'The screenshot page should not expose an email address')
  assertSafe(!/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i.test(visibleText),
    'The screenshot page should not expose an account identifier')
}

async function focusActionWithKeyboard(page, testId) {
  const target = page.getByTestId(testId)
  for (let index = 0; index < 120; index++) {
    if (await target.evaluate(element => element.matches(':focus-visible'))) return
    await page.keyboard.press('Tab')
  }
  assertSafe(false, `Keyboard navigation should focus the ${testId} action`)
}

async function saveVisualEvidence(page, name) {
  const filePath = resolve(visualRunDirectory, name)
  assertSafe(filePath.startsWith(`${visualRunDirectory}/`), 'The screenshot should remain inside the private evidence directory')
  const screenshot = await page.screenshot({ fullPage: true, animations: 'disabled' })
  writeFileSync(filePath, screenshot, { flag: 'wx', mode: 0o600 })
  const fileInfo = lstatSync(filePath)
  assertSafe(fileInfo.isFile() && (fileInfo.mode & 0o077) === 0 && fileInfo.size > 0,
    'The screenshot should be a private, nonempty PNG')
}

async function makeContext(label, options = {}) {
  const actor = fixture(label)
  const locale = options.locale ?? 'en'
  const viewport = options.viewport ?? { width: 1440, height: 960 }
  assertSafe(locale === 'en' || locale === 'es', 'The browser context should use a supported locale')
  const token = await encode({
    secret: authJsSecret,
    token: {
      user: { id: actor.id, email: actor.email },
      tokens: { accessToken: actor.access, refreshToken: actor.refresh },
    },
    maxAge: 3600,
  })
  const context = await browser.newContext({ viewport, reducedMotion: 'reduce' })
  await context.addCookies([ {
    name: cookieName,
    value: token,
    url: webOrigin,
    httpOnly: true,
    sameSite: 'Lax',
  }, {
    name: 'i18n_locale',
    value: locale,
    url: webOrigin,
    sameSite: 'Lax',
  } ])
  return context
}

async function readSavedLocale(context) {
  const response = await context.request.get(`${webOrigin}/api/bff/preferences`, { timeout: 20_000 })
  assertSafe(response.status() === 200, `The Owner preferences read should succeed (HTTP ${response.status()})`)
  const body = await response.json()
  const locale = body?.preferences?.locale
  assertSafe(locale === 'en' || locale === 'es', 'The Owner preferences should contain a supported saved locale')
  return locale
}

async function setSavedLocale(context, locale) {
  assertSafe(locale === 'en' || locale === 'es', 'The test should set only a supported saved locale')
  const response = await context.request.patch(`${webOrigin}/api/bff/preferences`, {
    data: { locale },
    headers: { origin: webOrigin },
    timeout: 20_000,
  })
  assertSafe(response.status() === 200, `The Owner preferences update should succeed (HTTP ${response.status()})`)
  const body = await response.json()
  assertSafe(body?.preferences?.locale === locale, 'The preferences endpoint should return the saved locale')
}

async function waitForAdminAuthorityAndTarget(page, expectedActionButton = null) {
  const allowedActionButtons = [
    'admin-user-suspend-account',
    'admin-user-disable-account',
    'admin-user-reactivate-account',
  ]
  assertSafe(expectedActionButton === null || allowedActionButtons.includes(expectedActionButton),
    'The expected account action should use an allowlisted control')
  try {
    await page.waitForFunction(({ actionButton }) => {
      const visible = element => {
        if (!(element instanceof Element)) return false
        const style = window.getComputedStyle(element)
        return element.getClientRects().length > 0 && style.display !== 'none'
          && style.visibility !== 'hidden' && element.getAttribute('aria-hidden') !== 'true'
      }
      const refresh = document.querySelector('[data-testid="admin-user-detail-refresh"]')
      const status = document.querySelector('[data-testid="admin-user-detail-status"]')
      const loading = document.querySelector('[data-testid="admin-user-detail-loading"]')
      const error = document.querySelector('[data-testid="admin-user-detail-error"]')
      const unavailable = document.querySelector('[data-testid="admin-user-detail-unavailable"]')
      const action = actionButton
        ? document.querySelector(`[data-testid="${actionButton}"]`)
        : null
      return refresh instanceof HTMLButtonElement && !refresh.disabled
        && visible(status) && !visible(loading) && !visible(error) && !visible(unavailable)
        && (!actionButton || (action instanceof HTMLButtonElement && visible(action) && !action.disabled))
    }, { actionButton: expectedActionButton }, { timeout: 30_000 })
  } catch (error) {
    const state = await page.evaluate(({ actionButton }) => {
      const visible = testId => {
        const element = document.querySelector(`[data-testid="${testId}"]`)
        if (!(element instanceof Element)) return false
        const style = window.getComputedStyle(element)
        return element.getClientRects().length > 0 && style.display !== 'none'
          && style.visibility !== 'hidden' && element.getAttribute('aria-hidden') !== 'true'
      }
      const action = actionButton ? document.querySelector(`[data-testid="${actionButton}"]`) : null
      const allowedActionButtons = [
        'admin-user-suspend-account',
        'admin-user-disable-account',
        'admin-user-reactivate-account',
      ]
      return {
        expectedAction: allowedActionButtons.includes(actionButton) ? actionButton : null,
        refreshEnabled: document.querySelector('[data-testid="admin-user-detail-refresh"]') instanceof HTMLButtonElement
          && !document.querySelector('[data-testid="admin-user-detail-refresh"]').disabled,
        statusVisible: visible('admin-user-detail-status'),
        loadingVisible: visible('admin-user-detail-loading'),
        errorVisible: visible('admin-user-detail-error'),
        unavailableVisible: visible('admin-user-detail-unavailable'),
        actionVisible: visible(actionButton),
        actionEnabled: action instanceof HTMLButtonElement ? !action.disabled : null,
      }
    }, { actionButton: expectedActionButton })
    emitSafeFailureDiagnostic('admin-page-readiness', state)
    if (error instanceof Error) {
      error.message += `\nSafe admin-page readiness at failure: ${JSON.stringify(state)}`
    }
    throw error
  }
}

async function waitForSignal(signal, message, timeoutMs = 10_000) {
  let timeout
  try {
    await Promise.race([
      signal,
      new Promise((_, reject) => {
        timeout = setTimeout(() => reject(new Error(message)), timeoutMs)
      }),
    ])
  } finally {
    clearTimeout(timeout)
  }
}

function trackAdminStartupReconciliation(page, targetId) {
  const state = {
    sequence: 0,
    requestOrders: new WeakMap(),
    ledger: null,
    operationStatuses: [],
    contextReads: [],
    targetReads: [],
    listeners: new Set(),
  }
  const targetDetailPath = `/api/bff/admin/users/${targetId.toLowerCase()}`
  const operationStatusPattern = /^\/api\/bff\/admin\/operations\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i
  const notify = () => state.listeners.forEach(listener => listener())

  function waitForState(predicate, message) {
    if (predicate()) return Promise.resolve()
    return new Promise((resolve, reject) => {
      const finish = () => {
        if (!predicate()) return
        clearTimeout(timeout)
        state.listeners.delete(finish)
        resolve()
      }
      const timeout = setTimeout(() => {
        state.listeners.delete(finish)
        reject(new Error(message))
      }, 30_000)
      state.listeners.add(finish)
      finish()
    })
  }

  page.on('request', request => {
    const url = new URL(request.url())
    if (!url.pathname.startsWith('/api/bff/admin/')) return
    state.requestOrders.set(request, ++state.sequence)
  })

  page.on('response', response => {
    const request = response.request()
    if (request.method() !== 'GET') return
    const url = new URL(response.url())
    if (!url.pathname.startsWith('/api/bff/admin/')) return
    const requestOrder = state.requestOrders.get(request) ?? 0
    const responseOrder = ++state.sequence

    if (url.pathname === '/api/bff/admin/operations' && state.ledger === null) {
      const ledger = {
        requestOrder,
        responseOrder,
        status: response.status(),
        valid: false,
        registeredOperationIds: null,
      }
      state.ledger = ledger
      void response.json().then((body) => {
        const items = body && typeof body === 'object' && Array.isArray(body.items) ? body.items : null
        if (items && items.every(item => item && typeof item === 'object'
          && typeof item.operation_id === 'string'
          && (item.status === 'registered' || item.status === 'prepared'))
          && Object.hasOwn(body, 'next_cursor') && body.next_cursor === null) {
          ledger.valid = true
          ledger.registeredOperationIds = [...new Set(items
            .filter(item => item.status === 'registered')
            .map(item => item.operation_id))]
        } else {
          ledger.registeredOperationIds = []
        }
      }).catch(() => {
        ledger.registeredOperationIds = []
      }).finally(notify)
      notify()
      return
    }

    const operationStatusMatch = url.pathname.match(operationStatusPattern)
    if (operationStatusMatch) {
      const operationStatus = {
        operationId: operationStatusMatch[1]?.toLowerCase(),
        requestOrder,
        responseOrder,
        status: response.status(),
        outcome: null,
      }
      state.operationStatuses.push(operationStatus)
      void response.json().then((body) => {
        operationStatus.outcome = ['committed', 'pending', 'not_executed', 'unknown'].includes(body?.outcome)
          ? body.outcome
          : 'unavailable'
      }).catch(() => {
        operationStatus.outcome = 'unavailable'
      }).finally(notify)
      notify()
      return
    }

    if (url.pathname === '/api/bff/admin/context') {
      state.contextReads.push({ requestOrder, responseOrder, status: response.status() })
      notify()
    } else if (url.pathname === targetDetailPath) {
      state.targetReads.push({ requestOrder, responseOrder, status: response.status() })
      notify()
    }
  })

  return {
    async waitForSettled() {
      await waitForState(() => state.ledger?.registeredOperationIds !== null && state.ledger !== null,
        'Owner startup operation discovery should return a valid ledger response')
      assertSafe(state.ledger.status === 200 && state.ledger.valid && state.ledger.registeredOperationIds !== null,
        'Owner startup operation discovery should return HTTP 200 with a valid ledger')

      const registeredOperationIds = state.ledger.registeredOperationIds
      const discoveredStatuses = () => state.operationStatuses.filter(operationStatus =>
        operationStatus.requestOrder > state.ledger.responseOrder
        && registeredOperationIds.includes(operationStatus.operationId))
      await waitForState(() => registeredOperationIds.every(operationId => discoveredStatuses()
        .some(operationStatus => operationStatus.operationId === operationId && operationStatus.outcome !== null)),
      'Every registered startup operation should finish its status read')

      const completedStatuses = registeredOperationIds.map(operationId => discoveredStatuses()
        .find(operationStatus => operationStatus.operationId === operationId))
      assertSafe(completedStatuses.every(operationStatus => operationStatus?.status === 200
        && operationStatus.outcome !== 'unavailable'),
      'Every registered startup operation should return a valid status')

      const committedStatuses = completedStatuses.filter(operationStatus => operationStatus?.outcome === 'committed')
      if (!committedStatuses.length) return

      const lastDiscoveryStatusOrder = Math.max(...completedStatuses.map(operationStatus => operationStatus.responseOrder))
      await waitForState(() => state.contextReads.some(contextRead => contextRead.requestOrder > lastDiscoveryStatusOrder),
        'Committed startup reconciliation should revalidate administrative authority')
      const contextRead = state.contextReads.find(contextRead => contextRead.requestOrder > lastDiscoveryStatusOrder)
      assertSafe(contextRead?.status === 200, 'Startup reconciliation should confirm current administrative authority')

      await waitForState(() => state.targetReads.some(targetRead => targetRead.requestOrder > contextRead.responseOrder),
        'Committed startup reconciliation should refresh the account detail')
      const targetRead = state.targetReads.find(targetRead => targetRead.requestOrder > contextRead.responseOrder)
      assertSafe(targetRead?.status === 200, 'Startup reconciliation should refresh the account detail successfully')
    },
  }
}

async function openDetail(
  context,
  targetId,
  expectedActionButton = null,
  waitForStartupReconciliation = Boolean(expectedActionButton),
) {
  const page = await context.newPage()
  page.setDefaultTimeout(12_000)
  const diagnostics = await attachDiagnostics(page)
  const startupReconciliation = waitForStartupReconciliation
    ? trackAdminStartupReconciliation(page, targetId)
    : null
  const response = await page.goto(`${webOrigin}/admin/users/${targetId}`, {
    waitUntil: 'domcontentloaded',
    timeout: 30_000,
  })
  assertSafe(response?.status() === 200, 'The direct account-detail request should return 200')
  await page.getByTestId('admin-user-detail-page').waitFor()
  await page.waitForFunction(() => {
    const button = document.querySelector('[data-testid="admin-user-detail-refresh"]')
    return button instanceof HTMLButtonElement && !button.disabled
  }, null, { timeout: 30_000 })
  await waitForAdminAuthorityAndTarget(page, expectedActionButton)
  if (startupReconciliation) {
    await startupReconciliation.waitForSettled()
    await waitForAdminAuthorityAndTarget(page, expectedActionButton)
  }
  return { page, diagnostics }
}

function responsePath(response) {
  return new URL(response.url()).pathname
}

function stateButton(page, action) {
  const id = actionCases.find(item => item.action === action)?.button
  if (action === 'suspend_account') return page.getByTestId('admin-user-suspend-account')
  if (action === 'disable_account') return page.getByTestId('admin-user-disable-account')
  if (action === 'reactivate_account') return page.getByTestId('admin-user-reactivate-account')
  return id ? page.getByTestId(id) : page.locator('[data-testid="unavailable-account-state-action"]')
}

async function fillConfirmation(page, actor) {
  const code = totp(actor.totpSecret)
  await page.getByTestId('admin-confirm-access-password').fill(actor.password)
  await page.getByTestId('admin-confirm-access-totp').fill(code)
  return { password: actor.password, code }
}

function sanitizeDiagnosticPath(path) {
  return path.replace(/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}/gi, ':id')
}

function emitSafeFailureDiagnostic(label, state) {
  process.stderr.write(`[B04 diagnostic ${label}] ${JSON.stringify(state)}\n`)
}

async function captureReviewFailureState(page, actionCase, diagnostics) {
  let ui
  let authority
  try {
    ui = await page.evaluate(({ beforeStatus, afterStatus, actionButton }) => {
      const elements = testId => [...document.querySelectorAll('[data-testid]')]
        .filter(element => element.getAttribute('data-testid') === testId)
      const visible = element => {
        const style = window.getComputedStyle(element)
        return element.getClientRects().length > 0
          && style.display !== 'none'
          && style.visibility !== 'hidden'
          && element.getAttribute('aria-hidden') !== 'true'
      }
      const describe = testId => {
        const matches = elements(testId)
        return {
          count: matches.length,
          visible: matches.filter(visible).length,
          ariaHidden: matches[0]?.getAttribute('aria-hidden') ?? null,
        }
      }
      const statusText = elements('admin-user-detail-status')[0]?.innerText ?? ''
      const actionButtons = elements(actionButton)
      return {
        route: window.location.pathname.replace(/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}/gi, ':id'),
        readyState: document.readyState,
        vueAppPresent: Boolean(document.querySelector('#__nuxt')?.__vue_app__),
        vueRootMounted: Boolean(document.querySelector('#__nuxt')?.__vue_app__?._instance),
        actionButton: {
          count: actionButtons.length,
          visible: actionButtons.filter(visible).length,
          disabled: actionButtons[0] instanceof HTMLButtonElement ? actionButtons[0].disabled : null,
        },
        dialog: describe('admin-confirm-access-dialog'),
        summary: describe('admin-confirm-access-summary'),
        passwordInput: describe('admin-confirm-access-password'),
        totpInput: describe('admin-confirm-access-totp'),
        reviewNotice: describe('admin-account-action-review-notice'),
        beforeStatusPresent: statusText.includes(beforeStatus),
        afterStatusPresent: statusText.includes(afterStatus),
      }
    }, {
      beforeStatus: english.admin.users.statuses[actionCase.beforeStatus],
      afterStatus: english.admin.users.statuses[actionCase.afterStatus],
      actionButton: actionCase.button,
    })
  } catch {
    ui = { capture: 'unavailable' }
  }
  try {
    authority = await page.evaluate(() => {
      const root = document.querySelector('#__nuxt')?.__vue_app__?._instance
      const visited = new Set()
      const findModal = node => {
        if (!node || typeof node !== 'object' || visited.has(node)) return null
        visited.add(node)
        const instance = node.component
        if (instance) {
          const componentName = instance.type?.__name
          const componentFile = instance.type?.__file
          if (componentName === 'AdminConfirmAccessModal'
            || (typeof componentFile === 'string' && componentFile.endsWith('/AdminConfirmAccessModal.vue'))) {
            return instance
          }
          const nested = findModal(instance.subTree)
          if (nested) return nested
          const activeBranch = findModal(instance.subTree?.suspense?.activeBranch)
          if (activeBranch) return activeBranch
        }
        if (Array.isArray(node.children)) {
          for (const child of node.children) {
            const nested = findModal(child)
            if (nested) return nested
          }
        }
        return findModal(node.suspense?.activeBranch)
      }
      const modal = findModal(root?.subTree)
      const setup = modal?.setupState
      if (!setup) return { capture: 'unavailable' }

      const session = setup.authSession
      const userId = session?.user?.id
      const continuity = session?.adminSessionContinuity
      const context = setup.app?.$admin?.context?.value
      const actorUserId = context?.actor_user_id
      const signature = setup.authoritySignature
      const reviewSignature = setup.authorityAtReview
      const status = setup.authStatus
      return {
        capture: 'vue-component-internals',
        authStatus: ['authenticated', 'loading', 'unauthenticated'].includes(status) ? status : 'unavailable',
        continuityValid: typeof continuity === 'string' && /^[A-Za-z0-9_-]{43}$/.test(continuity),
        contextPresent: Boolean(context),
        contextMatchesActor: typeof userId === 'string' && typeof actorUserId === 'string'
          ? userId === actorUserId
          : null,
        authoritySignaturePresent: typeof signature === 'string',
        authorityMatchesReview: typeof signature === 'string' && typeof reviewSignature === 'string'
          ? signature === reviewSignature
          : null,
        intentPresent: Boolean(setup.currentIntent),
      }
    })
  } catch {
    authority = { capture: 'unavailable' }
  }
  const lifecycle = await capturePageLifecycleEvents(page)

  return {
    ui,
    authority,
    lifecycle,
    browser: diagnostics ? {
      pageErrors: diagnostics.pageErrors,
      consoleErrorKinds: diagnostics.consoleErrors.slice(-10).map(error => error.kind),
      hydrationWarnings: diagnostics.hydrationWarnings,
      failedAdminRequestCount: diagnostics.failedRequests.length,
      recentAdminResponses: diagnostics.responses.slice(-12).map(response => ({
        method: response.method,
        path: sanitizeDiagnosticPath(response.path),
        status: response.status,
      })),
    } : null,
  }
}

async function captureAccountActionAvailabilityFailureState(page, actionCase, target, diagnostics) {
  let ui
  let pageState
  try {
    ui = await page.evaluate(({ beforeStatus, afterStatus }) => {
      const elements = testId => [...document.querySelectorAll('[data-testid]')]
        .filter(element => element.getAttribute('data-testid') === testId)
      const visible = element => {
        const style = window.getComputedStyle(element)
        return element.getClientRects().length > 0
          && style.display !== 'none'
          && style.visibility !== 'hidden'
          && element.getAttribute('aria-hidden') !== 'true'
      }
      const describe = testId => {
        const matches = elements(testId)
        return {
          count: matches.length,
          visible: matches.filter(visible).length,
          disabled: matches[0] instanceof HTMLButtonElement ? matches[0].disabled : null,
        }
      }
      const statusText = elements('admin-user-detail-status')[0]?.innerText ?? ''
      return {
        route: window.location.pathname.replace(/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}/gi, ':id'),
        readyState: document.readyState,
        vueAppPresent: Boolean(document.querySelector('#__nuxt')?.__vue_app__),
        vueRootMounted: Boolean(document.querySelector('#__nuxt')?.__vue_app__?._instance),
        targetStatusBeforePresent: statusText.includes(beforeStatus),
        targetStatusAfterPresent: statusText.includes(afterStatus),
        detailLoadingVisible: elements('admin-user-detail-loading').some(visible),
        detailErrorVisible: elements('admin-user-detail-error').some(visible),
        detailUnavailableVisible: elements('admin-user-detail-unavailable').some(visible),
        reviewNoticeVisible: elements('admin-account-action-review-notice').some(visible),
        actions: {
          suspend: describe('admin-user-suspend-account'),
          disable: describe('admin-user-disable-account'),
          reactivate: describe('admin-user-reactivate-account'),
        },
      }
    }, {
      beforeStatus: english.admin.users.statuses[actionCase.beforeStatus],
      afterStatus: english.admin.users.statuses[actionCase.afterStatus],
    })
  } catch {
    ui = { capture: 'unavailable' }
  }

  try {
    pageState = await page.evaluate(({ targetId, expectedStatus }) => {
      const visited = new Set()
      const findDetailPage = node => {
        if (!node || typeof node !== 'object' || visited.has(node)) return null
        visited.add(node)
        const instance = node.component
        if (instance) {
          const componentFile = instance.type?.__file
          if (typeof componentFile === 'string' && componentFile.endsWith('/pages/admin/users/[id].vue')) {
            return instance
          }
          const nested = findDetailPage(instance.subTree)
          if (nested) return nested
          const activeBranch = findDetailPage(instance.subTree?.suspense?.activeBranch)
          if (activeBranch) return activeBranch
        }
        if (Array.isArray(node.children)) {
          for (const child of node.children) {
            const nested = findDetailPage(child)
            if (nested) return nested
          }
        }
        return findDetailPage(node.suspense?.activeBranch)
      }
      const unwrap = value => value && typeof value === 'object' && 'value' in value ? value.value : value
      const root = document.querySelector('#__nuxt')?.__vue_app__?._instance
      const detailPage = findDetailPage(root?.subTree)
      const setup = detailPage?.setupState
      if (!setup) return { capture: 'unavailable' }

      const user = unwrap(setup.user)
      const target = unwrap(user?.data)
      const context = unwrap(setup.adminContext)
      const offeredActions = unwrap(setup.accountStateActions)
      const availableActions = target?.available_actions
      const availableOperations = context?.available_operations
      const safeListContains = (value, item) => Array.isArray(value) ? value.includes(item) : null
      const readError = unwrap(user?.error)
      const readPending = unwrap(user?.pending)
      const targetStatus = target?.status
      const actorRole = context?.effective_role
      return {
        capture: 'vue-component-internals',
        pageMounted: typeof unwrap(setup.mounted) === 'boolean' ? unwrap(setup.mounted) : null,
        routeMatchesTarget: typeof target?.user_id === 'string'
          ? target.user_id === targetId
          : null,
        targetDataPresent: Boolean(target),
        targetStatus: ['active', 'pending_verification', 'disabled', 'locked', 'suspended'].includes(targetStatus)
          ? targetStatus
          : 'unavailable',
        targetStatusMatchesExpected: typeof targetStatus === 'string'
          ? targetStatus === expectedStatus
          : null,
        targetRole: ['user', 'admin', 'support'].includes(target?.assigned_role)
          ? target.assigned_role
          : 'unavailable',
        targetVerified: typeof target?.email_verified === 'boolean' ? target.email_verified : null,
        targetAvailableActions: {
          suspend: safeListContains(availableActions, 'suspend_account'),
          disable: safeListContains(availableActions, 'disable_account'),
          reactivate: safeListContains(availableActions, 'reactivate_account'),
        },
        actorContextPresent: Boolean(context),
        actorRole: ['owner', 'admin', 'support', 'user'].includes(actorRole) ? actorRole : 'unavailable',
        actorAvailableOperations: {
          suspend: safeListContains(availableOperations, 'suspend_account'),
          disable: safeListContains(availableOperations, 'disable_account'),
          reactivate: safeListContains(availableOperations, 'reactivate_account'),
        },
        computedActions: {
          suspend: safeListContains(offeredActions, 'suspend_account'),
          disable: safeListContains(offeredActions, 'disable_account'),
          reactivate: safeListContains(offeredActions, 'reactivate_account'),
        },
        targetReadPending: typeof readPending === 'boolean' ? readPending : null,
        targetReadError: readError === null
          ? 'none'
          : typeof readError === 'number' && readError >= 500
            ? 'server'
            : typeof readError === 'number' && readError >= 400
              ? 'client'
              : 'unavailable',
      }
    }, { targetId: target.id, expectedStatus: actionCase.beforeStatus })
  } catch {
    pageState = { capture: 'unavailable' }
  }
  const lifecycle = await capturePageLifecycleEvents(page)

  return {
    ui,
    pageState,
    lifecycle,
    browser: diagnostics ? {
      pageErrors: diagnostics.pageErrors,
      consoleErrorKinds: diagnostics.consoleErrors.slice(-10).map(error => error.kind),
      hydrationWarnings: diagnostics.hydrationWarnings,
      failedAdminRequestCount: diagnostics.failedRequests.length,
      recentAdminResponses: diagnostics.responses.slice(-12).map(response => ({
        method: response.method,
        path: sanitizeDiagnosticPath(response.path),
        status: response.status,
      })),
    } : null,
  }
}

async function assertReviewSummary(page, actor, target, actionCase, diagnostics) {
  const summary = page.getByTestId('admin-confirm-access-summary')
  let summaryText
  try {
    summaryText = await summary.innerText()
  } catch (error) {
    const failureState = await captureReviewFailureState(page, actionCase, diagnostics)
    emitSafeFailureDiagnostic('confirm-access-summary', failureState)
    if (error instanceof Error) {
      error.message += `\nSafe Confirm Access state at failure: ${JSON.stringify(failureState)}`
    }
    throw error
  }
  const currentStatus = english.admin.users.statuses[actionCase.beforeStatus]
  const nextStatus = english.admin.users.statuses[actionCase.afterStatus]
  assertSafe(summaryText.includes(target.email), 'Confirm Access should identify the reviewed target')
  assertSafe(summaryText.includes(english.admin.users.roles[target.assigned_role]), 'Confirm Access should show the current assigned role')
  assertSafe(summaryText.includes(currentStatus), 'Confirm Access should show the reviewed current status')
  assertSafe(summaryText.includes(nextStatus), 'Confirm Access should show the resulting status')
  await summary.getByText(english.admin.confirmAccess.consequences[actionCase.consequence], { exact: true }).waitFor()
  const passwordInput = page.getByTestId('admin-confirm-access-password')
  const codeInput = page.getByTestId('admin-confirm-access-totp')
  assertSafe(await passwordInput.isVisible(), 'Confirm Access should show the local password field')
  assertSafe(await codeInput.isVisible(), 'Confirm Access should show the authenticator-code field')
  assertSafe(actor.password.length > 0, 'The Owner fixture should have a local password')
}

function assertReference(reference) {
  assertExactKeys(reference, ['version', 'operation_id', 'expires_at', 'tag'], 'Registration should return the versioned operation reference')
  assertSafe(reference.version === 2, 'Registration should opt into lifecycle version 2')
  assertSafe(typeof reference.operation_id === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(reference.operation_id), 'Registration should return an operation ID')
  assertSafe(typeof reference.expires_at === 'string' && Number.isFinite(Date.parse(reference.expires_at)), 'Registration should return an operation deadline')
  assertSafe(typeof reference.tag === 'string' && /^[0-9a-f]{64}$/.test(reference.tag), 'Registration should return a signed operation tag')
}

async function assertCredentialSurfacesClear(page, factors) {
  const surfaces = await page.evaluate(() => ({
    text: document.body.innerText,
    inputs: [...document.querySelectorAll('input')].map(input => input.value),
    local: Object.values(localStorage).join('|'),
    session: Object.values(sessionStorage).join('|'),
  }))
  const serialized = JSON.stringify(surfaces)
  assertSafe(!serialized.includes(factors.password), 'The local password should not persist in browser-visible state')
  assertSafe(!serialized.includes(factors.code), 'The authenticator code should not persist in browser-visible state')
}

async function submitStateAction(page, actor, target, actionCase, diagnostics) {
  await page.getByTestId(actionCase.button).click()
  await page.getByTestId('admin-confirm-access-dialog').waitFor()
  await assertReviewSummary(page, actor, target, actionCase, diagnostics)
  const factors = await fillConfirmation(page, actor)

  const registrationPromise = page.waitForResponse(response =>
    responsePath(response) === '/api/bff/admin/operation-references'
      && new URL(response.url()).search === '?version=2'
      && response.request().method() === 'POST',
  )
  const effectPath = `/api/bff/admin/users/${target.id}/${actionCase.route}`
  const effectPromise = page.waitForResponse(response =>
    responsePath(response) === effectPath
      && new URL(response.url()).search === '?version=2'
      && response.request().method() === 'POST',
  )
  await page.getByTestId('admin-confirm-access-submit').click()

  const registrationResponse = await registrationPromise
  assertSafe(registrationResponse.status() === 200, 'The Owner should register the exact lifecycle intent')
  const intentPayload = registrationResponse.request().postDataJSON()
  assertStateIntent(intentPayload, target, actionCase.action, 'Lifecycle registration should use the exact account-state snapshot')
  const reference = await registrationResponse.json()
  assertReference(reference)

  const effectResponse = await effectPromise
  assertSafe(effectResponse.status() === 200, 'The authorized account-state effect should commit')
  const effectPayload = effectResponse.request().postDataJSON()
  assertExactKeys(effectPayload, ['operation_reference', 'expected_target', 'confirmation'], 'The effect request should have only reference, snapshot and confirmation fields')
  assertExactKeys(effectPayload.operation_reference, ['version', 'operation_id', 'expires_at', 'tag'], 'The effect should carry the exact versioned reference')
  assertSafe(effectPayload.operation_reference.version === reference.version, 'The effect should retain the registered lifecycle version')
  assertSafe(effectPayload.operation_reference.operation_id === reference.operation_id, 'The effect should bind the registered operation ID')
  assertSafe(effectPayload.operation_reference.expires_at === reference.expires_at, 'The effect should bind the registered deadline')
  assertSafe(effectPayload.operation_reference.tag === reference.tag, 'The effect should bind the registered tag')
  assertExactKeys(effectPayload.expected_target, ['assigned_role', 'status', 'email_verified', 'email'], 'The effect should carry only the expected-target snapshot')
  assertSafe(effectPayload.expected_target.assigned_role === target.assigned_role, 'The effect should retain the expected assigned role')
  assertSafe(effectPayload.expected_target.status === target.status, 'The effect should retain the expected account status')
  assertSafe(effectPayload.expected_target.email_verified === target.email_verified, 'The effect should retain the expected verification state')
  assertSafe(effectPayload.expected_target.email === target.email, 'The effect should retain the expected target email')
  assertExactKeys(effectPayload.confirmation, ['password', 'totp_code'], 'The effect should carry only the two confirmation factors')
  assertSafe(effectPayload.confirmation.password === factors.password, 'The effect should use the entered local password')
  assertSafe(effectPayload.confirmation.totp_code === factors.code, 'The effect should use the entered authenticator code')

  const result = await effectResponse.json()
  assertSafe(result.operation_id === reference.operation_id, 'The committed receipt should match the registered operation ID')
  assertSafe(result.outcome === 'committed', 'The account-state receipt should be committed')
  await page.getByTestId('admin-user-detail-status').getByText(english.admin.users.statuses[actionCase.afterStatus], { exact: true }).waitFor()
  await page.getByTestId('admin-confirm-access-dialog').waitFor({ state: 'detached' })
  await assertCredentialSurfacesClear(page, factors)
  assertSafe(diagnostics.requests.filter(item => item.method === 'POST' && item.path === '/api/bff/admin/operation-references').length === 1, 'The browser should register the action exactly once')
  assertSafe(diagnostics.requests.filter(item => item.method === 'POST' && item.path === effectPath).length === 1, 'The browser should dispatch the effect exactly once')
  assertClean(diagnostics, 'The Owner account-state action')
  return { operationId: reference.operation_id, effectResponse }
}

async function readSessionEvidence(target) {
  const result = await readback.query(
    `SELECT
       (SELECT COUNT(*)::integer FROM public.sessions WHERE id = $1 AND user_id = $2) AS session_count,
       (SELECT COUNT(*)::integer FROM public.sessions WHERE id = $1 AND user_id = $2
          AND revoked_at IS NULL AND expires_at > clock_timestamp()) AS live_session_count,
       (SELECT COUNT(*)::integer FROM public.refresh_tokens WHERE session_id = $1) AS refresh_token_count,
       (SELECT COUNT(*)::integer FROM public.refresh_tokens WHERE session_id = $1
          AND revoked_at IS NULL AND expires_at > clock_timestamp()) AS live_refresh_token_count`,
    [target.session, target.id],
  )
  return result.rows[0]
}

async function readAccountState(target) {
  const result = await readback.query(
    `SELECT role AS assigned_role, status, email_verified_at IS NOT NULL AS email_verified
       FROM public.users WHERE id = $1`,
    [target.id],
  )
  assertSafe(result.rowCount === 1, 'The account-state query should return one target')
  return result.rows[0]
}

function assertAccountStateMatchesFixture(state, target, label) {
  assertSafe(state.assigned_role === target.assigned_role, `${label} should preserve the assigned role`)
  assertSafe(state.status === target.status, `${label} should preserve the account status`)
  assertSafe(state.email_verified === target.email_verified, `${label} should preserve email verification state`)
}

function decodeAccessSession(accessToken, target) {
  const parts = accessToken.split('.')
  assertSafe(parts.length === 3 && parts[1].length > 0, 'The stale access token should have a JWT payload')
  let claims
  try {
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
  } catch {
    assertSafe(false, 'The stale access token should have a readable JWT payload')
    return null
  }
  assertSafe(claims.sub === target.id, 'The stale access token should belong to the expected account')
  assertSafe(typeof claims.sid === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(claims.sid), 'The stale access token should identify a session')
  assertSafe(Number.isSafeInteger(claims.exp), 'The stale access token should include an expiration time')
  return { sessionId: claims.sid, expiresAt: claims.exp }
}

async function readStaleSessionEvidence(target, entry) {
  const token = decodeAccessSession(entry.access, target)
  const tokenHash = createHash('sha256').update(entry.refresh, 'utf8').digest('hex')
  const result = await readback.query(
    `SELECT session.user_id, session.expires_at <= clock_timestamp() AS session_expired,
            session.revoked_at IS NOT NULL AS session_revoked,
            refresh.session_id, refresh.expires_at <= clock_timestamp() AS refresh_expired,
            refresh.revoked_at IS NOT NULL AS refresh_revoked
       FROM public.sessions AS session
       JOIN public.refresh_tokens AS refresh ON refresh.session_id = session.id
      WHERE session.id = $1 AND session.user_id = $2 AND refresh.token_hash = $3`,
    [token.sessionId, target.id, tokenHash],
  )
  assertSafe(result.rowCount === 1, 'The stale access and refresh credentials should link to the same target session')
  const evidence = result.rows[0]
  assertSafe(evidence.user_id === target.id && evidence.session_id === token.sessionId, 'The stale session and refresh token should link to the expected account')
  if (entry.state === 'expired') {
    assertSafe(token.expiresAt * 1000 <= Date.now(), 'The expired stale access token should be expired before the account action')
    assertSafe(evidence.session_expired, 'The expired stale session row should be expired before the account action')
    assertSafe(evidence.refresh_expired, 'The expired stale refresh token row should be expired before the account action')
    assertSafe(!evidence.session_revoked, 'The expired stale session should not be marked as revoked')
    assertSafe(!evidence.refresh_revoked, 'The expired stale refresh token should not be marked as revoked')
  } else {
    assertSafe(entry.state === 'revoked', 'The stale session state should be expired or revoked')
    assertSafe(evidence.session_revoked, 'The revoked stale session row should be revoked before the account action')
    assertSafe(evidence.refresh_revoked, 'The revoked stale refresh token should be revoked before the account action')
  }
}

async function assertStaleSessionBoundaries(context, target, fixtureLabel, phase) {
  const entries = staleSessions(fixtureLabel)
  for (const entry of entries) {
    await readStaleSessionEvidence(target, entry)
    await assertDirectAuthDenied(context, entry.access, entry.refresh, `The ${entry.state} ${phase} session`)
    await readStaleSessionEvidence(target, entry)
  }
}

async function readLifecycleCount(actorId, targetId, action) {
  const result = await readback.query(
    `SELECT COUNT(*)::integer AS count
       FROM public.administrative_operation_lifecycle
      WHERE actor_user_id = $1 AND target_user_id = $2 AND action = $3`,
    [actorId, targetId, action],
  )
  return result.rows[0].count
}

async function readActionEvidence(target, actor, operationId, actionCase) {
  const result = await readback.query(
    `SELECT
       (SELECT status FROM public.users WHERE id = $1) AS account_status,
       (SELECT COUNT(*)::integer FROM public.administrative_operation_lifecycle
          WHERE operation_id = $2 AND actor_user_id = $3 AND actor_session_id = $4
            AND target_user_id = $1 AND action = $5 AND status = 'committed') AS committed_count,
       (SELECT COUNT(*)::integer FROM public.administrative_audit_events
          WHERE correlation_id = $2 AND actor_user_id = $3 AND actor_session_id = $4
            AND target_user_id = $1 AND action = $6 AND outcome = 'success'
            AND reason = 'status_change' AND before_status = $7 AND after_status = $8
            AND actor_effective_role = 'owner') AS success_audit_count,
       (SELECT COUNT(*)::integer FROM public.administrative_action_proofs
          WHERE id = $2 AND actor_user_id = $3 AND actor_session_id = $4
            AND target_user_id = $1 AND action = $5 AND consumed_at IS NOT NULL) AS consumed_proof_count,
       (SELECT COUNT(*)::integer FROM public.sessions WHERE id = $9 AND user_id = $1) AS target_session_count,
       (SELECT COUNT(*)::integer FROM public.refresh_tokens WHERE session_id = $9) AS target_refresh_count,
       (SELECT COUNT(*)::integer FROM public.administrative_operation_lifecycle
          WHERE actor_user_id = $3 AND target_user_id = $1 AND action = $5) AS action_lifecycle_count`,
    [
      target.id,
      operationId,
      actor.id,
      actor.session,
      actionCase.action,
      actionCase.auditAction,
      actionCase.beforeStatus,
      actionCase.afterStatus,
      target.session,
    ],
  )
  assertSafe(result.rowCount === 1, 'The safe database evidence query should return one row')
  return result.rows[0]
}

async function readActionIntentEvidence(actorId, targetId, action) {
  const result = await readback.query(
    `SELECT
       COUNT(*)::integer AS total_count,
       COUNT(*) FILTER (WHERE status = 'prepared')::integer AS prepared_count,
       COUNT(*) FILTER (WHERE status = 'committed')::integer AS committed_count
       FROM public.administrative_operation_lifecycle
      WHERE actor_user_id = $1 AND target_user_id = $2 AND action = $3`,
    [actorId, targetId, action],
  )
  return result.rows[0]
}

async function readActionProofCount(actorId, targetId, action) {
  const result = await readback.query(
    `SELECT COUNT(*)::integer AS count
       FROM public.administrative_action_proofs
      WHERE actor_user_id = $1 AND target_user_id = $2 AND action = $3`,
    [actorId, targetId, action],
  )
  assertSafe(result.rowCount === 1, 'The account-action proof count should return one row')
  return result.rows[0].count
}

async function directMeStatus(context, accessToken) {
  const response = await context.request.get(`${apiOrigin}/auth/me`, {
    headers: { authorization: `Bearer ${accessToken}` },
    timeout: 20_000,
  })
  return response.status()
}

async function directRefreshStatus(context, refreshToken) {
  lastDirectRefreshAttemptAt = Date.now()
  const response = await context.request.post(`${apiOrigin}/auth/refresh`, {
    data: { refresh_token: refreshToken },
    timeout: 20_000,
  })
  return response.status()
}

async function waitForRefreshRateLimitWindow() {
  if (lastDirectRefreshAttemptAt === undefined) return
  const resetAt = lastDirectRefreshAttemptAt + REFRESH_RATE_LIMIT_WINDOW_MS + REFRESH_RATE_LIMIT_SETTLE_MS
  const waitMilliseconds = resetAt - Date.now()
  if (waitMilliseconds > 0) {
    await new Promise(resolve => setTimeout(resolve, waitMilliseconds))
  }
}

async function assertDirectAuthDenied(context, accessToken, refreshToken, label) {
  const meStatus = await directMeStatus(context, accessToken)
  assertSafe(meStatus === 401, `${label} access token should be denied by AuthServer (HTTP ${meStatus})`)
  const refreshStatus = await directRefreshStatus(context, refreshToken)
  assertSafe(refreshStatus === 401, `${label} refresh token should be denied by AuthServer (HTTP ${refreshStatus})`)
}

async function prepareAction(context, target, action) {
  return context.request.post(`${webOrigin}/api/bff/admin/operation-references?version=2`, {
    data: accountStateIntent(target, action),
    headers: { origin: webOrigin },
    timeout: 20_000,
  })
}

async function assertAdminDenial(response, status, code, label) {
  assertSafe(response.status() === status, `${label} should have the expected HTTP status`)
  const body = await response.json()
  assertSafe(body?.statusCode === status, `${label} should preserve the expected status in the response body`)
  assertSafe(body?.statusMessage === code, `${label} should return the stable administrative error code`)
}

before(async () => {
  assertLoopbackOrigin(webOrigin, 'B04 Web base URL')
  assertLoopbackOrigin(apiOrigin, 'B04 API base URL')
  assertSafe(typeof fixturePath === 'string' && fixturePath.length > 0, 'B04_FIXTURE_PATH should point to the private isolated fixture')
  assertSafe(typeof authJsSecretPath === 'string' && authJsSecretPath.length > 0, 'B04_AUTHJS_SECRET_FILE should point to the private Auth.js key')
  assertSafe(typeof setupUrl === 'string' && setupUrl.length > 0, 'B04_API_SETUP_URL should use the isolated fixture owner role')
  assertSafe(typeof readbackUrl === 'string' && readbackUrl.length > 0, 'B04_API_READBACK_URL should use the restricted evidence role')
  assertSafe(typeof apiDatabaseName === 'string' && apiDatabaseName.length > 0, 'B04_API_DB should name the isolated API database')
  assertLoopbackDatabaseUrl(readbackUrl, 'B04 readback URL')
  assertLoopbackDatabaseUrl(setupUrl, 'B04 setup URL')

  fixtures = JSON.parse(readFileSync(fixturePath, 'utf8'))
  authJsSecret = readFileSync(authJsSecretPath, 'utf8').trim()
  assertSafe(authJsSecret.length >= 48, 'The Auth.js test key should be sufficiently long')

  for (const label of ['owner', 'admin', 'support', 'user', 'b04Suspend', 'b04Disable', 'b04Suspended', 'b04Disabled', 'b04Locked', 'b04Pending', 'b04Conflict', 'b04LostResponse']) {
    fixture(label)
  }
  for (const actionCase of actionCases) {
    assertSafe(fixture(actionCase.fixture).status === actionCase.beforeStatus, `The ${actionCase.fixture} account should start in the expected state`)
  }
  assertSafe(fixture('b04Pending').status === 'pending_verification', 'The pending fixture should require email verification')
  assertSafe(fixture('b04Locked').status === 'locked', 'The locked fixture should be locked')
  assertSafe(fixture('b04LostResponse').status === 'active' && fixture('b04LostResponse').email_verified,
    'The lost-response fixture should be an active verified account')
  for (const label of ['b04Suspended', 'b04Disabled']) staleSessions(label)

  initializeVisualEvidenceDirectory()

  browser = await chromium.launch({
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ?? '/usr/bin/chromium',
    headless: true,
  })
  readback = new Pool({ connectionString: readbackUrl, max: 2, statement_timeout: 10_000 })
  setup = new Pool({ connectionString: setupUrl, max: 1, statement_timeout: 10_000 })

  const identity = await readback.query(
    `SELECT current_database() AS database_name, session_user AS session_role,
            current_user AS role_name, inet_server_addr()::text AS server_address, inet_server_port() AS port,
            current_setting('server_version_num')::integer AS version,
            role.rolsuper, role.rolcreaterole, role.rolcreatedb, role.rolreplication,
            role.rolbypassrls
       FROM pg_catalog.pg_roles AS role WHERE role.rolname = current_user`,
  )
  assertSafe(identity.rowCount === 1, 'The B04 readback role should be available')
  const readbackIdentity = identity.rows[0]
  assertSafe(readbackIdentity.database_name === apiDatabaseName, 'The readback connection should select the isolated API database')
  assertLoopbackServerAddress(readbackIdentity.server_address, 'The B04 readback connection')
  assertSafe(readbackIdentity.version === 190000, 'The isolated API database should use PostgreSQL 19.0')
  assertSafe(readbackIdentity.session_role === readbackIdentity.role_name, 'The readback connection should not change database role')
  assertSafe(readbackIdentity.rolsuper === false && readbackIdentity.rolcreaterole === false
    && readbackIdentity.rolcreatedb === false && readbackIdentity.rolreplication === false
    && readbackIdentity.rolbypassrls === false, 'The readback role should not have elevated role attributes')

  const setupIdentity = await setup.query(
    `SELECT current_database() AS database_name, session_user AS session_role,
            current_user AS role_name, inet_server_addr()::text AS server_address, inet_server_port() AS port`,
  )
  assertSafe(setupIdentity.rowCount === 1, 'The B04 fixture setup identity should be available')
  assertSafe(setupIdentity.rows[0].database_name === apiDatabaseName, 'The fixture setup connection should select the isolated API database')
  assertLoopbackServerAddress(setupIdentity.rows[0].server_address, 'The B04 fixture setup connection')
  assertSafe(setupIdentity.rows[0].server_address === readbackIdentity.server_address, 'The setup and readback identities should use the same PostgreSQL server address')
  assertSafe(setupIdentity.rows[0].role_name === 'atlas_auth_owner', 'The fixture writer should be scoped to the schema owner role')
  assertSafe(setupIdentity.rows[0].session_role !== setupIdentity.rows[0].role_name, 'The fixture setup and owner identities should remain distinct')
  assertSafe(setupIdentity.rows[0].port === readbackIdentity.port, 'The setup and readback identities should use the same isolated server')
})

after(async () => {
  await setup?.end()
  await readback?.end()
  await browser?.close()
})

test('S06b B04 account state actions bind exact intent and preserve session authority', { timeout: 300_000 }, async t => {
  await t.test('Owner account detail is localized, responsive and keyboard accessible before confirmation', async () => {
    const target = fixture('b04Suspend')
    const preferencesContext = await makeContext('owner')
    let originalLocale
    try {
      originalLocale = await readSavedLocale(preferencesContext)
      for (const locale of ['en', 'es']) {
        await setSavedLocale(preferencesContext, locale)
        const translations = locale === 'en' ? english : spanish
        for (const viewport of [{ width: 390, height: 844 }, { width: 1440, height: 960 }]) {
          const context = await makeContext('owner', { locale, viewport })
          try {
            const { page, diagnostics } = await openDetail(context, target.id, 'admin-user-suspend-account')
            try {
              const title = translations.admin.users.detail.title
              const activeLabel = translations.admin.users.statuses.active
              assertSafe(await page.getByRole('heading', { name: title, exact: true }).count() === 1,
                `The ${locale} account page should show its localized heading`)
              assertSafe(await page.getByTestId('admin-user-detail-status').getByText(activeLabel, { exact: true }).count() === 1,
                `The ${locale} account page should show its localized active status`)
              assertSafe(await page.getByRole('button', { name: translations.admin.users.detail.suspendAccount, exact: true }).isVisible(),
                `The ${locale} account page should show the localized suspension action`)
              assertSafe(await page.getByRole('button', { name: translations.admin.users.detail.disableAccount, exact: true }).isVisible(),
                `The ${locale} account page should show the localized disable action`)
              assertSafe(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
                `The ${locale} account page should not overflow its ${viewport.width}px viewport`)
              await redactVisualIdentifiers(page, target.email)
              await saveVisualEvidence(page, `account-${locale}-${viewport.width}.png`)

              if (locale === 'en' && viewport.width === 1440) {
                await focusActionWithKeyboard(page, 'admin-user-suspend-account')
                assertSafe(await page.getByTestId('admin-user-suspend-account').evaluate(element => element.matches(':focus-visible')),
                  'The suspension action should have a visible keyboard focus indicator')
                await saveVisualEvidence(page, 'account-en-1440-keyboard-focus.png')
              }
              assertClean(diagnostics, `The ${locale} ${viewport.width}px account page`)
            } finally {
              await page.close()
            }
          } finally {
            await context.close()
          }
        }
      }
    } finally {
      try {
        if (originalLocale) await setSavedLocale(preferencesContext, originalLocale)
      } finally {
        await preferencesContext.close()
      }
    }
  })

  await t.test('Support has no state controls and cannot register an action', async t => {
    const support = fixture('support')
    const target = fixture('b04Suspend')
    const context = await makeContext('support')
    t.after(() => context.close())
    const accountBefore = await readAccountState(target)
    assertAccountStateMatchesFixture(accountBefore, target, 'The Support target')
    const before = await readLifecycleCount(support.id, target.id, 'suspend_account')
    const { page, diagnostics } = await openDetail(context, target.id)
    t.after(() => page.close())
    assertSafe(await stateButton(page, 'suspend_account').count() === 0, 'Support should not see the suspend control')
    assertSafe(await stateButton(page, 'disable_account').count() === 0, 'Support should not see the disable control')
    assertSafe(await stateButton(page, 'reactivate_account').count() === 0, 'Support should not see the reactivate control')
    const denied = await prepareAction(context, target, 'suspend_account')
    await assertAdminDenial(denied, 403, 'ADMIN_FORBIDDEN', 'The Support registration denial')
    assertSafe(await readLifecycleCount(support.id, target.id, 'suspend_account') === before, 'The Support denial should create no operation registration')
    const accountAfter = await readAccountState(target)
    assertAccountStateMatchesFixture(accountAfter, target, 'The denied Support target')
    assertSafe(accountAfter.assigned_role === accountBefore.assigned_role && accountAfter.status === accountBefore.status
      && accountAfter.email_verified === accountBefore.email_verified, 'The Support denial should leave target state unchanged')
    assertClean(diagnostics, 'The Support account-detail view')
  })

  await t.test('Pending and locked targets expose no state actions and cannot register', async t => {
    const owner = fixture('owner')
    const context = await makeContext('owner')
    t.after(() => context.close())
    for (const [label, status] of [['b04Pending', 'pending_verification'], ['b04Locked', 'locked']]) {
      const target = fixture(label)
      assertSafe(target.status === status, `The ${label} account should retain its expected state`)
      const stateBefore = await readAccountState(target)
      assertAccountStateMatchesFixture(stateBefore, target, `The ${label} target before registration`)
      const before = await readActionIntentEvidence(owner.id, target.id, 'suspend_account')
      assertSafe(before.total_count === 0, `The ${label} account should have no prior suspend registration`)
      const { page, diagnostics } = await openDetail(context, target.id, null, true)
      try {
        assertSafe(await stateButton(page, 'suspend_account').count() === 0, `The ${label} account should not show suspend`)
        assertSafe(await stateButton(page, 'disable_account').count() === 0, `The ${label} account should not show disable`)
        assertSafe(await stateButton(page, 'reactivate_account').count() === 0, `The ${label} account should not show reactivate`)
        const denied = await prepareAction(context, target, 'suspend_account')
        await assertAdminDenial(denied, 422, 'ADMIN_TARGET_INELIGIBLE', `The ${label} registration denial`)
        const after = await readActionIntentEvidence(owner.id, target.id, 'suspend_account')
        assertSafe(after.total_count === 0, `The rejected ${label} action should create no registration`)
        const stateAfter = await readAccountState(target)
        assertAccountStateMatchesFixture(stateAfter, target, `The ${label} target after rejected registration`)
        assertSafe(stateAfter.assigned_role === stateBefore.assigned_role && stateAfter.status === stateBefore.status
          && stateAfter.email_verified === stateBefore.email_verified, `The rejected ${label} action should leave target state unchanged`)
        assertClean(diagnostics, `The ${label} account-detail view`)
      } finally {
        await page.close()
      }
    }
  })

  await t.test('Synthetic visible-focus revalidation closes confirmation and requires a fresh deliberate review', async t => {
    const owner = fixture('owner')
    const target = fixture('b04LostResponse')
    const actionCase = {
      fixture: 'b04LostResponse',
      action: 'suspend_account',
      button: 'admin-user-suspend-account',
      route: 'suspend',
      beforeStatus: 'active',
      afterStatus: 'suspended',
      consequence: 'suspend',
      auditAction: 'user_suspended',
    }
    const context = await makeContext('owner')
    t.after(() => context.close())

    const beforeState = await readAccountState(target)
    assertAccountStateMatchesFixture(beforeState, target, 'The no-submit revalidation target before confirmation')
    assertSafe(beforeState.status === 'active' && beforeState.email_verified,
      'The no-submit revalidation target should be eligible and active')
    const beforeLifecycle = await readActionIntentEvidence(owner.id, target.id, actionCase.action)
    const beforeProofs = await readActionProofCount(owner.id, target.id, actionCase.action)
    assertSafe(beforeLifecycle.total_count === 0, 'The no-submit target should have no prior lifecycle row')
    assertSafe(beforeProofs === 0, 'The no-submit target should have no prior action proof')

    const { page, diagnostics } = await openDetail(context, target.id, actionCase.button)
    t.after(() => page.close())
    const actionButton = stateButton(page, actionCase.action)
    assertSafe(await actionButton.count() === 1 && await actionButton.isEnabled(),
      'The active target action should be available after authority readiness')
    await actionButton.click()
    await page.getByTestId('admin-confirm-access-dialog').waitFor({ state: 'visible' })
    await assertReviewSummary(page, owner, target, actionCase, diagnostics)

    const fakePassword = 'b04-no-submit-password-sentinel'
    const fakeTotp = '000000'
    await page.getByTestId('admin-confirm-access-password').fill(fakePassword)
    await page.getByTestId('admin-confirm-access-totp').fill(fakeTotp)

    let releaseHeldContext
    const heldContextRead = new Promise(resolve => { releaseHeldContext = resolve })
    let signalContextHeld
    const contextRouteHeld = new Promise(resolve => { signalContextHeld = resolve })
    let signalHeldRouteSettled
    const heldRouteSettled = new Promise(resolve => { signalHeldRouteSettled = resolve })
    let heldContextResponseObserved
    let contextReadCount = 0
    let blockedMutationCount = 0
    let holdNextContextRead = true
    let heldRouteStarted = false
    const routeHandlerFailures = []
    const bffRouteMatcher = url => url.pathname.startsWith('/api/bff/admin/')
    const bffRouteHandler = async route => {
      const request = route.request()
      const url = new URL(request.url())
      let isHeldContextRoute = false
      try {
        if (request.method() !== 'GET') {
          blockedMutationCount++
          await route.abort('blockedbyclient')
          return
        }
        if (url.pathname === '/api/bff/admin/context' && holdNextContextRead) {
          holdNextContextRead = false
          isHeldContextRoute = true
          heldRouteStarted = true
          contextReadCount++
          signalContextHeld()
          await heldContextRead
        }
        await route.continue()
      } catch (error) {
        routeHandlerFailures.push(error)
      } finally {
        if (isHeldContextRoute) signalHeldRouteSettled()
      }
    }

    const contextReadCountBeforeFocus = diagnostics.requests.filter(request =>
      request.method === 'GET' && request.path === '/api/bff/admin/context').length
    const terminalContextReadCountBeforeFocus = diagnostics.finishedRequests.filter(request =>
      request.method === 'GET' && request.path === '/api/bff/admin/context').length
      + diagnostics.failedRequests.filter(request =>
        request.method === 'GET' && request.path === '/api/bff/admin/context').length
    assertSafe(contextReadCountBeforeFocus === terminalContextReadCountBeforeFocus,
      'The focus probe should begin after all earlier browser context reads have settled')
    const lifecycleBeforeFocus = await capturePageLifecycleEvents(page)
    const priorLifecycleEvents = new Set((lifecycleBeforeFocus.recentEvents ?? []).map(event =>
      [event.type, event.elapsedMs, event.hidden, event.trusted, event.control].join('|')))
    const contextResponseStartIndex = diagnostics.responses.length
    const contextRequestObserved = page.waitForRequest(request => request.method() === 'GET'
      && new URL(request.url()).pathname === '/api/bff/admin/context', { timeout: 10_000 })
      .then(request => ({ request }), error => ({ error }))
    await page.route(bffRouteMatcher, bffRouteHandler)
    let testFailure
    const cleanupFailures = []
    try {
      await page.evaluate(() => window.dispatchEvent(new Event('focus')))
      const contextRequestResult = await contextRequestObserved
      assertSafe('request' in contextRequestResult,
        'Synthetic focus should issue the held administrative context request')
      const heldContextRequest = contextRequestResult.request
      heldContextResponseObserved = page.waitForResponse(response => response.request() === heldContextRequest,
        { timeout: 30_000 }).then(response => ({ response }), error => ({ error }))
      await waitForSignal(contextRouteHeld, 'The focus context read should be held before checking UI state')
      const focusTimeline = await capturePageLifecycleEvents(page)
      assertSafe(focusTimeline.recentEvents?.some(event => event.type === 'focus' && event.trusted === false),
        'The held revalidation should follow the intended synthetic browser focus event')
      const newVisibleRevalidationTriggers = (focusTimeline.recentEvents ?? []).filter(event =>
        !priorLifecycleEvents.has([event.type, event.elapsedMs, event.hidden, event.trusted, event.control].join('|'))
        && event.hidden === false && (event.type === 'focus' || event.type === 'visibilitychange'))
      assertSafe(newVisibleRevalidationTriggers.length === 1
        && newVisibleRevalidationTriggers[0]?.type === 'focus'
        && newVisibleRevalidationTriggers[0]?.trusted === false,
      'The held context request should follow the synthetic focus with no intervening revalidation trigger')
      assertSafe(contextReadCount === 1, 'The focus verifier should issue one held context read')

      await page.getByTestId('admin-user-revalidation-retry-notice').waitFor({ state: 'visible' })
      await page.getByTestId('admin-confirm-access-dialog').waitFor({ state: 'hidden' })
      const pendingDom = await page.evaluate(() => {
        const visible = testId => {
          const element = document.querySelector(`[data-testid="${testId}"]`)
          if (!(element instanceof Element)) return false
          const style = window.getComputedStyle(element)
          return element.getClientRects().length > 0 && style.display !== 'none'
            && style.visibility !== 'hidden' && element.getAttribute('aria-hidden') !== 'true'
        }
        const button = document.querySelector('[data-testid="admin-user-suspend-account"]')
        return {
          statusVisible: visible('admin-user-detail-status'),
          loadingVisible: visible('admin-user-detail-loading'),
          errorVisible: visible('admin-user-detail-error'),
          unavailableVisible: visible('admin-user-detail-unavailable'),
          retryNoticeVisible: visible('admin-user-revalidation-retry-notice'),
          dialogVisible: visible('admin-confirm-access-dialog'),
          summaryVisible: visible('admin-confirm-access-summary'),
          actionCount: document.querySelectorAll('[data-testid="admin-user-suspend-account"]').length,
          actionDisabled: button instanceof HTMLButtonElement ? button.disabled : null,
        }
      })
      assertSafe(!pendingDom.statusVisible && !pendingDom.errorVisible && !pendingDom.unavailableVisible,
        'The protected account snapshot should be absent while context revalidation is held')
      assertSafe(pendingDom.retryNoticeVisible === true,
        'The retry notice should remain visible while the target snapshot is absent')
      assertSafe(pendingDom.dialogVisible === false && pendingDom.summaryVisible === false,
        'The interrupted Confirm Access dialog and summary should be closed')
      assertSafe(pendingDom.actionCount === 0 || pendingDom.actionDisabled === true,
        'The account action should stay unavailable during revalidation')
      const credentialsCleared = await page.evaluate(() => {
        const password = document.querySelector('[data-testid="admin-confirm-access-password"]')
        const totp = document.querySelector('[data-testid="admin-confirm-access-totp"]')
        return (!(password instanceof HTMLInputElement) || password.value === '')
          && (!(totp instanceof HTMLInputElement) || totp.value === '')
      })
      assertSafe(credentialsCleared, 'Closing the modal should clear the synthetic password and authenticator code')

      const pendingDbState = await readAccountState(target)
      assertAccountStateMatchesFixture(pendingDbState, target, 'The target while revalidation is pending')
      const pendingLifecycle = await readActionIntentEvidence(owner.id, target.id, actionCase.action)
      const pendingProofs = await readActionProofCount(owner.id, target.id, actionCase.action)
      assertSafe(pendingLifecycle.total_count === 0 && pendingProofs === 0,
        'Opening and closing Confirm Access should create no operation or proof')

      releaseHeldContext()
      const heldContextResponseResult = await heldContextResponseObserved
      assertSafe('response' in heldContextResponseResult,
        'The held focus-verification context request should complete after release')
      const heldContextResponse = heldContextResponseResult.response
      assertSafe(heldContextResponse.status() === 200,
        'The held focus-verification context request should return 200 after release')
      await waitForAdminAuthorityAndTarget(page, actionCase.button)
      await page.getByTestId('admin-confirm-access-dialog').waitFor({ state: 'hidden' })
      const readyDom = await page.evaluate(() => ({
        retryNoticeVisible: (() => {
          const element = document.querySelector('[data-testid="admin-user-revalidation-retry-notice"]')
          if (!(element instanceof Element)) return false
          const style = window.getComputedStyle(element)
          return element.getClientRects().length > 0 && style.display !== 'none'
            && style.visibility !== 'hidden' && element.getAttribute('aria-hidden') !== 'true'
        })(),
        statusText: document.querySelector('[data-testid="admin-user-detail-status"]')?.textContent ?? '',
      }))
      assertSafe(readyDom.statusText.includes(english.admin.users.statuses.active),
        'The fresh target read should retain the active status before another action click')
      assertSafe(readyDom.retryNoticeVisible === true,
        'The interrupted confirmation should leave the retry instruction visible until a new action is selected')
      assertSafe(await actionButton.isEnabled(), 'The action should be enabled only after fresh authority and target reads')

      await actionButton.click()
      await page.getByTestId('admin-confirm-access-dialog').waitFor({ state: 'visible' })
      await assertReviewSummary(page, owner, target, actionCase, diagnostics)
      await page.getByTestId('admin-user-revalidation-retry-notice').waitFor({ state: 'detached' })

      await page.getByTestId('admin-confirm-access-cancel').click()
      await page.getByTestId('admin-confirm-access-dialog').waitFor({ state: 'hidden' })
      const finalState = await readAccountState(target)
      assertAccountStateMatchesFixture(finalState, target, 'The no-submit revalidation target after review')
      const afterLifecycle = await readActionIntentEvidence(owner.id, target.id, actionCase.action)
      const afterProofs = await readActionProofCount(owner.id, target.id, actionCase.action)
      assertSafe(afterLifecycle.total_count === 0 && afterProofs === 0,
        'The revalidation review should leave operation and proof counts unchanged')
      assertSafe(blockedMutationCount === 0
        && diagnostics.requests.every(request => request.method === 'GET'),
      'The no-submit browser flow should issue no administrative mutation requests')
      const heldContextResponses = diagnostics.responses.slice(contextResponseStartIndex)
        .filter(response => response.method === 'GET' && response.path === '/api/bff/admin/context')
      assertSafe(heldContextResponses.length === 1 && heldContextResponses[0]?.status === 200,
        'Only the held focus-verification context request should complete successfully in this interval')
      assertClean(diagnostics, 'The no-submit focus revalidation and fresh review')
    } catch (error) {
      testFailure = error
    } finally {
      releaseHeldContext()
      if (heldRouteStarted) {
        try {
          await heldRouteSettled
          if (!heldContextResponseObserved) {
            cleanupFailures.push(new Error('The held context request has no matching response observer'))
          } else {
            const responseResult = await heldContextResponseObserved
            if ('error' in responseResult) cleanupFailures.push(responseResult.error)
            else if (responseResult.response.status() !== 200) {
              cleanupFailures.push(new Error('The held focus-verification context request did not return 200'))
            }
          }
        } catch (error) {
          cleanupFailures.push(error)
        }
      }
      cleanupFailures.push(...routeHandlerFailures)
      try {
        await page.unroute(bffRouteMatcher, bffRouteHandler)
      } catch (error) {
        cleanupFailures.push(error)
      }
    }
    if (testFailure && cleanupFailures.length) {
      throw new AggregateError([testFailure, ...cleanupFailures],
        'The focus revalidation assertion and route cleanup both failed')
    }
    if (testFailure) throw testFailure
    if (cleanupFailures.length === 1) throw cleanupFailures[0]
    if (cleanupFailures.length > 1) {
      throw new AggregateError(cleanupFailures, 'The focus revalidation route cleanup failed')
    }
  })

  await t.test('Owner confirms suspend, disable and both legal reactivation edges', async t => {
    const owner = fixture('owner')
    const context = await makeContext('owner')
    t.after(() => context.close())

    for (const actionCase of actionCases) {
      const target = fixture(actionCase.fixture)
      assertSafe(target.status === actionCase.beforeStatus, `The ${actionCase.fixture} account should start in the expected state`)
      const initialSessions = await readSessionEvidence(target)
      assertSafe(initialSessions.session_count === 1, `The ${actionCase.fixture} account should have its fixture session`)
      assertSafe(initialSessions.refresh_token_count >= 1, `The ${actionCase.fixture} account should have a persisted refresh row`)
      if (actionCase.beforeStatus === 'active') {
        assertSafe(initialSessions.live_session_count === 1, `The ${actionCase.fixture} session should be active before the action`)
        assertSafe(initialSessions.live_refresh_token_count >= 1, `The ${actionCase.fixture} refresh token should be active before the action`)
        assertSafe(await directMeStatus(context, target.access) === 200, `The ${actionCase.fixture} access token should work before the action`)
      } else {
        await assertStaleSessionBoundaries(context, target, actionCase.fixture, 'before reactivation')
      }

      const { page, diagnostics } = await openDetail(context, target.id, actionCase.button)
      try {
        if (actionCase.beforeStatus === 'active') {
          try {
            await stateButton(page, 'suspend_account').waitFor({ state: 'visible' })
          } catch (error) {
            const suspendFailure = await captureAccountActionAvailabilityFailureState(page, actionCase, target, diagnostics)
            emitSafeFailureDiagnostic('suspend-visibility', suspendFailure)
            if (error instanceof Error) {
              error.message = `${error.message} (failure=${JSON.stringify(suspendFailure)})`
            }
            throw error
          }
          try {
            await stateButton(page, 'disable_account').waitFor({ state: 'visible' })
          } catch (error) {
            const disableFailure = await captureAccountActionAvailabilityFailureState(page, actionCase, target, diagnostics)
            emitSafeFailureDiagnostic('disable-visibility', disableFailure)
            if (error instanceof Error) {
              error.message = `${error.message} (failure=${JSON.stringify(disableFailure)})`
            }
            throw error
          }
        } else {
          await stateButton(page, 'reactivate_account').waitFor({ state: 'visible' })
        }
        await page.getByTestId('admin-user-detail-status')
          .getByText(english.admin.users.statuses[actionCase.beforeStatus], { exact: true })
          .waitFor({ state: 'visible' })
        if (actionCase.beforeStatus === 'active') {
          const suspendCount = await stateButton(page, 'suspend_account').count()
          const suspendFailure = suspendCount === 1
            ? null
            : await captureAccountActionAvailabilityFailureState(page, actionCase, target, diagnostics)
          try {
            assertSafe(suspendCount === 1, 'Active accounts should offer suspension')
          } catch (error) {
            if (suspendFailure && error instanceof Error) {
              emitSafeFailureDiagnostic('suspend-count', suspendFailure)
              error.message = `${error.message} (failure=${JSON.stringify(suspendFailure)})`
            }
            throw error
          }
          const disableCount = await stateButton(page, 'disable_account').count()
          const disableFailure = disableCount === 1
            ? null
            : await captureAccountActionAvailabilityFailureState(page, actionCase, target, diagnostics)
          try {
            assertSafe(disableCount === 1, 'Active accounts should offer disabling')
          } catch (error) {
            if (disableFailure && error instanceof Error) {
              emitSafeFailureDiagnostic('disable-count', disableFailure)
              error.message = `${error.message} (failure=${JSON.stringify(disableFailure)})`
            }
            throw error
          }
          assertSafe(await stateButton(page, 'reactivate_account').count() === 0, 'Active accounts should not offer reactivation')
          assertSafe(!await page.getByTestId(actionCase.button).isDisabled(), 'The offered account-state action should be enabled after hydration')
        } else {
          assertSafe(await stateButton(page, 'suspend_account').count() === 0, 'Inactive accounts should not offer suspension')
          assertSafe(await stateButton(page, 'disable_account').count() === 0, 'Inactive accounts should not offer disabling')
          assertSafe(await stateButton(page, 'reactivate_account').count() === 1, 'Suspended and disabled accounts should offer reactivation')
          assertSafe(!await page.getByTestId(actionCase.button).isDisabled(), 'Reactivation should be enabled after hydration')
        }

        const submitted = await submitStateAction(page, owner, target, actionCase, diagnostics)
        const evidence = await readActionEvidence(target, owner, submitted.operationId, actionCase)
        assertSafe(evidence.account_status === actionCase.afterStatus, 'PostgreSQL should store the resulting account state')
        assertSafe(evidence.committed_count === 1, 'PostgreSQL should contain exactly one committed lifecycle row')
        assertSafe(evidence.success_audit_count === 1, 'PostgreSQL should contain exactly one matching success audit')
        assertSafe(evidence.consumed_proof_count === 1, 'PostgreSQL should show exactly one consumed confirmation proof')
        assertSafe(evidence.target_session_count === 1, 'The account session row should remain available for session-state verification')
        assertSafe(evidence.target_refresh_count >= 1, 'The account refresh row should remain available for authentication-boundary verification')
        assertSafe(evidence.action_lifecycle_count === 1, 'The Owner action should not create duplicate lifecycle registrations')

        const resultingSessions = await readSessionEvidence(target)
        assertSafe(resultingSessions.session_count === 1, 'The account session readback should retain the exact fixture session')
        assertSafe(resultingSessions.refresh_token_count >= 1, 'The account session readback should retain its refresh rows')
        if (actionCase.beforeStatus === 'active') {
          await assertDirectAuthDenied(context, target.access, target.refresh, `The ${actionCase.afterStatus} account`)
        } else {
          await assertStaleSessionBoundaries(context, target, actionCase.fixture, 'after reactivation')
        }
        assertClean(diagnostics, 'The Owner account-state transition')
      } finally {
        await page.close()
      }
    }
  })

  await t.test('A lost suspend response reconciles the original operation without replay', { timeout: 180_000 }, async t => {
    const owner = fixture('owner')
    const target = fixture('b04LostResponse')
    const actionCase = {
      fixture: 'b04LostResponse',
      action: 'suspend_account',
      button: 'admin-user-suspend-account',
      route: 'suspend',
      beforeStatus: 'active',
      afterStatus: 'suspended',
      consequence: 'suspend',
      auditAction: 'user_suspended',
    }
    const context = await makeContext('owner')
    t.after(() => context.close())
    const beforeState = await readAccountState(target)
    assertAccountStateMatchesFixture(beforeState, target, 'The lost-response target before dispatch')
    assertSafe(beforeState.status === 'active' && beforeState.email_verified, 'The lost-response target should be eligible')
    const initialSessions = await readSessionEvidence(target)
    assertSafe(initialSessions.session_count === 1 && initialSessions.live_session_count === 1,
      'The lost-response target should start with its single live fixture session')
    assertSafe(initialSessions.refresh_token_count === 1 && initialSessions.live_refresh_token_count === 1,
      'The lost-response target should start with its single live fixture refresh token')
    const beforeLifecycle = await readActionIntentEvidence(owner.id, target.id, actionCase.action)
    assertSafe(beforeLifecycle.total_count === 0, 'The lost-response target should have no prior suspend operation')

    const { page, diagnostics } = await openDetail(context, target.id, actionCase.button)
    t.after(() => page.close())
    assertSafe(await stateButton(page, actionCase.action).count() === 1, 'The active recovery target should offer suspension')
    await page.getByTestId(actionCase.button).click()
    await page.getByTestId('admin-confirm-access-dialog').waitFor()
    await assertReviewSummary(page, owner, target, actionCase)
    const factors = await fillConfirmation(page, owner)

    let operationReference
    let interceptedEffectCount = 0
    let deliveredEffectReceipt
    let resolveDeliveredEffect
    let rejectDeliveredEffect
    const deliveredEffectPromise = new Promise((resolve, reject) => {
      resolveDeliveredEffect = resolve
      rejectDeliveredEffect = reject
    })
    const registrationPath = '/api/bff/admin/operation-references'
    const effectPath = `/api/bff/admin/users/${target.id}/${actionCase.route}`
    const registrationPromise = page.waitForResponse(response => responsePath(response) === registrationPath
      && new URL(response.url()).search === '?version=2' && response.request().method() === 'POST')
    const statusResponsePromise = page.waitForResponse(response => {
      const url = new URL(response.url())
      return response.request().method() === 'GET'
        && url.pathname.startsWith('/api/bff/admin/operations/') && url.search === '?version=2'
    }, { timeout: 90_000 })

    await page.route(url => url.pathname === registrationPath && url.search === '?version=2', async route => {
      const intent = route.request().postDataJSON()
      assertStateIntent(intent, target, actionCase.action, 'The lost-response registration should bind the active target snapshot')
      const response = await route.fetch()
      assertSafe(response.status() === 200, 'The lost-response operation should register successfully')
      operationReference = await response.json()
      assertReference(operationReference)
      await route.fulfill({ response })
    })

    await page.route(url => url.pathname === effectPath && url.search === '?version=2', async route => {
      try {
        interceptedEffectCount++
        const payload = route.request().postDataJSON()
        assertSafe(interceptedEffectCount === 1, 'The account-state effect should be dispatched once')
        assertSafe(operationReference !== undefined, 'The effect should follow its registered operation reference')
        assertExactKeys(payload, ['operation_reference', 'expected_target', 'confirmation'],
          'The lost-response effect should include the reference, snapshot and confirmation')
        assertSafe(payload.operation_reference.operation_id === operationReference.operation_id,
          'The effect should use the originally registered operation ID')
        assertSafe(payload.operation_reference.tag === operationReference.tag,
          'The effect should use the originally registered operation tag')
        assertSafe(payload.expected_target.status === 'active', 'The effect should retain the original active target snapshot')
        assertExactKeys(payload.confirmation, ['password', 'totp_code'], 'The effect should carry only confirmation factors')
        assertSafe(payload.confirmation.password === factors.password && payload.confirmation.totp_code === factors.code,
          'The effect should use the entered confirmation factors')

        const response = await route.fetch()
        assertSafe(response.status() === 200, 'The server should commit the lost-response suspend before the browser connection is cut')
        deliveredEffectReceipt = await response.json()
        assertExactKeys(deliveredEffectReceipt, ['operation_id', 'outcome'], 'The server receipt should have the exact committed shape')
        assertSafe(deliveredEffectReceipt.operation_id === operationReference.operation_id
          && deliveredEffectReceipt.outcome === 'committed', 'The server should commit the originally registered operation')
        resolveDeliveredEffect({ status: response.status(), receipt: deliveredEffectReceipt })
        await route.abort('failed')
      } catch (error) {
        rejectDeliveredEffect(error)
        await route.abort('failed').catch(() => {})
      }
    })

    await page.getByTestId('admin-confirm-access-submit').click()
    const registrationResponse = await registrationPromise
    assertSafe(registrationResponse.status() === 200, 'The browser should receive the original operation registration')
    const registrationIntent = registrationResponse.request().postDataJSON()
    assertStateIntent(registrationIntent, target, actionCase.action, 'The browser registration should retain the exact expected target')
    assertReference(await registrationResponse.json())

    const delivery = await deliveredEffectPromise
    assertSafe(delivery.status === 200 && delivery.receipt.operation_id === operationReference.operation_id,
      'The committed effect should be observed at the network interception boundary')
    const statusResponse = await statusResponsePromise
    assertSafe(statusResponse.status() === 200, 'The browser should recover operation state through its status request')
    const statusUrl = new URL(statusResponse.url())
    assertSafe(statusUrl.pathname === `/api/bff/admin/operations/${operationReference.operation_id}`
      && statusUrl.search === '?version=2' && statusResponse.request().method() === 'GET',
    'The browser should query status for the same original operation ID')
    const status = await statusResponse.json()
    assertExactKeys(status, ['operation_id', 'outcome'], 'The authoritative recovered status should have the exact shape')
    assertSafe(status.operation_id === operationReference.operation_id && status.outcome === 'committed',
      'The browser should recover the committed result for the original operation')

    const statusRow = page.locator(`[data-testid="admin-operation-status-panel"] li[data-operation-id="${operationReference.operation_id}"]`)
    await statusRow.waitFor({ state: 'visible', timeout: 30_000 })
    await statusRow.getByText(english.admin.operationStatus.outcomes.committed, { exact: true }).waitFor()
    await page.getByTestId('admin-user-detail-status').getByText(english.admin.users.statuses.suspended, { exact: true }).waitFor()
    await page.getByTestId('admin-confirm-access-dialog').waitFor({ state: 'detached' })
    assertSafe(await stateButton(page, 'suspend_account').count() === 0,
      'The recovered suspended account should no longer offer suspend')
    assertSafe(await stateButton(page, 'disable_account').count() === 0,
      'The recovered suspended account should no longer offer disable')
    assertSafe(await stateButton(page, 'reactivate_account').count() === 1,
      'The recovered suspended account should offer only reactivation')
    await assertCredentialSurfacesClear(page, factors)

    assertSafe(interceptedEffectCount === 1, 'The original effect should not be replayed')
    assertSafe(diagnostics.requests.filter(item => item.method === 'POST' && item.path === registrationPath).length === 1,
      'The browser should register the operation exactly once')
    assertSafe(diagnostics.requests.filter(item => item.method === 'POST' && item.path === effectPath).length === 1,
      'The browser should dispatch the account-state effect exactly once')
    assertSafe(diagnostics.responses.filter(item => item.method === 'POST' && item.path === effectPath).length === 0,
      'The browser should not receive the intentionally lost effect response')
    assertSafe(diagnostics.failedRequests.filter(item => item.method === 'POST' && item.path === effectPath
      && item.search === '?version=2').length === 1, 'The browser should observe exactly one lost effect response')

    const evidence = await readActionEvidence(target, owner, operationReference.operation_id, actionCase)
    assertSafe(evidence.account_status === 'suspended' && evidence.committed_count === 1,
      'PostgreSQL should contain the committed account state and lifecycle row')
    assertSafe(evidence.success_audit_count === 1 && evidence.consumed_proof_count === 1,
      'PostgreSQL should contain the matching success audit and consumed proof exactly once')
    assertSafe(evidence.action_lifecycle_count === 1, 'Recovery should preserve a single lifecycle operation')
    const resultingSessions = await readSessionEvidence(target)
    assertSafe(resultingSessions.session_count === initialSessions.session_count
      && resultingSessions.live_session_count === initialSessions.live_session_count,
    'The committed status change should preserve the target session rows')
    assertSafe(resultingSessions.refresh_token_count === initialSessions.refresh_token_count
      && resultingSessions.live_refresh_token_count === initialSessions.live_refresh_token_count,
    'The committed status change should preserve the target refresh rows')
    await waitForRefreshRateLimitWindow()
    await assertDirectAuthDenied(context, target.access, target.refresh, 'The suspended lost-response target')
    const sessionsAfterDeniedCredentials = await readSessionEvidence(target)
    assertSafe(sessionsAfterDeniedCredentials.session_count === initialSessions.session_count
      && sessionsAfterDeniedCredentials.live_session_count === initialSessions.live_session_count,
    'Rejected suspended credentials should not create or alter target sessions')
    assertSafe(sessionsAfterDeniedCredentials.refresh_token_count === initialSessions.refresh_token_count
      && sessionsAfterDeniedCredentials.live_refresh_token_count === initialSessions.live_refresh_token_count,
    'Rejected suspended credentials should not create or alter target refresh rows')
    const afterLifecycle = await readActionIntentEvidence(owner.id, target.id, actionCase.action)
    assertSafe(afterLifecycle.total_count === 1 && afterLifecycle.committed_count === 1,
      'Recovery should leave only the original committed registration')
    assertClean(diagnostics, 'The lost account-state response and recovery', null, {
      origin: webOrigin,
      path: effectPath,
      search: '?version=2',
    })
  })

  await t.test('A changed target returns 409, clears stale intent and records no successful effect', async t => {
    const owner = fixture('owner')
    const target = fixture('b04Conflict')
    assertSafe(target.status === 'active', 'The race target should begin active')
    const context = await makeContext('owner')
    t.after(() => context.close())
    const beforeLifecycle = await readActionIntentEvidence(owner.id, target.id, 'suspend_account')
    assertSafe(beforeLifecycle.total_count === 0, 'The conflict target should have no prior suspend lifecycle rows')
    const { page, diagnostics } = await openDetail(context, target.id, 'admin-user-suspend-account')
    t.after(() => page.close())

    let operationId
    let operationReference
    let changedRows = 0
    await page.route(url => url.pathname === '/api/bff/admin/operation-references'
      && url.search === '?version=2', async route => {
      const requestIntent = route.request().postDataJSON()
      assertStateIntent(requestIntent, target, 'suspend_account', 'The conflict registration should bind the original active snapshot')
      const response = await route.fetch()
      assertSafe(response.status() === 200, 'The operation should register before the concurrent target change')
      operationReference = await response.json()
      assertReference(operationReference)
      operationId = operationReference.operation_id
      const update = await setup.query(
        `UPDATE public.users SET status = 'suspended' WHERE id = $1 AND status = 'active'`,
        [target.id],
      )
      changedRows = update.rowCount
      assertSafe(changedRows === 1, 'The isolated target status should change after registration')
      await route.fulfill({ response })
    })

    await page.getByTestId('admin-user-suspend-account').click()
    await page.getByTestId('admin-confirm-access-dialog').waitFor()
    await assertReviewSummary(page, owner, target, actionCases[0], diagnostics)
    await fillConfirmation(page, owner)
    const effectPath = `/api/bff/admin/users/${target.id}/suspend`
    const effectPromise = page.waitForResponse(response =>
      responsePath(response) === effectPath
        && new URL(response.url()).search === '?version=2'
        && response.request().method() === 'POST',
    )
    await page.getByTestId('admin-confirm-access-submit').click()
    const effectResponse = await effectPromise
    assertSafe(effectResponse.status() === 409, 'The Rust effect should reject the stale target state')
    await assertAdminDenial(effectResponse, 409, 'ADMIN_STATE_CONFLICT', 'The stale effect rejection')
    assertSafe(changedRows === 1 && typeof operationId === 'string', 'The registered intent should have a concurrent state change')
    await page.getByTestId('admin-account-action-review-notice').waitFor()
    await page.getByTestId('admin-confirm-access-dialog').waitFor({ state: 'detached' })
    await page.getByTestId('admin-user-detail-status').getByText(english.admin.users.statuses.suspended, { exact: true }).waitFor()
    assertSafe(await stateButton(page, 'suspend_account').count() === 0, 'The fresh suspended state should clear the old suspend control')
    assertSafe(await stateButton(page, 'disable_account').count() === 0, 'The fresh suspended state should clear the old disable control')
    assertSafe(await stateButton(page, 'reactivate_account').count() === 1, 'The fresh suspended state should expose only reactivation')

    const effectPayload = effectResponse.request().postDataJSON()
    assertExactKeys(effectPayload, ['operation_reference', 'expected_target', 'confirmation'], 'The conflicted effect should carry only reference, snapshot and confirmation')
    assertSafe(effectPayload.operation_reference.operation_id === operationId, 'The rejected effect should use the registered operation ID')
    assertSafe(effectPayload.operation_reference.tag === operationReference.tag, 'The rejected effect should use the registered tag')
    assertSafe(effectPayload.expected_target.status === 'active', 'The rejected effect should retain its stale active snapshot')

    const evidence = await readActionEvidence(target, owner, operationId, actionCases[0])
    assertSafe(evidence.account_status === 'suspended', 'PostgreSQL should retain only the concurrent target status change')
    assertSafe(evidence.committed_count === 0, 'The stale operation should have no committed lifecycle row')
    assertSafe(evidence.success_audit_count === 0, 'The stale operation should have no success audit')
    assertSafe(evidence.consumed_proof_count === 0, 'The stale operation should not consume a confirmation proof')
    assertSafe(evidence.action_lifecycle_count === 1, 'The conflict should retain one registered operation without dispatching another')
    const pending = await readActionIntentEvidence(owner.id, target.id, 'suspend_account')
    assertSafe(pending.total_count === 1 && pending.prepared_count === 1 && pending.committed_count === 0, 'The stale operation should remain prepared for authoritative reconciliation')
    assertSafe(diagnostics.requests.filter(item => item.method === 'POST' && item.path === effectPath).length === 1, 'The stale effect should be dispatched exactly once')
    assertClean(diagnostics, 'The stale account-state conflict', {
      origin: webOrigin,
      path: effectPath,
      search: '?version=2',
    })
  })
})
