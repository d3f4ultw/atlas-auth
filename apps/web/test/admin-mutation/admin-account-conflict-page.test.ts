import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { createContext, runInContext } from 'node:vm'
import ts from 'typescript'
import * as vue from 'vue'
import { compileScript, parse } from 'vue/compiler-sfc'
import { isAdminUuid } from '../../utils/admin-id'
import { createAdminAccountStateIntent, getAdminAccountStateActions } from '../../utils/admin-account-actions'
import { getAdminConfirmationAuthoritySignature } from '../../utils/admin-confirmation-authority'
import { createAdminEmailIntent, getAdminEmailActions } from '../../utils/admin-email-actions'
import { createAdminRoleChangeIntent, getAdminRoleChoices } from '../../utils/admin-role-actions'
import { adminUsersLocationQuery, parseAdminUsersQuery } from '../../utils/admin-users-query'
import type { AdminMutationIntent } from '../../server/utils/admin-mutation-contract'

interface PageState {
  beginAccountStateAction: (action: 'suspend_account' | 'reactivate_account') => void
  refreshActionTarget: () => void
  closeActionConfirmation: () => void
  actionIntent: vue.Ref<AdminMutationIntent | null>
  canConfirmAction: vue.ComputedRef<boolean>
  accountActionReviewNotice: vue.Ref<boolean>
  accountStateActions: vue.ComputedRef<string[]>
  showPromotionEligibility: vue.ComputedRef<boolean>
  canChangeRole: vue.ComputedRef<boolean>
}

async function createAccountDetailFixture() {
  const source = readFileSync(new URL('../../pages/admin/users/[id].vue', import.meta.url), 'utf8')
  const { descriptor, errors } = parse(source)
  assert.deepEqual(errors, [])
  const script = compileScript(descriptor, { id: 'account-conflict-unit' }).content
    .replaceAll('import.meta.server', 'false')
  const compiled = ts.transpileModule(script, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText
  const userId = '00000000-0000-4000-8000-000000000123'
  const data = vue.ref({
    user_id: userId, email: 'target@example.test', assigned_role: 'user', status: 'active',
    email_verified: true, available_actions: ['suspend_account', 'disable_account'],
  })
  const context = vue.ref({
    actor_user_id: '00000000-0000-4000-8000-000000000001', assigned_role: 'admin', effective_role: 'owner',
    account_eligible: true, session_assurance: 'local_password_totp_current_epoch', capabilities: [],
    available_operations: ['suspend_account', 'disable_account', 'reactivate_account'],
  })
  let refreshCount = 0
  const pending = vue.ref(false)
  const error = vue.ref<Error | null>(null)
  const revalidationPending = vue.ref(false)
  const revalidationInterrupted = vue.ref(false)
  const modules: Record<string, unknown> = {
    vue,
    h3: { setResponseStatus() {} },
    '~/utils/admin-id': { isAdminUuid },
    '~/utils/admin-users-query': { adminUsersLocationQuery, parseAdminUsersQuery },
    '~/utils/admin-account-actions': { createAdminAccountStateIntent, getAdminAccountStateActions },
    '~/utils/admin-confirmation-authority': { getAdminConfirmationAuthoritySignature },
    '~/utils/admin-email-actions': { createAdminEmailIntent, getAdminEmailActions },
    '~/utils/admin-role-actions': { createAdminRoleChangeIntent, getAdminRoleChoices },
    '~/components/admin/UserSessions.vue': {},
    '~/components/admin/AdminConfirmAccessModal.vue': {},
  }
  const exports = {}
  const sandbox = createContext({
    exports,
    require(name: string) {
      assert.ok(Object.hasOwn(modules, name), `Unexpected component import: ${name}`)
      return modules[name]
    },
    definePageMeta() {},
    useRoute: () => ({ params: { id: userId }, query: {} }),
    useI18n: () => ({ t: (key: string) => key }),
    useAdminUser: () => ({ data, pending, error, refresh: () => { refreshCount++ } }),
    useAdminContext: () => ({ context, revalidationPending, revalidationInterrupted,
      markRevalidationInterrupted() {}, clearRevalidationInterrupted() {} }),
    useAuth: () => ({
      status: vue.ref('authenticated'),
      data: vue.ref({ user: { id: context.value.actor_user_id }, adminSessionContinuity: 'a'.repeat(43) }),
    }),
    computed: vue.computed, ref: vue.ref, shallowRef: vue.shallowRef, watch: vue.watch,
    onMounted: (callback: () => void) => callback(),
  })
  runInContext(compiled, sandbox)
  const component = (exports as { default: { setup: (props: object, context: object) => Promise<PageState> } }).default
  const scope = vue.effectScope()
  const state = await scope.run(() => component.setup({}, { expose() {} }))!
  return { state, scope, data, context, pending, error, revalidationPending, revalidationInterrupted,
    get refreshCount() { return refreshCount },
  }
}

test('account detail clears the old intent and refreshes the target after conflict', async () => {
  const fixture = await createAccountDetailFixture()
  const { state, scope, data } = fixture
  try {
    state.beginAccountStateAction('suspend_account')
    assert.equal(state.actionIntent.value?.action, 'suspend_account')
    assert.equal(state.canConfirmAction.value, true)

    // Match the modal's stale then close event sequence for a state conflict
    state.refreshActionTarget()
    state.closeActionConfirmation()
    assert.equal(fixture.refreshCount, 1)
    assert.equal(state.actionIntent.value, null)
    assert.equal(state.accountActionReviewNotice.value, true)
    assert.equal(state.canConfirmAction.value, false)

    data.value = { ...data.value, status: 'suspended', available_actions: ['reactivate_account'] }
    assert.deepEqual(state.accountStateActions.value, ['reactivate_account'])
    state.beginAccountStateAction('reactivate_account')
    assert.equal(state.accountActionReviewNotice.value, false)
    const nextIntent = state.actionIntent.value as AdminMutationIntent | null
    assert.equal(nextIntent?.action, 'reactivate_account')
    assert.equal(nextIntent?.expected_target.status, 'suspended')
  } finally {
    scope.stop()
  }
})

test('promotion guidance appears only for a fresh Owner viewing the matching ineligible User', async () => {
  const { state, scope, data, context, pending, error, revalidationPending, revalidationInterrupted }
    = await createAccountDetailFixture()
  try {
    assert.equal(state.showPromotionEligibility.value, false)
    context.value.available_operations.push('change_role')
    assert.equal(state.showPromotionEligibility.value, true)
    assert.equal(state.canChangeRole.value, false)

    for (const signal of [pending, revalidationPending, revalidationInterrupted]) {
      signal.value = true
      assert.equal(state.showPromotionEligibility.value, false)
      signal.value = false
    }
    error.value = new Error('synthetic detail load failure')
    assert.equal(state.showPromotionEligibility.value, false)
    error.value = null

    const targetId = data.value.user_id
    data.value.user_id = context.value.actor_user_id
    assert.equal(state.showPromotionEligibility.value, false)
    data.value.user_id = targetId

    for (const role of ['support', 'admin']) {
      context.value.effective_role = role
      assert.equal(state.showPromotionEligibility.value, false)
    }
    context.value.effective_role = 'owner'
    data.value.available_actions.push('change_role')
    assert.equal(state.showPromotionEligibility.value, false)
    assert.equal(state.canChangeRole.value, true)
  } finally {
    scope.stop()
  }
})
