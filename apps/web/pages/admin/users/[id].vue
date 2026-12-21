<script setup lang="ts">
import { setResponseStatus } from 'h3'
import { isAdminUuid } from '~/utils/admin-id'
import { adminUsersLocationQuery, parseAdminUsersQuery } from '~/utils/admin-users-query'
import UserSessions from '~/components/admin/UserSessions.vue'
import AdminConfirmAccessModal from '~/components/admin/AdminConfirmAccessModal.vue'
import type { AdminAssignedRole, AdminExpectedTarget, AdminMutationIntent } from '~/server/utils/admin-mutation-contract'
import { createAdminAccountStateIntent, getAdminAccountStateActions, type AdminAccountStateAction } from '~/utils/admin-account-actions'
import { getAdminConfirmationAuthoritySignature } from '~/utils/admin-confirmation-authority'
import { createAdminRoleChangeIntent, getAdminRoleChoices } from '~/utils/admin-role-actions'
import { createAdminEmailIntent, getAdminEmailActions } from '~/utils/admin-email-actions'

definePageMeta({
  middleware: 'admin',
  layout: 'authenticated',
  adminSection: 'users',
  key: route => route.path,
})

const route = useRoute()
const { t } = useI18n()
const userId = typeof route.params.id === 'string' ? route.params.id : ''
const validUserId = isAdminUuid(userId)
const listQuery = computed(() => adminUsersLocationQuery(parseAdminUsersQuery(route.query)))
const user = validUserId ? useAdminUser(userId) : null
const {
  context: adminContext,
  revalidationPending,
  revalidationInterrupted,
  markRevalidationInterrupted,
  clearRevalidationInterrupted,
} = useAdminContext()
const { data: authSession, status: authStatus } = useAuth()
const canViewSessions = computed(() => adminContext.value?.capabilities.includes('view_third_party_sessions') ?? false)
const mounted = ref(false)
onMounted(() => { mounted.value = true })
const authoritySignature = computed(() => getAdminConfirmationAuthoritySignature(
  authStatus.value,
  authSession.value,
  adminContext.value,
))
const sessionExpectedTarget = shallowRef<AdminExpectedTarget | null>(null)
watch([() => user?.data.value, () => user?.error.value], ([target, error]) => {
  if (error !== null && error !== undefined) {
    sessionExpectedTarget.value = null
    return
  }
  if (!target) return
  if (target.user_id !== userId || !target.available_actions.includes('revoke_session')) {
    sessionExpectedTarget.value = null
    return
  }
  sessionExpectedTarget.value = {
    assigned_role: target.assigned_role,
    status: target.status,
    email_verified: target.email_verified,
    email: target.email,
  }
}, { immediate: true })
const manageSessionsEnabled = computed(() => Boolean(mounted.value && authoritySignature.value
  && sessionExpectedTarget.value
  && (adminContext.value?.effective_role === 'owner' || adminContext.value?.effective_role === 'admin')
  && adminContext.value.capabilities.includes('revoke_third_party_sessions')
  && adminContext.value.available_operations.includes('revoke_session')))
const administrativeActionsReady = computed(() => Boolean(mounted.value && authoritySignature.value
  && !revalidationPending.value && !user?.pending.value))
const roleChoices = computed(() => user?.data.value ? getAdminRoleChoices(user.data.value) : [])
const roleChangeAvailable = computed(() => user?.data.value?.available_actions.includes('change_role') === true
  && roleChoices.value.length > 0)
const canChangeRole = computed(() => administrativeActionsReady.value && roleChangeAvailable.value
  && adminContext.value?.effective_role === 'owner'
  && adminContext.value.available_operations.includes('change_role'))
const showPromotionEligibility = computed(() => {
  const target = user?.data.value
  return administrativeActionsReady.value
    && !revalidationInterrupted.value
    && !user?.error.value
    && target?.user_id === userId
    && target.assigned_role === 'user'
    && !target.available_actions.includes('change_role')
    && adminContext.value?.effective_role === 'owner'
    && adminContext.value.available_operations.includes('change_role')
})
const accountStateActions = computed(() => user?.data.value
  ? getAdminAccountStateActions(user.data.value, user.data.value.available_actions)
  : [])
const emailActions = computed(() => user?.data.value && adminContext.value
  ? getAdminEmailActions(user.data.value, adminContext.value.available_operations)
  : [])
const selectedRole = ref<AdminAssignedRole | ''>('')
const roleReviewNotice = ref(false)
const accountActionReviewNotice = ref(false)
const revalidationRetryNotice = ref(false)
const showRevalidationRetryNotice = computed(() => revalidationRetryNotice.value
  || revalidationPending.value
  || (mounted.value && (roleChangeAvailable.value || accountStateActions.value.length > 0 || emailActions.value.length > 0)
    && !administrativeActionsReady.value))
watch(() => user?.data.value, target => {
  if (target && selectedRole.value && !getAdminRoleChoices(target).includes(selectedRole.value)) {
    selectedRole.value = ''
  }
})
const actionIntent = shallowRef<AdminMutationIntent | null>(null)
watch(revalidationPending, pending => {
  if (pending && actionIntent.value) {
    revalidationRetryNotice.value = true
    markRevalidationInterrupted()
  }
}, { flush: 'sync' })
const canConfirmAction = computed(() => {
  const intent = actionIntent.value
  const target = user?.data.value
  const expected = intent?.expected_target
  return Boolean(administrativeActionsReady.value
    && intent && expected && target && target.user_id === intent.target_user_id
    && target.assigned_role === expected.assigned_role && target.status === expected.status
    && target.email_verified === expected.email_verified && target.email === expected.email
    && target.available_actions.includes(intent.action)
    && (intent.action !== 'change_role' || adminContext.value?.effective_role === 'owner')
    && adminContext.value?.available_operations.includes(intent.action))
})

function closeActionConfirmation() {
  if (actionIntent.value && !administrativeActionsReady.value) revalidationRetryNotice.value = true
  actionIntent.value = null
}

function refreshActionTarget() {
  selectedRole.value = ''
  if (actionIntent.value?.action === 'change_role') roleReviewNotice.value = true
  if (actionIntent.value?.action === 'suspend_account'
    || actionIntent.value?.action === 'disable_account'
    || actionIntent.value?.action === 'reactivate_account') accountActionReviewNotice.value = true
  void user?.refresh()
}

function beginRoleChange() {
  const target = user?.data.value
  const context = adminContext.value
  if (!administrativeActionsReady.value || !target || !context) {
    revalidationRetryNotice.value = true
    return
  }
  if (!roleChangeAvailable.value || !selectedRole.value) return
  if (context.effective_role !== 'owner' || !context.available_operations.includes('change_role')) {
    revalidationRetryNotice.value = true
    return
  }
  const intent = createAdminRoleChangeIntent(target, selectedRole.value)
  if (intent) {
    roleReviewNotice.value = false
    accountActionReviewNotice.value = false
    revalidationRetryNotice.value = false
    clearRevalidationInterrupted()
    actionIntent.value = intent
  }
}

function beginAccountStateAction(action: AdminAccountStateAction) {
  const target = user?.data.value
  const context = adminContext.value
  if (!administrativeActionsReady.value || !target || !context) {
    revalidationRetryNotice.value = true
    return
  }

  const intent = createAdminAccountStateIntent(target, action, context.available_operations)
  if (intent) {
    roleReviewNotice.value = false
    accountActionReviewNotice.value = false
    revalidationRetryNotice.value = false
    clearRevalidationInterrupted()
    actionIntent.value = intent
  } else {
    revalidationRetryNotice.value = true
  }
}

function beginEmailAction(action: 'send_password_recovery_email' | 'resend_email_verification') {
  const target = user?.data.value
  const context = adminContext.value
  if (!administrativeActionsReady.value || !target || !context) {
    revalidationRetryNotice.value = true
    return
  }

  const intent = createAdminEmailIntent(target, action, context.available_operations)
  if (intent) {
    roleReviewNotice.value = false
    accountActionReviewNotice.value = false
    revalidationRetryNotice.value = false
    clearRevalidationInterrupted()
    actionIntent.value = intent
  } else {
    revalidationRetryNotice.value = true
  }
}

function emailActionEnabled(action: 'send_password_recovery_email' | 'resend_email_verification') {
  return administrativeActionsReady.value && adminContext.value?.available_operations.includes(action) === true
}

function accountStateActionEnabled(action: AdminAccountStateAction) {
  return administrativeActionsReady.value && adminContext.value?.available_operations.includes(action) === true
}

if (import.meta.server) {
  const event = useRequestEvent()
  await user?.ready
  if (event && (!validUserId || user?.error.value === 404)) setResponseStatus(event, 404)
}

function roleLabel(role: 'user' | 'support' | 'admin') {
  return t(`admin.users.roles.${role}`)
}

function statusLabel(status: 'active' | 'pending_verification' | 'disabled' | 'locked' | 'suspended') {
  return t(`admin.users.statuses.${status}`)
}
</script>

<template>
  <main
    data-testid="admin-user-detail-page"
    class="min-w-0 space-y-6 text-[var(--color-foreground)]"
  >
    <AdminConfirmAccessModal
      :intent="actionIntent"
      :enabled="canConfirmAction"
      :lifecycle-version="2"
      :conflict-requires-review="actionIntent?.action === 'change_role'
        || actionIntent?.action === 'suspend_account'
        || actionIntent?.action === 'disable_account'
        || actionIntent?.action === 'reactivate_account'"
      @close="closeActionConfirmation"
      @stale="refreshActionTarget"
    />
    <p
      v-if="showRevalidationRetryNotice && !revalidationInterrupted"
      data-testid="admin-user-revalidation-retry-notice"
      role="status"
      aria-live="polite"
      class="border border-[var(--color-border)] rounded-md px-5 py-3 text-sm text-[var(--color-warning-foreground)]"
    >
      {{ t('admin.users.detail.revalidationRetry') }}
    </p>
    <nav :aria-label="t('admin.users.detail.breadcrumbLabel')">
      <ol class="flex flex-wrap items-center gap-2 text-sm text-[var(--color-foreground-muted)]">
        <li>
          <NuxtLink
            data-testid="admin-user-detail-back"
            :to="{ path: '/admin/users', query: listQuery }"
            class="rounded-sm underline-offset-4 hover:text-[var(--color-foreground)] hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--color-focus)]"
          >
            {{ t('admin.users.title') }}
          </NuxtLink>
        </li>
        <li aria-hidden="true">/</li>
        <li aria-current="page" class="max-w-full truncate text-[var(--color-foreground)]">
          {{ user?.data.value?.email ?? t('admin.users.detail.title') }}
        </li>
      </ol>
    </nav>

    <header class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
      <div class="space-y-1">
        <h1 class="text-2xl font-semibold tracking-tight text-[var(--color-foreground)]">
          {{ t('admin.users.detail.title') }}
        </h1>
        <p class="max-w-2xl text-sm leading-6 text-[var(--color-foreground-muted)]">
          {{ t('admin.users.detail.description') }}
        </p>
      </div>
      <UButton
        v-if="user"
        data-testid="admin-user-detail-refresh"
        type="button"
        color="neutral"
        variant="outline"
        icon="i-lucide-refresh-cw"
        :loading="user.pending.value"
        :disabled="!mounted || user.pending.value"
        :aria-label="t('admin.users.actions.refresh')"
        class="min-h-11 shrink-0"
        @click="user.refresh"
      >
        {{ t('admin.users.actions.refresh') }}
      </UButton>
    </header>

    <section
      class="overflow-hidden rounded-xl border border-[var(--color-border)] bg-[var(--color-surface)]"
      :aria-label="t('admin.users.detail.accountSection')"
    >
      <div
        v-if="!validUserId"
        data-testid="admin-user-detail-unavailable"
        class="flex min-h-40 items-center px-5 py-8 text-sm text-[var(--color-foreground-muted)]"
        role="status"
      >
        {{ t('admin.users.detail.unavailable') }}
      </div>
      <div
        v-else-if="user?.pending.value"
        data-testid="admin-user-detail-loading"
        class="flex min-h-40 items-center justify-center gap-3 px-5 py-8 text-sm text-[var(--color-foreground-muted)]"
        role="status"
        aria-live="polite"
      >
        <UIcon name="i-lucide-loader-circle" class="size-5 animate-spin motion-reduce:animate-none" aria-hidden="true" />
        <span>{{ t('admin.users.detail.loading') }}</span>
      </div>
      <div
        v-else-if="user?.error.value === 404"
        data-testid="admin-user-detail-unavailable"
        class="flex min-h-40 items-center px-5 py-8 text-sm text-[var(--color-foreground-muted)]"
        role="status"
      >
        {{ t('admin.users.detail.unavailable') }}
      </div>
      <div
        v-else-if="user && user.error.value !== null"
        data-testid="admin-user-detail-error"
        class="flex min-h-40 flex-col items-center justify-center gap-3 px-5 py-8 text-center"
        role="alert"
      >
        <UIcon name="i-lucide-circle-alert" class="size-6 text-[var(--color-error-foreground)]" aria-hidden="true" />
        <p class="max-w-xl text-sm text-[var(--color-foreground)]">
          {{ t('admin.users.detail.error') }}
        </p>
        <UButton
          type="button"
          color="neutral"
          variant="outline"
          :disabled="!mounted"
          class="min-h-11"
          @click="user?.refresh()"
        >
          {{ t('common.retry') }}
        </UButton>
      </div>
      <dl v-else-if="user?.data.value" class="divide-y divide-[var(--color-border)]">
        <div class="grid gap-1 px-5 py-4 sm:grid-cols-[minmax(10rem,0.4fr)_minmax(0,1fr)] sm:gap-6">
          <dt class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.users.columns.email') }}</dt>
          <dd data-testid="admin-user-detail-email" class="break-all text-sm font-medium text-[var(--color-foreground)]">
            {{ user.data.value.email }}
          </dd>
        </div>
        <div class="grid gap-1 px-5 py-4 sm:grid-cols-[minmax(10rem,0.4fr)_minmax(0,1fr)] sm:gap-6">
          <dt class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.users.columns.role') }}</dt>
          <dd data-testid="admin-user-detail-role" class="text-sm text-[var(--color-foreground)]">
            {{ roleLabel(user.data.value.assigned_role) }}
            <p v-if="showPromotionEligibility" class="mt-2 max-w-prose font-normal text-[var(--color-foreground-muted)]">
              {{ t('admin.users.detail.promotionEligibility') }}
            </p>
          </dd>
          <template v-if="roleChangeAvailable">
            <dt class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.users.detail.roleActions') }}</dt>
            <dd class="flex flex-col gap-3 sm:flex-row sm:items-center">
              <label class="sr-only" for="admin-user-role-select">{{ t('admin.users.detail.roleSelectLabel') }}</label>
              <select
                id="admin-user-role-select"
                v-model="selectedRole"
                data-testid="admin-user-role-select"
                :disabled="!canChangeRole"
                class="min-h-11 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-surface)] px-3 text-sm text-[var(--color-foreground)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--color-focus)] sm:max-w-xs"
              >
                <option value="" disabled>{{ t('admin.users.detail.roleSelectPlaceholder') }}</option>
                <option v-for="role in roleChoices" :key="role" :value="role">{{ roleLabel(role) }}</option>
              </select>
              <UButton
                data-testid="admin-user-role-change"
                type="button"
                color="primary"
                variant="solid"
                class="min-h-11"
                :disabled="!canChangeRole
                  || !selectedRole || !roleChoices.includes(selectedRole)"
                @click="beginRoleChange"
              >
                {{ t('admin.users.detail.changeRole') }}
              </UButton>
            </dd>
          </template>
        </div>
        <div class="grid gap-1 px-5 py-4 sm:grid-cols-[minmax(10rem,0.4fr)_minmax(0,1fr)] sm:gap-6">
          <dt class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.users.columns.status') }}</dt>
          <dd data-testid="admin-user-detail-status" class="text-sm text-[var(--color-foreground)]">
            {{ statusLabel(user.data.value.status) }}
          </dd>
        </div>
        <div v-if="accountStateActions.length" class="grid gap-1 px-5 py-4 sm:grid-cols-[minmax(10rem,0.4fr)_minmax(0,1fr)] sm:gap-6">
          <dt class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.users.detail.accountActions') }}</dt>
          <dd class="flex flex-col gap-2 sm:flex-row sm:flex-wrap">
            <UButton
              v-if="accountStateActions.includes('suspend_account')"
              data-testid="admin-user-suspend-account"
              type="button"
              color="error"
              variant="outline"
              class="min-h-11"
              :disabled="!accountStateActionEnabled('suspend_account')"
              @click="beginAccountStateAction('suspend_account')"
            >
              {{ t('admin.users.detail.suspendAccount') }}
            </UButton>
            <UButton
              v-if="accountStateActions.includes('disable_account')"
              data-testid="admin-user-disable-account"
              type="button"
              color="error"
              variant="outline"
              class="min-h-11"
              :disabled="!accountStateActionEnabled('disable_account')"
              @click="beginAccountStateAction('disable_account')"
            >
              {{ t('admin.users.detail.disableAccount') }}
            </UButton>
            <UButton
              v-if="accountStateActions.includes('reactivate_account')"
              data-testid="admin-user-reactivate-account"
              type="button"
              color="neutral"
              variant="outline"
              class="min-h-11"
              :disabled="!accountStateActionEnabled('reactivate_account')"
              @click="beginAccountStateAction('reactivate_account')"
            >
              {{ t('admin.users.detail.reactivateAccount') }}
            </UButton>
          </dd>
        </div>
        <div class="grid gap-1 px-5 py-4 sm:grid-cols-[minmax(10rem,0.4fr)_minmax(0,1fr)] sm:gap-6">
          <dt class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.users.columns.emailVerification') }}</dt>
          <dd data-testid="admin-user-detail-verification" class="text-sm text-[var(--color-foreground)]">
            {{ user.data.value.email_verified ? t('admin.users.verification.verified') : t('admin.users.verification.unverified') }}
          </dd>
        </div>
        <div v-if="emailActions.length" class="grid gap-1 px-5 py-4 sm:grid-cols-[minmax(10rem,0.4fr)_minmax(0,1fr)] sm:gap-6">
          <dt class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.users.detail.emailActions') }}</dt>
          <dd class="flex flex-col gap-2 sm:flex-row sm:flex-wrap">
            <UButton
              v-if="emailActions.includes('send_password_recovery_email')"
              data-testid="admin-user-password-recovery"
              type="button"
              color="neutral"
              variant="outline"
              class="min-h-11"
              :disabled="!emailActionEnabled('send_password_recovery_email')"
              @click="beginEmailAction('send_password_recovery_email')"
            >
              {{ t('admin.users.detail.sendPasswordRecovery') }}
            </UButton>
            <UButton
              v-if="emailActions.includes('resend_email_verification')"
              data-testid="admin-user-email-verification"
              type="button"
              color="neutral"
              variant="outline"
              class="min-h-11"
              :disabled="!emailActionEnabled('resend_email_verification')"
              @click="beginEmailAction('resend_email_verification')"
            >
              {{ t('admin.users.detail.resendEmailVerification') }}
            </UButton>
          </dd>
        </div>
      </dl>
      <p
        v-if="roleReviewNotice"
        data-testid="admin-user-role-review-notice"
        role="status"
        aria-live="polite"
        class="border-t border-[var(--color-border)] px-5 py-3 text-sm text-[var(--color-warning-foreground)]"
      >
        {{ t('admin.users.detail.roleReviewAgain') }}
      </p>
      <p
        v-if="accountActionReviewNotice"
        data-testid="admin-account-action-review-notice"
        role="status"
        aria-live="polite"
        class="border-t border-[var(--color-border)] px-5 py-3 text-sm text-[var(--color-warning-foreground)]"
      >
        {{ t('admin.users.detail.accountActionReviewAgain') }}
      </p>
    </section>

    <UserSessions
      v-if="validUserId && canViewSessions && user?.error.value !== 404"
      :key="userId"
      :user-id="userId"
      :manage-enabled="manageSessionsEnabled"
      :expected-target="sessionExpectedTarget ?? undefined"
    />
  </main>
</template>
