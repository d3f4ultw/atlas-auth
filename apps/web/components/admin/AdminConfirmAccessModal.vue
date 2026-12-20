<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import type { AdminMutationIntent, AdminConfirmationCredentials } from '~/server/utils/admin-mutation-contract'
import type { AdminOperationStatus } from '~/shared/utils/admin-operation-status'
import { getAdminConfirmationAuthoritySignature } from '~/utils/admin-confirmation-authority'
import { adminActionErrorMessage, snapshotAdminMutationIntent } from '~/utils/admin-action-submission'

const props = defineProps<{
  intent: AdminMutationIntent | null
  sessionLabel?: string
  enabled: boolean
  lifecycleVersion?: 2
  conflictRequiresReview?: boolean
}>()

const emit = defineEmits<{
  close: []
  stale: []
  result: [status: AdminOperationStatus]
}>()

const { t } = useI18n()
const app = useNuxtApp()
const { data: authSession, status: authStatus } = useAuth()
const { submit } = useAdminActionSubmission({ lifecycleVersion: props.lifecycleVersion })

const currentIntent = ref<AdminMutationIntent | null>(null)
const password = ref('')
const totpCode = ref('')
const errorMessage = ref<string | null>(null)
const operationStatus = ref<AdminOperationStatus | null>(null)
const submitting = ref(false)
const submitLocked = ref(false)
const dispatchStarted = ref(false)
const needsReview = ref(false)
const locallyDismissed = ref(false)
const authorityAtReview = ref<string | null>(null)
const sessionLabelAtReview = ref<string | null>(null)
const passwordInput = ref<{ inputRef?: HTMLInputElement | null } | null>(null)
const focusOrigin = ref<HTMLElement | null>(null)
let attemptSequence = 0
let activeAttempt: { controller: AbortController, dispatched: boolean } | null = null

const actionLabels: Record<AdminMutationIntent['action'], string> = {
  change_role: 'roleChange',
  suspend_account: 'suspend',
  disable_account: 'disable',
  reactivate_account: 'reactivate',
  revoke_session: 'revokeSession',
  send_password_recovery_email: 'passwordRecoveryEmail',
  resend_email_verification: 'verificationEmail',
}

function readAuthoritySignature(): string | null {
  return getAdminConfirmationAuthoritySignature(
    authStatus.value,
    authSession.value,
    app.$admin.context.value,
  )
}

const authoritySignature = computed(readAuthoritySignature)
const modalOpen = computed({
  get: () => Boolean(currentIntent.value && props.enabled && !locallyDismissed.value),
  set: (open: boolean) => {
    if (!open) dismiss()
  },
})

const canSubmit = computed(() => Boolean(
  currentIntent.value && props.enabled && modalOpen.value && !submitting.value && !submitLocked.value
  && !needsReview.value && password.value.length > 0 && /^\d{6}$/.test(totpCode.value) && !operationStatus.value,
))

const modalTitle = computed(() => t('admin.confirmAccess.title'))
const modalDescription = computed(() => currentIntent.value
  ? t('admin.confirmAccess.description', { action: t(`admin.confirmAccess.actions.${actionLabels[currentIntent.value.action]}`) })
  : t('admin.confirmAccess.descriptionFallback'))

const actionConsequenceKey = computed(() => {
  if (!currentIntent.value) return ''
  return `admin.confirmAccess.consequences.${actionLabels[currentIntent.value.action]}`
})

const resultingAccountStatus = computed(() => {
  switch (currentIntent.value?.action) {
    case 'suspend_account': return 'suspended'
    case 'disable_account': return 'disabled'
    case 'reactivate_account': return 'active'
    default: return null
  }
})

const hasEmailAction = computed(() => currentIntent.value?.action === 'send_password_recovery_email'
  || currentIntent.value?.action === 'resend_email_verification')

const operationStatusMessage = computed(() => {
  const status = operationStatus.value
  if (!status) return null
  if (status.outcome === 'unknown') return t('admin.confirmAccess.status.unknown')
  if (status.outcome !== 'committed') return t(`admin.operationStatus.outcomes.${status.outcome}`)
  if (status.dispatch_state) return t(`admin.confirmAccess.status.dispatch.${status.dispatch_state}`)
  return t('admin.confirmAccess.status.committed')
})

function clearCredentials() {
  password.value = ''
  totpCode.value = ''
}

function stopAttemptBeforeDispatch() {
  const attempt = activeAttempt
  if (attempt && !attempt.dispatched) {
    attempt.controller.abort()
    attemptSequence++
  }
  activeAttempt = null
}

function resetPresentation() {
  clearCredentials()
  errorMessage.value = null
  operationStatus.value = null
  submitting.value = false
  submitLocked.value = false
  dispatchStarted.value = false
  needsReview.value = false
}

function normalizeSessionLabel(value: string | undefined): string | null {
  const label = value?.trim()
  return label ? label : null
}

function closeModal(stale = false) {
  if (locallyDismissed.value) return
  locallyDismissed.value = true
  clearCredentials()
  stopAttemptBeforeDispatch()
  if (stale) emit('stale')
  emit('close')
}

function dismiss() {
  closeModal()
}

function activateIntent(value: AdminMutationIntent | null) {
  stopAttemptBeforeDispatch()
  attemptSequence++
  resetPresentation()
  locallyDismissed.value = false
  currentIntent.value = null
  authorityAtReview.value = null
  sessionLabelAtReview.value = null

  if (!value) return
  if (!props.enabled) {
    locallyDismissed.value = true
    emit('close')
    return
  }

  const authority = readAuthoritySignature()
  if (!authority) {
    locallyDismissed.value = true
    emit('stale')
    emit('close')
    return
  }

  try {
    currentIntent.value = snapshotAdminMutationIntent(value)
    authorityAtReview.value = authority
    if (currentIntent.value.action === 'revoke_session') {
      sessionLabelAtReview.value = normalizeSessionLabel(props.sessionLabel)
    }
  } catch {
    locallyDismissed.value = true
    emit('stale')
    emit('close')
  }
}

watch(() => props.intent, () => {
  stopAttemptBeforeDispatch()
  attemptSequence++
}, { deep: true, flush: 'sync' })

watch(() => props.intent, activateIntent, { immediate: true, deep: true })

watch([authoritySignature, () => props.enabled], ([authority, enabled]) => {
  if (!currentIntent.value || locallyDismissed.value) return
  if (!enabled) {
    closeModal()
    return
  }
  if (!authority || authority !== authorityAtReview.value) closeModal(true)
}, { flush: 'sync' })

watch(() => normalizeSessionLabel(props.sessionLabel), (label) => {
  if (currentIntent.value?.action === 'revoke_session' && !locallyDismissed.value
    && label !== sessionLabelAtReview.value) closeModal(true)
}, { flush: 'sync' })

async function submitIntent() {
  if (!canSubmit.value || !currentIntent.value || !authorityAtReview.value) return

  const currentAuthority = readAuthoritySignature()
  if (!currentAuthority || currentAuthority !== authorityAtReview.value) {
    closeModal(true)
    return
  }

  let intentSnapshot: AdminMutationIntent
  try {
    intentSnapshot = snapshotAdminMutationIntent(currentIntent.value)
  } catch {
    closeModal(true)
    return
  }

  const credentials: AdminConfirmationCredentials = {
    password: password.value,
    totp_code: totpCode.value,
  }
  clearCredentials()
  errorMessage.value = null
  operationStatus.value = null
  submitLocked.value = true
  submitting.value = true
  dispatchStarted.value = false

  const attemptId = ++attemptSequence
  const attempt = { controller: new AbortController(), dispatched: false }
  activeAttempt = attempt

  try {
    const status = await submit(intentSnapshot, credentials, attempt.controller.signal, () => {
      attempt.dispatched = true
      dispatchStarted.value = true
    })
    if (attemptId !== attemptSequence || currentIntent.value === null || locallyDismissed.value) return
    operationStatus.value = status
    emit('result', status)
  } catch (error) {
    if (attemptId !== attemptSequence || attempt.controller.signal.aborted || locallyDismissed.value) return
    const suffix = adminActionErrorMessage(error)
    errorMessage.value = t(`admin.confirmAccess.errors.${suffix}`)
    if (suffix === 'stale' || suffix === 'ineligible') {
      needsReview.value = true
      emit('stale')
    }
    if (suffix === 'conflict' && props.conflictRequiresReview) {
      needsReview.value = true
      emit('stale')
      emit('close')
    }
  } finally {
    credentials.password = ''
    credentials.totp_code = ''
    if (attemptId === attemptSequence) {
      submitting.value = false
      submitLocked.value = false
      if (activeAttempt === attempt) activeAttempt = null
    }
  }
}

function focusPasswordField(event: Event) {
  focusOrigin.value = document.activeElement instanceof HTMLElement ? document.activeElement : null
  event.preventDefault()
  void nextTick(() => passwordInput.value?.inputRef?.focus())
}

function restoreFocus(event: Event) {
  event.preventDefault()
  void nextTick(() => {
    const origin = focusOrigin.value
    const originCanReceiveFocus = origin?.isConnected
      && !origin.matches(':disabled')
      && origin.getClientRects().length > 0
      && !origin.closest('[aria-hidden="true"]')
    if (originCanReceiveFocus && origin) {
      origin.focus()
      focusOrigin.value = null
      return
    }
    const candidates = [...document.querySelectorAll<HTMLElement>(
      'main button:not(:disabled), main a[href], main input:not(:disabled), main select:not(:disabled), main textarea:not(:disabled), main [tabindex]:not([tabindex="-1"])',
    )]
    candidates.find(candidate => candidate.getClientRects().length > 0
      && !candidate.closest('[aria-hidden="true"]'))?.focus()
    focusOrigin.value = null
  })
}

onBeforeUnmount(() => {
  clearCredentials()
  stopAttemptBeforeDispatch()
  attemptSequence++
})
</script>

<template>
  <UModal
    v-model:open="modalOpen"
    :title="modalTitle"
    :description="modalDescription"
    :content="{ onOpenAutoFocus: focusPasswordField, onCloseAutoFocus: restoreFocus }"
    :close="false"
    :ui="{
      overlay: 'bg-[var(--color-backdrop)]',
      content: 'bg-[var(--color-modal-surface)]',
      footer: 'justify-end',
    }"
  >
    <template #body>
      <div data-testid="admin-confirm-access-dialog" class="space-y-5" :aria-busy="submitting">
        <section
          v-if="currentIntent"
          data-testid="admin-confirm-access-summary"
          class="space-y-4 rounded-lg border border-[var(--color-border)] bg-[var(--color-surface)] p-4"
          :aria-label="t('admin.confirmAccess.summary')"
        >
          <dl class="grid gap-3 text-sm sm:grid-cols-2">
            <div class="min-w-0 sm:col-span-2">
              <dt class="text-[var(--color-foreground-muted)]">{{ t('admin.confirmAccess.target') }}</dt>
              <dd class="mt-1 break-all font-medium text-[var(--color-foreground)]">{{ currentIntent.expected_target.email }}</dd>
            </div>
            <template v-if="currentIntent.action !== 'revoke_session'">
              <div>
                <dt class="text-[var(--color-foreground-muted)]">{{ t('admin.confirmAccess.currentRole') }}</dt>
                <dd class="mt-1 font-medium text-[var(--color-foreground)]">{{ t(`admin.users.roles.${currentIntent.expected_target.assigned_role}`) }}</dd>
              </div>
              <div>
                <dt class="text-[var(--color-foreground-muted)]">{{ t('admin.confirmAccess.accountStatus') }}</dt>
                <dd class="mt-1 font-medium text-[var(--color-foreground)]">{{ t(`admin.users.statuses.${currentIntent.expected_target.status}`) }}</dd>
              </div>
              <div v-if="hasEmailAction">
                <dt class="text-[var(--color-foreground-muted)]">{{ t('admin.confirmAccess.emailVerification') }}</dt>
                <dd class="mt-1 font-medium text-[var(--color-foreground)]">
                  {{ t(`admin.users.verification.${currentIntent.expected_target.email_verified ? 'verified' : 'unverified'}`) }}
                </dd>
              </div>
            </template>
            <template v-if="currentIntent.action === 'change_role'">
              <div class="sm:col-span-2">
                <dt class="text-[var(--color-foreground-muted)]">{{ t('admin.confirmAccess.roleTransition') }}</dt>
                <dd class="mt-1 font-semibold text-[var(--color-foreground)]">
                  {{ t(`admin.users.roles.${currentIntent.parameters.previous_role}`) }}
                  <span aria-hidden="true">→</span>
                  {{ t(`admin.users.roles.${currentIntent.parameters.new_role}`) }}
                </dd>
              </div>
            </template>
            <div v-if="resultingAccountStatus" class="sm:col-span-2">
              <dt class="text-[var(--color-foreground-muted)]">{{ t('admin.confirmAccess.statusTransition') }}</dt>
              <dd class="mt-1 font-semibold text-[var(--color-foreground)]">
                {{ t(`admin.users.statuses.${currentIntent.expected_target.status}`) }}
                <span aria-hidden="true">→</span>
                {{ t(`admin.users.statuses.${resultingAccountStatus}`) }}
              </dd>
            </div>
            <div v-else-if="currentIntent.action === 'revoke_session'" class="sm:col-span-2">
              <dt class="text-[var(--color-foreground-muted)]">{{ t('admin.confirmAccess.selectedSession') }}</dt>
              <dd class="mt-1 font-medium text-[var(--color-foreground)]">
                {{ sessionLabelAtReview || t('admin.confirmAccess.sessionId', { id: currentIntent.parameters.management_id }) }}
              </dd>
            </div>
          </dl>

          <UAlert
            color="warning"
            variant="soft"
            icon="i-lucide-triangle-alert"
            :title="t(`admin.confirmAccess.actions.${actionLabels[currentIntent.action]}`)"
            :description="t(actionConsequenceKey)"
          />
        </section>

        <UAlert
          v-if="errorMessage"
          data-testid="admin-confirm-access-error"
          color="error"
          variant="soft"
          icon="i-lucide-circle-alert"
          role="alert"
          :title="t('admin.confirmAccess.errorTitle')"
          :description="errorMessage"
        />

        <div
          v-if="submitting"
          data-testid="admin-confirm-access-status"
          class="text-sm text-[var(--color-foreground-muted)]"
          role="status"
          aria-live="polite"
        >
          {{ t(dispatchStarted ? 'admin.confirmAccess.status.submittingEffect' : 'admin.confirmAccess.status.preparing') }}
        </div>
        <UAlert
          v-else-if="operationStatusMessage"
          data-testid="admin-confirm-access-status"
          :color="operationStatus?.outcome === 'committed' ? 'success' : 'warning'"
          variant="soft"
          :icon="operationStatus?.outcome === 'committed' ? 'i-lucide-circle-check' : 'i-lucide-circle-help'"
          role="status"
          aria-live="polite"
          :title="t(operationStatus?.outcome === 'unknown' ? 'admin.confirmAccess.status.unknownTitle' : 'admin.confirmAccess.status.title')"
          :description="operationStatusMessage"
        />

        <form id="admin-confirm-access-form" class="space-y-4" @submit.prevent="submitIntent">
          <UFormField :label="t('admin.confirmAccess.password')" name="admin-confirm-access-password" required>
            <UInput
              ref="passwordInput"
              v-model="password"
              data-testid="admin-confirm-access-password"
              class="w-full"
              type="password"
              autocomplete="current-password"
              maxlength="1024"
              required
              :disabled="submitting || Boolean(operationStatus)"
            />
          </UFormField>

          <UFormField :label="t('admin.confirmAccess.totp')" name="admin-confirm-access-totp" required>
            <UInput
              v-model="totpCode"
              data-testid="admin-confirm-access-totp"
              class="w-full font-mono tracking-[0.25em]"
              type="text"
              inputmode="numeric"
              pattern="[0-9]{6}"
              maxlength="6"
              autocomplete="one-time-code"
              autocapitalize="none"
              spellcheck="false"
              required
              :disabled="submitting || Boolean(operationStatus)"
            />
          </UFormField>
        </form>
      </div>
    </template>

    <template #footer>
      <UButton
        data-testid="admin-confirm-access-cancel"
        class="btn-dark-secondary min-h-11"
        type="button"
        color="neutral"
        variant="outline"
        @click="dismiss"
      >
        {{ t('admin.confirmAccess.cancel') }}
      </UButton>
      <UButton
        v-if="!operationStatus"
        data-testid="admin-confirm-access-submit"
        class="btn-cream min-h-11"
        type="submit"
        form="admin-confirm-access-form"
        :loading="submitting"
        :disabled="!canSubmit"
      >
        {{ t('admin.confirmAccess.confirm') }}
      </UButton>
      <UButton
        v-else
        data-testid="admin-confirm-access-submit"
        class="btn-cream min-h-11"
        type="button"
        @click="dismiss"
      >
        {{ t('admin.confirmAccess.done') }}
      </UButton>
    </template>
  </UModal>
</template>
