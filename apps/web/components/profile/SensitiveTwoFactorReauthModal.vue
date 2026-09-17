<script setup lang="ts">
import { nextTick, watch } from 'vue'
import { getBffErrorCode } from '~/composables/useAuthSessionLoss'
import type {
  SensitiveReauthFinalizeResponse,
  SensitiveTwoFactorAction,
} from '~/composables/useTwoFactor'

const open = defineModel<boolean>('open', { required: true })

const props = defineProps<{
  action: SensitiveTwoFactorAction
}>()

const emit = defineEmits<{
  completed: [result: SensitiveReauthFinalizeResponse]
  visitRequired: []
}>()

const {
  startSensitiveReauth,
  finalizeSensitiveReauth,
  cancelSensitiveReauth,
  startPasswordUpdateAccess,
  finalizePasswordUpdateAccess,
  cancelPasswordUpdateAccess,
} = useTwoFactor()
const { t } = useI18n()

type ModalStep = 'starting' | 'factor' | 'error'
type FactorMode = 'authenticator' | 'recovery'
type ErrorPhase = 'start' | 'factor'

const step = ref<ModalStep>('starting')
const errorPhase = ref<ErrorPhase>('start')
const factorMode = ref<FactorMode>('authenticator')
const recoveryCode = ref('')
const errorMessage = ref<string | null>(null)
const isFactorSubmitting = ref(false)
const challengeActive = ref(false)
const isClosing = ref(false)

const AUTHENTICATOR_CODE_LENGTH = 6
const authenticatorDigits = ref<string[]>(Array.from({ length: AUTHENTICATOR_CODE_LENGTH }, () => ''))
const authenticatorInputs = ref<Array<HTMLInputElement | null>>([])
const activeAuthenticatorIndex = ref(0)
const isAuthenticatorFocused = ref(false)
const closingModalTitle = ref<string | null>(null)
let authenticatorEditRevision = 0
let lastAutoSubmittedRevision = -1
let startRun = 0

const isStarting = computed(() => step.value === 'starting')
const isBusy = computed(() => isClosing.value || isStarting.value || isFactorSubmitting.value)
const isAuthenticatorMode = computed(() => factorMode.value === 'authenticator')
const hasValidAuthenticatorCode = computed(() => authenticatorDigits.value.join('').length === AUTHENTICATOR_CODE_LENGTH)
const hasValidRecoveryCode = computed(() => /^[a-zA-Z0-9]{10}$/.test(recoveryCode.value.trim()))
const isActionDisable = computed(() => props.action === 'disableTwoFactor')
const isPasswordUpdate = computed(() => props.action === 'accessPasswordUpdate')

const modalTitle = computed(() => (!open.value ? closingModalTitle.value : null) ?? (
  // Password-update verification is presented as one identity-confirmation
  // step; the factor label remains "Authentication code" inside the modal.
  isPasswordUpdate.value
    ? t('profile.authentication.twoFactor.reauth.title')
    : step.value === 'factor'
      ? t('profile.authentication.twoFactor.reauth.factorTitle')
      : t('profile.authentication.twoFactor.reauth.title')
))

const actionWarningTitle = computed(() => t(isActionDisable.value
  ? 'profile.authentication.twoFactor.disable.warningTitle'
  : 'profile.authentication.twoFactor.regenerate.warningTitle'))

const actionWarningDescription = computed(() => t(isActionDisable.value
  ? 'profile.authentication.twoFactor.disable.warningDescription'
  : 'profile.authentication.twoFactor.regenerate.warningDescription'))

const errorTitle = computed(() => t(errorPhase.value === 'factor'
  ? 'profile.authentication.twoFactor.reauth.factorErrorTitle'
  : 'profile.authentication.twoFactor.reauth.startErrorTitle'))

const errorMessageKeys: Record<string, string> = {
  UNAUTHORIZED: 'profile.authentication.twoFactor.errors.unauthorized',
  SESSION_EXPIRED: 'profile.authentication.twoFactor.errors.sessionExpired',
  SESSION_REVOKED: 'profile.authentication.twoFactor.errors.sessionRevoked',
  VALIDATION_ERROR: 'profile.authentication.twoFactor.errors.validation',
  TWO_FACTOR_VISIT_REQUIRED: 'profile.authentication.twoFactor.errors.visitRequired',
  RATE_LIMITED: 'profile.authentication.twoFactor.reauth.rateLimited',
  UPSTREAM_AUTH_ERROR: 'profile.authentication.twoFactor.errors.serviceUnavailable',
  NETWORK_ERROR: 'profile.authentication.twoFactor.errors.network',
  SERVER_ERROR: 'profile.authentication.twoFactor.errors.generic',
}

function getErrorMessage(error: unknown, fallbackKey: string): string {
  const code = getBffErrorCode(error)
  if (code && errorMessageKeys[code]) return t(errorMessageKeys[code])
  return t(fallbackKey)
}

function resetAuthenticatorCode(): void {
  authenticatorDigits.value = Array.from({ length: AUTHENTICATOR_CODE_LENGTH }, () => '')
  authenticatorInputs.value = []
  activeAuthenticatorIndex.value = 0
  isAuthenticatorFocused.value = false
  authenticatorEditRevision += 1
  lastAutoSubmittedRevision = -1
}

function resetSensitiveState(): void {
  step.value = 'starting'
  errorPhase.value = 'start'
  factorMode.value = 'authenticator'
  recoveryCode.value = ''
  errorMessage.value = null
  isFactorSubmitting.value = false
  challengeActive.value = false
  resetAuthenticatorCode()
}

function beginClosing(): void {
  closingModalTitle.value = modalTitle.value
  isClosing.value = true
  startRun += 1
  challengeActive.value = false
  open.value = false
}

function finishClosing(): void {
  if (open.value) return

  isClosing.value = false
  closingModalTitle.value = null
  resetSensitiveState()
}

function assignAuthenticatorInputRef(element: unknown, index: number): void {
  authenticatorInputs.value[index] = element instanceof HTMLInputElement ? element : null
}

function updateAuthenticatorDigits(nextDigits: readonly string[]): void {
  const normalized = Array.from(
    { length: AUTHENTICATOR_CODE_LENGTH },
    (_, index) => String(nextDigits[index] ?? '').replace(/\D/g, '').slice(0, 1),
  )
  const changed = normalized.some((digit, index) => digit !== authenticatorDigits.value[index])
  if (changed) {
    authenticatorDigits.value = normalized
    authenticatorEditRevision += 1
  }
  errorMessage.value = null
}

function updateAuthenticatorDigitsAt(index: number, value: string): void {
  const nextDigits = [...authenticatorDigits.value]
  nextDigits[index] = value
  updateAuthenticatorDigits(nextDigits)
}

function setAuthenticatorDigitsAt(index: number, value: string): number {
  const digits = value.replace(/\D/g, '').slice(0, AUTHENTICATOR_CODE_LENGTH - index).split('')
  const nextDigits = [...authenticatorDigits.value]
  if (digits.length === 0) nextDigits[index] = ''
  else digits.forEach((digit, offset) => { nextDigits[index + offset] = digit })
  updateAuthenticatorDigits(nextDigits)
  return digits.length
}

function focusAuthenticatorInput(index = activeAuthenticatorIndex.value): void {
  const nextIndex = Math.min(Math.max(index, 0), AUTHENTICATOR_CODE_LENGTH - 1)
  activeAuthenticatorIndex.value = nextIndex
  nextTick(() => {
    const input = authenticatorInputs.value[nextIndex]
    if (!input) return
    input.focus()
    input.select()
  })
}

function handleAuthenticatorInput(event: Event, index: number): void {
  const input = event.currentTarget as HTMLInputElement
  const insertedLength = setAuthenticatorDigitsAt(index, input.value)
  input.value = authenticatorDigits.value[index] ?? ''
  if (insertedLength > 0) focusAuthenticatorInput(Math.min(index + insertedLength, AUTHENTICATOR_CODE_LENGTH - 1))
}

function handleAuthenticatorFocus(index: number): void {
  isAuthenticatorFocused.value = true
  activeAuthenticatorIndex.value = index
  nextTick(() => authenticatorInputs.value[index]?.select())
}

function handleAuthenticatorBlur(): void {
  isAuthenticatorFocused.value = false
}

function handleAuthenticatorClick(index: number): void {
  activeAuthenticatorIndex.value = index
  authenticatorInputs.value[index]?.select()
}

function handleAuthenticatorPaste(event: ClipboardEvent, index: number): void {
  const pasted = event.clipboardData?.getData('text') ?? ''
  event.preventDefault()
  if (!pasted) return
  const insertedLength = setAuthenticatorDigitsAt(index, pasted)
  if (insertedLength > 0) focusAuthenticatorInput(Math.min(index + insertedLength, AUTHENTICATOR_CODE_LENGTH - 1))
}

function preventAuthenticatorKey(event: KeyboardEvent, index: number): void {
  if (event.key === 'ArrowLeft' || event.key === 'ArrowRight' || event.key === 'Home' || event.key === 'End') {
    event.preventDefault()
    const nextIndex = event.key === 'ArrowLeft'
      ? index - 1
      : event.key === 'ArrowRight'
        ? index + 1
        : event.key === 'Home' ? 0 : AUTHENTICATOR_CODE_LENGTH - 1
    focusAuthenticatorInput(nextIndex)
    return
  }

  if (event.key === 'Backspace') {
    event.preventDefault()
    if (authenticatorDigits.value[index]) updateAuthenticatorDigitsAt(index, '')
    else if (index > 0) {
      updateAuthenticatorDigitsAt(index - 1, '')
      focusAuthenticatorInput(index - 1)
    }
    return
  }

  if (event.key === 'Delete') {
    event.preventDefault()
    updateAuthenticatorDigitsAt(index, '')
    return
  }

  if (event.ctrlKey || event.metaKey || event.altKey || event.key.length !== 1) return
  event.preventDefault()
  if (/\d/.test(event.key)) {
    updateAuthenticatorDigitsAt(index, event.key)
    focusAuthenticatorInput(Math.min(index + 1, AUTHENTICATOR_CODE_LENGTH - 1))
  }
}

function switchFactorMode(mode: FactorMode): void {
  if (mode === factorMode.value || isBusy.value) return
  factorMode.value = mode
  errorMessage.value = null
  recoveryCode.value = ''
  resetAuthenticatorCode()
  nextTick(() => {
    if (mode === 'authenticator') focusAuthenticatorInput()
  })
}

function setRecoveryCode(value: string | number | null | undefined): void {
  recoveryCode.value = String(value ?? '').replace(/[^a-zA-Z0-9]/g, '').slice(0, 10)
  errorMessage.value = null
}

async function submitFactor(): Promise<void> {
  if (step.value !== 'factor' || isBusy.value) return

  const code = isAuthenticatorMode.value
    ? authenticatorDigits.value.join('')
    : recoveryCode.value.trim()
  if (isAuthenticatorMode.value ? !hasValidAuthenticatorCode.value : !hasValidRecoveryCode.value) return

  isFactorSubmitting.value = true
  errorPhase.value = 'factor'
  errorMessage.value = null
  try {
    const result = isPasswordUpdate.value
      ? await finalizePasswordUpdateAccess(code)
      : await finalizeSensitiveReauth(code)
    beginClosing()
    emit('completed', result)
  }
  catch (error) {
    if (getBffErrorCode(error) === 'TWO_FACTOR_VISIT_REQUIRED') {
      await closeForVisitRequired()
      return
    }
    errorMessage.value = getErrorMessage(error, 'profile.authentication.twoFactor.reauth.invalidFactor')
    recoveryCode.value = ''
    if (isAuthenticatorMode.value) resetAuthenticatorCode()
  }
  finally {
    isFactorSubmitting.value = false
  }
}

async function closeForVisitRequired(): Promise<void> {
  const shouldCancel = challengeActive.value
  beginClosing()

  if (shouldCancel) {
    try {
      if (isPasswordUpdate.value) await cancelPasswordUpdateAccess()
      else await cancelSensitiveReauth('mutation')
    } catch { /* source/target may already be terminal */ }
  }

  emit('visitRequired')
}

function handleAuthenticatorRevision(): void {
  if (
    step.value !== 'factor'
    || !isAuthenticatorMode.value
    || !hasValidAuthenticatorCode.value
    || isBusy.value
    || lastAutoSubmittedRevision === authenticatorEditRevision
  ) return

  // Set the guard before starting the request. This makes the sixth digit
  // submit exactly once even if focus/input events are delivered together.
  lastAutoSubmittedRevision = authenticatorEditRevision
  void submitFactor()
}

async function cancelAndClose(): Promise<void> {
  const shouldCancel = challengeActive.value
  beginClosing()
  if (shouldCancel) {
    try {
      if (isPasswordUpdate.value) await cancelPasswordUpdateAccess()
      else await cancelSensitiveReauth('mutation')
    } catch { /* stale/expired challenges need no client action */ }
  }
}

async function begin(): Promise<void> {
  const currentRun = ++startRun
  isClosing.value = false
  closingModalTitle.value = null
  resetSensitiveState()
  try {
    const result = isPasswordUpdate.value
      ? await startPasswordUpdateAccess()
      : await startSensitiveReauth(props.action)
    if (currentRun !== startRun || !open.value) {
      try {
        if (isPasswordUpdate.value) await cancelPasswordUpdateAccess()
        else await cancelSensitiveReauth('mutation')
      } catch { /* request was already closed */ }
      return
    }

    if (result.step !== 'factor') {
      // The visit-scoped protocol never presents a second password step for
      // mutations. A server response that says password (or any protocol
      // regression) closes the attempt and sends the user through a fresh
      // Confirm Access entry.
      if (isPasswordUpdate.value) {
        try { await cancelPasswordUpdateAccess() } catch { /* malformed response is already closed */ }
        beginClosing()
      } else {
        await closeForVisitRequired()
      }
      return
    }

    challengeActive.value = true
    step.value = 'factor'
    await nextTick()
    focusAuthenticatorInput()
  }
  catch (error) {
    if (currentRun !== startRun || !open.value) return
    if (getBffErrorCode(error) === 'TWO_FACTOR_VISIT_REQUIRED') {
      await closeForVisitRequired()
      return
    }
    errorPhase.value = 'start'
    step.value = 'error'
    errorMessage.value = getErrorMessage(error, 'profile.authentication.twoFactor.reauth.startFailed')
  }
}

watch(
  () => [open.value, props.action] as const,
  ([isOpen]) => {
    if (isOpen) void begin()
    else if (isClosing.value) {
      // Keep the active body mounted until UModal emits after:leave.
    }
    else if (challengeActive.value) void cancelAndClose()
    else {
      closingModalTitle.value = modalTitle.value
      startRun += 1
      isClosing.value = true
    }
  },
)

watch(authenticatorDigits, handleAuthenticatorRevision, { deep: true })
</script>

<template>
  <UModal
    v-model:open="open"
    :title="modalTitle"
    :ui="{
      overlay: 'bg-[var(--color-backdrop)]',
      content: 'bg-[var(--color-modal-surface)]',
      footer: 'justify-end',
    }"
    @after:leave="finishClosing"
  >
    <template #body>
      <div class="space-y-4" :aria-busy="open && isStarting">
        <UAlert
          v-if="step !== 'starting' && !isPasswordUpdate"
          color="warning"
          variant="soft"
          role="status"
          :title="actionWarningTitle"
          :description="actionWarningDescription"
        />

        <UAlert
          v-if="errorMessage"
          color="error"
          variant="soft"
          icon="i-lucide-circle-alert"
          role="alert"
          :title="errorTitle"
          :description="errorMessage"
        />

        <div v-if="open && step === 'starting'" class="space-y-2" role="status" aria-live="polite">
          <USkeleton class="h-4 w-36" />
          <USkeleton class="h-10 w-full" />
        </div>

        <form v-else-if="step === 'factor'" class="space-y-4" @submit.prevent="submitFactor">
          <UFormField
            :label="$t(isAuthenticatorMode ? 'profile.authentication.twoFactor.fields.authenticatorCode' : 'profile.authentication.twoFactor.fields.backupCode')"
            required
          >
            <div
              v-if="isAuthenticatorMode"
              class="flex min-h-14 w-full min-w-0 items-center justify-center rounded-[var(--radius-control)] px-2"
              :class="{ 'mt-4': isPasswordUpdate }"
              role="group"
              :aria-label="$t('profile.authentication.twoFactor.reauth.factorTitle')"
            >
              <div class="flex min-w-0 justify-center gap-1 sm:gap-1.5">
                <input
                  v-for="index in AUTHENTICATOR_CODE_LENGTH"
                  :id="`sensitive-reauth-code-${index}`"
                  :key="`sensitive-reauth-code-${index}`"
                  :ref="element => assignAuthenticatorInputRef(element, index - 1)"
                  :value="authenticatorDigits[index - 1]"
                  :aria-label="`${$t('profile.authentication.twoFactor.fields.authenticatorCode')} ${index} of ${AUTHENTICATOR_CODE_LENGTH}`"
                  class="reauth-code-box flex h-12 w-10 shrink-0 items-center justify-center rounded-[var(--radius-control)] border border-border bg-surface text-base font-semibold text-foreground sm:w-11 sm:text-lg"
                  :class="{
                    'me-1 sm:me-2': index === 3,
                    'reauth-code-box-active': isAuthenticatorFocused && activeAuthenticatorIndex === index - 1,
                  }"
                  type="text"
                  inputmode="numeric"
                  pattern="[0-9]"
                  maxlength="1"
                  :name="index === 1 ? 'code' : `code-digit-${index}`"
                  :autocomplete="index === 1 ? 'one-time-code' : 'off'"
                  autocapitalize="none"
                  spellcheck="false"
                  required
                  :disabled="isBusy"
                  @input="handleAuthenticatorInput($event, index - 1)"
                  @focus="handleAuthenticatorFocus(index - 1)"
                  @blur="handleAuthenticatorBlur"
                  @click="handleAuthenticatorClick(index - 1)"
                  @paste="handleAuthenticatorPaste($event, index - 1)"
                  @keydown="preventAuthenticatorKey($event, index - 1)"
                >
              </div>
            </div>

            <UInput
              v-else
              :model-value="recoveryCode"
              type="text"
              inputmode="text"
              pattern="[A-Za-z0-9]*"
              maxlength="10"
              autocomplete="one-time-code"
              spellcheck="false"
              placeholder="ABCDEFGHIJ"
              required
              class="reauth-recovery-input w-full font-mono text-lg tracking-[0.2em] text-center"
              :disabled="isBusy"
              @update:model-value="setRecoveryCode"
              @keydown="(event: KeyboardEvent) => {
                if (event.ctrlKey || event.metaKey || event.altKey || event.key.length !== 1) return
                if (!/[a-zA-Z0-9]/.test(event.key)) event.preventDefault()
              }"
            />

            <UButton
              type="button"
              color="neutral"
              variant="link"
              class="secondary-link -ml-2 mt-1 w-fit px-2 text-sm font-medium"
              :disabled="isBusy"
              @click="switchFactorMode(isAuthenticatorMode ? 'recovery' : 'authenticator')"
            >
              {{ $t(isAuthenticatorMode
                ? 'profile.authentication.twoFactor.actions.useBackupCode'
                : 'profile.authentication.twoFactor.actions.useAuthenticatorCode') }}
            </UButton>
          </UFormField>
        </form>
      </div>
    </template>

    <template #footer>
      <UButton class="btn-dark-secondary !h-11" :disabled="isBusy" @click="cancelAndClose">
        {{ $t('profile.authentication.twoFactor.actions.cancel') }}
      </UButton>
      <UButton
        v-if="step === 'factor' && !isAuthenticatorMode"
        class="btn-cream !h-11"
        :loading="isFactorSubmitting"
        :disabled="isBusy || !hasValidRecoveryCode"
        @click="submitFactor"
      >
        {{ $t('profile.authentication.twoFactor.actions.verify') }}
      </UButton>
    </template>
  </UModal>
</template>

<style scoped>
.reauth-code-box {
  cursor: text;
  outline: none;
  text-align: center;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', monospace;
  font-size: 1.125rem;
  font-weight: 600;
}

.reauth-code-box:disabled {
  cursor: not-allowed;
}

.reauth-code-box:focus-visible,
.reauth-code-box-active {
  border-color: var(--color-link-focus) !important;
  background-color: var(--color-surface-hover) !important;
  box-shadow: none !important;
  outline: 2px solid var(--color-link-focus) !important;
  outline-offset: 0;
}

.reauth-recovery-input :deep(input) {
  border: 1px solid var(--color-border-input) !important;
  background-color: var(--color-surface) !important;
  border-radius: var(--radius-control);
  text-align: center;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', monospace;
  font-weight: 600;
  letter-spacing: 0.25em;
  text-indent: 0.25em;
}

.secondary-link {
  color: var(--color-link);
}

.secondary-link:hover:not(:disabled) {
  color: var(--color-link-hover);
  text-decoration: underline;
}

.secondary-link:focus-visible {
  outline: 2px solid var(--color-link-focus);
  outline-offset: 2px;
}
</style>
