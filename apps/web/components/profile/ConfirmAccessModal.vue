<script setup lang="ts">
import { getBffErrorCode } from '~/composables/useAuthSessionLoss'

const open = defineModel<boolean>('open', { required: true })

const emit = defineEmits<{
  completed: []
}>()

type ConfirmAccessPresentation = 'password' | 'google'

const props = defineProps<{
  presentation: ConfirmAccessPresentation
}>()

const {
  startSensitiveReauth,
  startSensitiveGoogleReauth,
  verifySensitiveReauthPassword,
  cancelSensitiveReauth,
} = useTwoFactor()
const { t } = useI18n()

type ModalStep = ConfirmAccessPresentation

const step = ref<ModalStep>(props.presentation)
const password = ref('')
const errorMessage = ref<string | null>(null)
const isPasswordSubmitting = ref(false)
const isGoogleSubmitting = ref(false)
const challengeActive = ref(false)
let startRun = 0

const isBusy = computed(() => isPasswordSubmitting.value || isGoogleSubmitting.value)
const canSubmit = computed(() => step.value === 'password'
  && password.value.length > 0)
const modalTitle = computed(() => step.value === 'google'
  ? t('profile.authentication.twoFactor.confirmAccess.identityTitle')
  : t('profile.authentication.twoFactor.confirmAccess.title'))

const errorMessageKeys: Record<string, string> = {
  PASSWORD_REQUIRED: 'profile.authentication.twoFactor.confirmAccess.passwordRequired',
  VALIDATION_ERROR: 'profile.authentication.twoFactor.confirmAccess.invalidPassword',
  RATE_LIMITED: 'profile.authentication.twoFactor.confirmAccess.rateLimited',
  UNAUTHORIZED: 'profile.authentication.twoFactor.errors.unauthorized',
  SESSION_EXPIRED: 'profile.authentication.twoFactor.errors.sessionExpired',
  SESSION_REVOKED: 'profile.authentication.twoFactor.errors.sessionRevoked',
  NETWORK_ERROR: 'profile.authentication.twoFactor.errors.network',
  PROVIDER_REAUTH_REQUIRED: 'profile.authentication.twoFactor.confirmAccess.providerRequired',
  PROVIDER_REAUTH_FAILED: 'profile.authentication.twoFactor.confirmAccess.providerFailed',
  PROVIDER_IDENTITY_MISMATCH: 'profile.authentication.twoFactor.confirmAccess.identityMismatch',
  SENSITIVE_TRANSACTION_EXPIRED: 'profile.authentication.twoFactor.confirmAccess.transactionExpired',
  SENSITIVE_ACCESS_DENIED: 'profile.authentication.twoFactor.confirmAccess.providerFailed',
  UPSTREAM_AUTH_ERROR: 'profile.authentication.twoFactor.errors.serviceUnavailable',
  SERVER_ERROR: 'profile.authentication.twoFactor.errors.generic',
}

function getErrorMessage(error: unknown, fallbackKey: string): string {
  const code = getBffErrorCode(error)
  return code && errorMessageKeys[code]
    ? t(errorMessageKeys[code])
    : t(fallbackKey)
}

function resetAccessState(presentation = props.presentation): void {
  step.value = presentation
  password.value = ''
  errorMessage.value = null
  isPasswordSubmitting.value = false
  isGoogleSubmitting.value = false
  challengeActive.value = false
}

async function continueWithGoogle(): Promise<void> {
  if (step.value !== 'google' || isBusy.value) return
  isGoogleSubmitting.value = true
  errorMessage.value = null
  try {
    const result = await startSensitiveGoogleReauth()
    // The URL is server-constructed presentation state. Authorization is
    // completed only by the dedicated AuthServer callback and grant check.
    window.location.assign(result.authorization_url)
  }
  catch (error) {
    // Keep the CTA busy for the successful redirect path. Only a failed start
    // or a navigation error leaves the user on Atlas and re-enables the CTA.
    isGoogleSubmitting.value = false
    errorMessage.value = getErrorMessage(
      error,
      'profile.authentication.twoFactor.confirmAccess.providerFailed',
    )
  }
}

async function submitPassword(): Promise<void> {
  if (!canSubmit.value || isBusy.value) return

  const currentRun = ++startRun
  const submittedPassword = password.value
  isPasswordSubmitting.value = true
  errorMessage.value = null

  try {
    if (!challengeActive.value) {
      const startResult = await startSensitiveReauth('accessTwoFactorManagement')

      if (currentRun !== startRun || !open.value) {
        try { await cancelSensitiveReauth('access') } catch { /* request was already closed */ }
        return
      }

      if (startResult.step !== 'password') {
        // A local-password access action must never fall through to another
        // factor. Clean up an unexpected server-created challenge before
        // presenting the existing protocol error.
        challengeActive.value = false
        password.value = ''
        try { await cancelSensitiveReauth('access') } catch { /* fail closed locally */ }
        errorMessage.value = t('profile.authentication.twoFactor.confirmAccess.startFailed')
        return
      }

      challengeActive.value = true
    }

    if (currentRun !== startRun || !open.value) return

    const result = await verifySensitiveReauthPassword(submittedPassword, 'access')
    if (result.step !== 'access') {
      // The local-password access action is password-only. Treat any unexpected factor step
      // as a protocol failure instead of presenting an OTP fallback.
      challengeActive.value = false
      password.value = ''
      try { await cancelSensitiveReauth('access') } catch { /* fail closed locally */ }
      errorMessage.value = t('profile.authentication.twoFactor.confirmAccess.startFailed')
      return
    }

    password.value = ''
    challengeActive.value = false
    open.value = false
    resetAccessState()
    emit('completed')
  }
  catch (error) {
    const code = getBffErrorCode(error)
    if (code === 'SENSITIVE_TRANSACTION_EXPIRED'
      || code === 'SESSION_EXPIRED'
      || code === 'SESSION_REVOKED') {
      challengeActive.value = false
      password.value = ''
    }

    // Keep the modal open for incorrect passwords and other retryable
    // verification errors. The server remains authoritative for the grant.
    errorMessage.value = getErrorMessage(
      error,
      'profile.authentication.twoFactor.confirmAccess.invalidPassword',
    )
  }
  finally {
    isPasswordSubmitting.value = false
  }
}

async function cancelAndClose(): Promise<void> {
  const shouldCancel = challengeActive.value
  startRun += 1
  open.value = false
  resetAccessState()

  if (shouldCancel) {
    try { await cancelSensitiveReauth('access') } catch { /* stale/expired challenges need no client action */ }
  }
}

async function begin(): Promise<void> {
  const currentRun = ++startRun
  resetAccessState()

  // Local password challenges are deliberately created only by Continue.
  // The Google presentation retains its existing open-time step selection;
  // OAuth still starts only from the explicit Google CTA below.
  if (props.presentation === 'password') return

  try {
    const result = await startSensitiveReauth('accessTwoFactorManagement')

    if (currentRun !== startRun || !open.value) {
      try { await cancelSensitiveReauth('access') } catch { /* request was already closed */ }
      return
    }

    if (result.step === 'google') {
      challengeActive.value = false
      step.value = 'google'
      return
    }

    if (result.step !== 'password') {
      // Passwordless accounts and protocol regressions must never fall back
      // to the existing authenticator/recovery-code step.
      try { await cancelSensitiveReauth('access') } catch { /* no active browser state to retain */ }
      errorMessage.value = t('profile.authentication.twoFactor.confirmAccess.startFailed')
      return
    }

    challengeActive.value = true
    step.value = 'password'
  }
  catch (error) {
    if (currentRun !== startRun || !open.value) return
    errorMessage.value = getErrorMessage(
      error,
      'profile.authentication.twoFactor.confirmAccess.startFailed',
    )
  }
}

watch(open, (isOpen) => {
  if (isOpen) {
    void begin()
  }
  else if (challengeActive.value) {
    void cancelAndClose()
  }
  else {
    // Invalidate an in-flight start request even when the modal closes before
    // the server has returned the challenge handle.
    startRun += 1
    resetAccessState()
  }
})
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
  >
    <template #body>
      <div class="space-y-4" :aria-busy="open && isBusy">
        <UAlert
          v-if="errorMessage"
          color="error"
          variant="soft"
          icon="i-lucide-circle-alert"
          role="alert"
          :title="$t('profile.authentication.twoFactor.confirmAccess.errorTitle')"
          :description="errorMessage"
        />

        <div v-if="step === 'google'" class="space-y-4">
          <p class="text-sm text-muted">
            {{ $t('profile.authentication.twoFactor.confirmAccess.googleDescription') }}
          </p>
        </div>

        <form v-else-if="step === 'password'" class="space-y-4" @submit.prevent="submitPassword">
          <UFormField :label="$t('profile.authentication.twoFactor.confirmAccess.passwordLabel')" required>
            <UInput
              v-model="password"
              type="password"
              autocomplete="current-password"
              :disabled="isPasswordSubmitting"
              class="w-full"
            />
          </UFormField>
        </form>
      </div>
    </template>

    <template #footer>
      <UButton class="btn-dark-secondary !h-11" :disabled="isBusy" @click="cancelAndClose">
        {{ $t('profile.authentication.twoFactor.confirmAccess.cancel') }}
      </UButton>
      <UButton
        v-if="step === 'password'"
        class="btn-cream !h-11"
        :loading="isPasswordSubmitting"
        :disabled="isBusy || !canSubmit"
        @click="submitPassword"
      >
        {{ $t('profile.authentication.twoFactor.confirmAccess.continue') }}
      </UButton>
      <UButton
        v-else-if="step === 'google'"
        class="btn-cream !h-11"
        :loading="isGoogleSubmitting"
        :disabled="isBusy"
        @click="continueWithGoogle"
      >
        {{ $t('profile.authentication.twoFactor.confirmAccess.continueWithGoogle') }}
      </UButton>
    </template>
  </UModal>
</template>
