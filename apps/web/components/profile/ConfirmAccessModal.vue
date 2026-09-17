<script setup lang="ts">
import { getBffErrorCode } from '~/composables/useAuthSessionLoss'

const open = defineModel<boolean>('open', { required: true })

const emit = defineEmits<{
  completed: []
}>()

const {
  startSensitiveReauth,
  verifySensitiveReauthPassword,
  cancelSensitiveReauth,
} = useTwoFactor()
const { t } = useI18n()

type ModalStep = 'starting' | 'password'

const step = ref<ModalStep>('starting')
const password = ref('')
const errorMessage = ref<string | null>(null)
const isPasswordSubmitting = ref(false)
const challengeActive = ref(false)
let startRun = 0

const isStarting = computed(() => step.value === 'starting' && errorMessage.value === null)
const isBusy = computed(() => isStarting.value || isPasswordSubmitting.value)
const canSubmit = computed(() => challengeActive.value && step.value === 'password' && password.value.length > 0)

const errorMessageKeys: Record<string, string> = {
  PASSWORD_REQUIRED: 'profile.authentication.twoFactor.confirmAccess.passwordRequired',
  VALIDATION_ERROR: 'profile.authentication.twoFactor.confirmAccess.invalidPassword',
  RATE_LIMITED: 'profile.authentication.twoFactor.confirmAccess.rateLimited',
  UNAUTHORIZED: 'profile.authentication.twoFactor.errors.unauthorized',
  SESSION_EXPIRED: 'profile.authentication.twoFactor.errors.sessionExpired',
  SESSION_REVOKED: 'profile.authentication.twoFactor.errors.sessionRevoked',
  NETWORK_ERROR: 'profile.authentication.twoFactor.errors.network',
  UPSTREAM_AUTH_ERROR: 'profile.authentication.twoFactor.errors.serviceUnavailable',
  SERVER_ERROR: 'profile.authentication.twoFactor.errors.generic',
}

function getErrorMessage(error: unknown, fallbackKey: string): string {
  const code = getBffErrorCode(error)
  return code && errorMessageKeys[code]
    ? t(errorMessageKeys[code])
    : t(fallbackKey)
}

function resetAccessState(): void {
  step.value = 'starting'
  password.value = ''
  errorMessage.value = null
  isPasswordSubmitting.value = false
  challengeActive.value = false
}

async function submitPassword(): Promise<void> {
  if (!canSubmit.value || isBusy.value) return

  isPasswordSubmitting.value = true
  errorMessage.value = null

  try {
    const result = await verifySensitiveReauthPassword(password.value, 'access')
    if (result.step !== 'access') {
      // The access action is password-only. Treat any unexpected factor step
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

  try {
    const result = await startSensitiveReauth('accessTwoFactorManagement')

    if (currentRun !== startRun || !open.value) {
      try { await cancelSensitiveReauth('access') } catch { /* request was already closed */ }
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
    :title="$t('profile.authentication.twoFactor.confirmAccess.title')"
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

        <div v-if="open && step === 'starting' && !errorMessage" class="space-y-2" role="status" aria-live="polite">
          <USkeleton class="h-4 w-36" />
          <USkeleton class="h-10 w-full" />
        </div>

        <form v-else class="space-y-4" @submit.prevent="submitPassword">
          <UFormField :label="$t('profile.authentication.twoFactor.confirmAccess.passwordLabel')" required>
            <UInput
              v-model="password"
              type="password"
              autocomplete="current-password"
              :disabled="isBusy || !challengeActive"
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
    </template>
  </UModal>
</template>
