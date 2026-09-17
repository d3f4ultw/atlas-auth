import { computed, reactive, ref } from 'vue'
import type { Ref } from 'vue'
import { refreshAuthMe } from '~/composables/useAuthMe'
import { useAuthSessionLoss } from '~/composables/useAuthSessionLoss'

export type PasswordChangeVerificationMode = 'authenticator' | 'backup'

const BFF_ERROR_MESSAGES: Readonly<Record<string, string>> = {
  UNAUTHORIZED: 'profile.password.errors.unauthorized',
  SESSION_EXPIRED: 'profile.password.errors.sessionExpired',
  SESSION_REVOKED: 'profile.password.errors.sessionRevoked',
  VALIDATION_ERROR: 'profile.password.errors.validation',
  PASSWORD_REUSE: 'profile.password.errors.sameAsCurrent',
  UPSTREAM_AUTH_ERROR: 'profile.password.errors.upstream',
  NETWORK_ERROR: 'profile.password.errors.network',
  SERVER_ERROR: 'profile.password.errors.generic',
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function readString(value: Record<string, unknown>, key: string): string | null {
  const candidate = value[key]
  return typeof candidate === 'string' ? candidate : null
}

function getBffErrorCode(error: unknown): string | null {
  if (!isRecord(error)) return null

  const data = error['data']
  return readString(error, 'statusMessage')
    ?? (isRecord(data) ? readString(data, 'error') : null)
    ?? readString(error, 'message')
}

function isSessionLossCode(code: string | null): code is 'SESSION_EXPIRED' | 'SESSION_REVOKED' {
  return code === 'SESSION_EXPIRED' || code === 'SESSION_REVOKED'
}

function getBffErrorMessage(error: unknown, fallback: string, translate: (key: string) => string): string {
  const code = getBffErrorCode(error)

  return code && BFF_ERROR_MESSAGES[code] ? translate(BFF_ERROR_MESSAGES[code]) : fallback
}

export function usePasswordChangeForm(
  // The dedicated page passes undefined only after its server-side route
  // guard has accepted the disabled-2FA path. The modal passes the live
  // status ref and keeps its existing factor behavior.
  twoFactorEnabled: Readonly<Ref<boolean | null>> | undefined,
  onSuccess: () => void,
  onAccessRequired: () => void = () => {},
) {
  const { t } = useI18n()
  const { changePassword } = useWebAuth()
  const { refresh: refreshTwoFactorStatus } = useSecurity()
  const { handleSessionLoss } = useAuthSessionLoss()
  // The page owns toast cleanup. The modal can be remounted while auth state
  // refreshes without removing the success feedback from the page toaster.
  const { toast, toastClass } = useScopedToast('password', { cleanupOnUnmount: false })

  const currentPassword = ref('')
  const newPassword = ref('')
  const confirmPassword = ref('')
  const verificationCode = ref('')
  const verificationMode = ref<PasswordChangeVerificationMode>('authenticator')
  const isChangingPassword = ref(false)
  const passwordChangeError = ref<string | null>(null)
  const passwordFieldsTouched = reactive({
    current: false,
    next: false,
    confirm: false,
    verificationCode: false,
  })

  const isAuthenticatorMode = computed(() => verificationMode.value === 'authenticator')
  const hasMinimumPasswordLength = computed(() => newPassword.value.length >= 8)
  const hasUppercaseLetter = computed(() => /[A-Z]/.test(newPassword.value))
  const isNewPasswordSameAsCurrent = computed(() =>
    currentPassword.value.length > 0
    && newPassword.value.length > 0
    && currentPassword.value === newPassword.value,
  )

  const currentPasswordError = computed<string | null>(() =>
    currentPassword.value ? null : t('profile.password.errors.currentRequired'),
  )

  const newPasswordError = computed<string | null>(() => {
    if (!newPassword.value) return t('profile.password.errors.newRequired')
    if (!hasMinimumPasswordLength.value) return t('profile.password.errors.minimumLength')
    if (!hasUppercaseLetter.value) return t('profile.password.errors.uppercase')
    return newPassword.value === currentPassword.value ? t('profile.password.errors.sameAsCurrent') : null
  })

  const confirmPasswordError = computed<string | null>(() => {
    if (!confirmPassword.value) return t('profile.password.errors.confirmRequired')
    return confirmPassword.value === newPassword.value ? null : t('profile.password.errors.mismatch')
  })

  const verificationCodeError = computed<string | null>(() => {
    if (twoFactorEnabled?.value !== true) return null
    if (isAuthenticatorMode.value) {
      return /^\d{6}$/.test(verificationCode.value) ? null : t('profile.password.errors.authenticationCode')
    }
    return /^[a-zA-Z0-9]{10}$/.test(verificationCode.value) ? null : t('profile.password.errors.backupCode')
  })

  const isPasswordFormValid = computed(() => {
    if (
      currentPasswordError.value !== null
      || newPasswordError.value !== null
      || confirmPasswordError.value !== null
      || twoFactorEnabled?.value === null
    ) {
      return false
    }

    return verificationCodeError.value === null
  })

  const displayedCurrentPasswordError = computed<string | undefined>(() =>
    passwordFieldsTouched.current ? currentPasswordError.value ?? undefined : undefined,
  )
  const displayedNewPasswordError = computed<string | undefined>(() =>
    passwordFieldsTouched.next ? newPasswordError.value ?? undefined : undefined,
  )
  const displayedConfirmPasswordError = computed<string | undefined>(() =>
    passwordFieldsTouched.confirm ? confirmPasswordError.value ?? undefined : undefined,
  )
  const displayedVerificationCodeError = computed<string | undefined>(() =>
    passwordFieldsTouched.verificationCode ? verificationCodeError.value ?? undefined : undefined,
  )

  function resetForm(): void {
    currentPassword.value = ''
    newPassword.value = ''
    confirmPassword.value = ''
    verificationCode.value = ''
    verificationMode.value = 'authenticator'
    passwordChangeError.value = null
    passwordFieldsTouched.current = false
    passwordFieldsTouched.next = false
    passwordFieldsTouched.confirm = false
    passwordFieldsTouched.verificationCode = false
  }

  function showPasswordFormErrors(): void {
    passwordFieldsTouched.current = true
    passwordFieldsTouched.next = true
    passwordFieldsTouched.confirm = true
    passwordFieldsTouched.verificationCode = twoFactorEnabled?.value === true
  }

  function setVerificationCode(value: string | number | null | undefined): void {
    const rawValue = String(value ?? '')
    verificationCode.value = isAuthenticatorMode.value
      ? rawValue.replace(/\D/g, '').slice(0, 6)
      : rawValue.replace(/[^a-zA-Z0-9]/g, '').slice(0, 10)
  }

  function preventInvalidVerificationCodeKey(event: KeyboardEvent): void {
    if (event.ctrlKey || event.metaKey || event.altKey || event.key.length !== 1) return

    const allowedPattern = isAuthenticatorMode.value ? /\d/ : /[a-zA-Z0-9]/
    if (!allowedPattern.test(event.key)) event.preventDefault()
  }

  function switchVerificationMode(mode: PasswordChangeVerificationMode): void {
    if (mode === verificationMode.value || isChangingPassword.value) return

    verificationMode.value = mode
    verificationCode.value = ''
    passwordFieldsTouched.verificationCode = false
    passwordChangeError.value = null
  }

  async function refreshPostSuccessState(): Promise<void> {
    try {
      await refreshAuthMe()
    } catch (error) {
      if (isSessionLossCode(getBffErrorCode(error))) {
        await handleSessionLoss()
        return
      }
    }

    if (twoFactorEnabled?.value !== true) return

    try {
      await refreshTwoFactorStatus()
    } catch (error) {
      if (isSessionLossCode(getBffErrorCode(error))) {
        await handleSessionLoss()
      }
    }
  }

  async function submitPasswordChange(): Promise<void> {
    if (!isPasswordFormValid.value) {
      showPasswordFormErrors()
      return
    }
    if (isChangingPassword.value) return

    isChangingPassword.value = true
    passwordChangeError.value = null

    try {
      try {
        await changePassword(
          currentPassword.value,
          newPassword.value,
        )
      } catch (error) {
        if (isSessionLossCode(getBffErrorCode(error))) {
          await handleSessionLoss()
          return
        }

        if (getBffErrorCode(error) === 'PASSWORD_UPDATE_ACCESS_REQUIRED') {
          // A protected action can race grant revocation after route entry.
          // Return silently to the launcher so the next attempt starts a new
          // factor verification instead of displaying a mutation error.
          onAccessRequired()
          return
        }

        passwordChangeError.value = getBffErrorMessage(error, t('profile.password.errors.changeFailed'), t)
        toast.add({
          title: t('profile.password.toasts.changeFailed'),
          icon: 'i-lucide-circle-alert',
          color: 'error',
          class: toastClass,
        })
        return
      }

      // The mutation is committed. Close the modal before refreshes can make
      // the parent auth state temporarily unknown and remount it.
      onSuccess()
      toast.add({
        title: t('profile.password.toasts.changed'),
        icon: 'i-lucide-check-circle-2',
        color: 'success',
        class: toastClass,
      })

      // Refresh failures must not turn the committed mutation into a failure.
      await refreshPostSuccessState()
    } finally {
      isChangingPassword.value = false
    }
  }

  return {
    confirmPassword,
    currentPassword,
    displayedConfirmPasswordError,
    displayedCurrentPasswordError,
    displayedNewPasswordError,
    displayedVerificationCodeError,
    hasMinimumPasswordLength,
    hasUppercaseLetter,
    isNewPasswordSameAsCurrent,
    isAuthenticatorMode,
    isChangingPassword,
    isPasswordFormValid,
    newPassword,
    passwordChangeError,
    passwordFieldsTouched,
    preventInvalidVerificationCodeKey,
    resetForm,
    setVerificationCode,
    submitPasswordChange,
    switchVerificationMode,
    verificationCode,
  }
}
