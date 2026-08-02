import { computed, reactive, ref } from 'vue'
import type { Ref } from 'vue'
import { refreshAuthMe } from '~/composables/useAuthMe'

export type PasswordChangeVerificationMode = 'authenticator' | 'backup'

const BFF_ERROR_MESSAGES: Readonly<Record<string, string>> = {
  UNAUTHORIZED: 'profile.password.errors.unauthorized',
  SESSION_EXPIRED: 'profile.password.errors.sessionExpired',
  SESSION_REVOKED: 'profile.password.errors.sessionRevoked',
  VALIDATION_ERROR: 'profile.password.errors.validation',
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

function getBffErrorMessage(error: unknown, fallback: string, translate: (key: string) => string): string {
  if (!isRecord(error)) return fallback

  const data = error['data']
  const code = readString(error, 'statusMessage')
    ?? (isRecord(data) ? readString(data, 'error') : null)
    ?? readString(error, 'message')

  return code && BFF_ERROR_MESSAGES[code] ? translate(BFF_ERROR_MESSAGES[code]) : fallback
}

export function usePasswordChangeForm(
  twoFactorEnabled: Readonly<Ref<boolean | null>>,
  onSuccess: () => void,
) {
  const { t } = useI18n()
  const { changePassword } = useWebAuth()
  const { refresh: refreshTwoFactorStatus } = useSecurity()
  const { toast, toastClass } = useScopedToast('password')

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

  const currentPasswordError = computed<string | null>(() =>
    currentPassword.value ? null : t('profile.password.errors.currentRequired'),
  )

  const newPasswordError = computed<string | null>(() => {
    if (!newPassword.value) return t('profile.password.errors.newRequired')
    if (!hasMinimumPasswordLength.value) return t('profile.password.errors.minimumLength')
    return hasUppercaseLetter.value ? null : t('profile.password.errors.uppercase')
  })

  const confirmPasswordError = computed<string | null>(() => {
    if (!confirmPassword.value) return t('profile.password.errors.confirmRequired')
    return confirmPassword.value === newPassword.value ? null : t('profile.password.errors.mismatch')
  })

  const verificationCodeError = computed<string | null>(() => {
    if (twoFactorEnabled.value !== true) return null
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
      || twoFactorEnabled.value === null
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
    passwordFieldsTouched.verificationCode = twoFactorEnabled.value === true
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

  async function submitPasswordChange(): Promise<void> {
    if (!isPasswordFormValid.value) {
      showPasswordFormErrors()
      return
    }
    if (isChangingPassword.value) return

    isChangingPassword.value = true
    passwordChangeError.value = null

    try {
      await changePassword(
        currentPassword.value,
        newPassword.value,
        twoFactorEnabled.value ? verificationCode.value : undefined,
      )
      await refreshAuthMe()
      if (twoFactorEnabled.value === true) {
        await refreshTwoFactorStatus()
      }
      toast.add({
        title: t('profile.password.toasts.changed'),
        icon: 'i-lucide-check-circle-2',
        color: 'success',
        class: toastClass,
      })
      onSuccess()
    } catch (error) {
      passwordChangeError.value = getBffErrorMessage(error, t('profile.password.errors.changeFailed'), t)
      toast.add({
        title: t('profile.password.toasts.changeFailed'),
        description: passwordChangeError.value,
        icon: 'i-lucide-circle-alert',
        color: 'error',
        class: toastClass,
      })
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
