<script setup lang="ts">
import QRCode from 'qrcode'

definePageMeta({
  layout: 'authenticated',
  middleware: 'auth',
})

const {
  status,
  pending: statusPending,
  error: statusError,
  fetch2faStatus,
  clear: clearTwoFactorStatus,
} = useSecurity()
const {
  enrollTwoFactor,
  confirmTwoFactor,
  disableTwoFactor,
  regenerateRecoveryCodes,
} = useTwoFactor()

const { toast, toastClass } = useScopedToast('two-factor')
const { t, locale } = useI18n()

const { data: meData, pending: mePending } = useAuthMe()

const hasPassword = computed<boolean | null>(() => {
  if (mePending.value) return null

  const value = meData.value?.user?.has_password
  return typeof value === 'boolean' ? value : null
})

// ─── Page state ────────────────────────────────────────────

type PageStep =
  | 'loading'
  | 'error'
  | 'not_enrolled'
  | 'enrolling'
  | 'show_recovery_codes'
  | 'completing_recovery_codes'
  | 'completing_disable'
  | 'enrolled'

const step = ref<PageStep>('loading')

// Status-driven steps are SSR-safe because useSecurity() hydrates the same
// browser-safe status payload on the client. Mounting is still tracked for
// client-only auto-enrollment side effects.
const isMounted = ref(false)

// ─── Auto-enrollment ───────────────────────────────────────

// Guard local to this component instance so it is never shared across SSR
// requests. Reset on unmount so a later SPA navigation can start a fresh
// enrollment. The client-only immediate watcher below sets this before calling
// handleEnroll() to prevent re-entry races and duplicate enrollment requests.
const autoEnrollStarted = ref(false)

const enrollData = ref<{ secret_display: string; uri: string } | null>(null)
const verificationDigits = ref<number[]>([])
const enrollmentError = ref<string | null>(null)
const isEnrolling = ref(false)
const isConfirming = ref(false)
const qrCodeDataUrl = ref<string | null>(null)
const qrCodeError = ref<string | null>(null)
const isGeneratingQrCode = ref(false)
let qrGenerationRun = 0

const setupSteps = computed(() => [
  {
    title: t('profile.authentication.twoFactor.setup.steps.install.title'),
    description: t('profile.authentication.twoFactor.setup.steps.install.description'),
    icon: 'i-lucide-smartphone',
  },
  {
    title: t('profile.authentication.twoFactor.setup.steps.scan.title'),
    description: t('profile.authentication.twoFactor.setup.steps.scan.description'),
    icon: 'i-lucide-scan-qr-code',
  },
  {
    title: t('profile.authentication.twoFactor.setup.steps.verify.title'),
    description: t('profile.authentication.twoFactor.setup.steps.verify.description'),
    icon: 'i-lucide-key-round',
  },
])

const verificationCode = computed(() => verificationDigits.value.map(value => String(value)).join(''))

watch(
  () => enrollData.value?.uri ?? null,
  async (uri) => {
    const currentRun = ++qrGenerationRun

    qrCodeDataUrl.value = null
    qrCodeError.value = null

    if (!import.meta.client || !uri) {
      isGeneratingQrCode.value = false
      return
    }

    isGeneratingQrCode.value = true

    try {
      const dataUrl = await QRCode.toDataURL(uri, {
        errorCorrectionLevel: 'M',
        margin: 4,
        width: 320,
      })

      if (currentRun === qrGenerationRun) {
        qrCodeDataUrl.value = dataUrl
      }
    } catch {
      if (currentRun === qrGenerationRun) {
        qrCodeError.value = t('profile.authentication.twoFactor.errors.qrGeneration')
      }
    } finally {
      // Only the newest run clears the flag. Superseded runs leave it set,
      // and the run that superseded them clears it when it settles — so the
      // skeleton can never stick ON after the last run completes or fails.
      if (currentRun === qrGenerationRun) {
        isGeneratingQrCode.value = false
      }
    }
  },
  { immediate: true },
)

async function handleEnroll() {
  isEnrolling.value = true
  enrollmentError.value = null
  try {
    const data = await enrollTwoFactor()
    enrollData.value = data
    step.value = 'enrolling'
  } catch (err) {
    enrollmentError.value = getBffErrorMessage(err, 'profile.authentication.twoFactor.errors.startEnrollment')
    step.value = 'not_enrolled'
  } finally {
    isEnrolling.value = false
  }
}

async function handleConfirm() {
  const code = verificationCode.value.trim()
  if (!code) return
  isConfirming.value = true
  enrollmentError.value = null
  try {
    const data = await confirmTwoFactor(code)
    clearTwoFactorStatus()
    recoveryCodes.value = data.recovery_codes
    recoveryCodesContext.value = 'enrollment'
    step.value = 'show_recovery_codes'
    verificationDigits.value = []
  } catch (err) {
    enrollmentError.value = getBffErrorMessage(err, 'profile.authentication.twoFactor.errors.invalidCode')
  } finally {
    isConfirming.value = false
  }
}

function cancelEnrollment() {
  navigateTo('/profile/authentication')
}

// Sync step with status on page load and after async refreshes.
watch([status, statusPending, statusError, isMounted], async ([s, p, e, mounted]) => {
  if (p && !s && !e) {
    // A status refresh after acknowledging recovery codes must not replace the
    // recovery-code view with the enrollment skeleton before navigation.
    if (step.value === 'loading' || step.value === 'error' || step.value === 'not_enrolled' || step.value === 'enrolled') {
      step.value = 'loading'
    }
    return
  }

  // Preserve known content while a refresh is in flight. The status payload
  // remains usable, so a full-page skeleton would only add visual delay.
  if (p && !e) return

  if (e || !s) {
    if (step.value === 'loading' || step.value === 'error' || step.value === 'not_enrolled' || step.value === 'enrolled') {
      step.value = 'error'
    }
    return
  }
  // Only auto-transition from idle / transient-complete states so we
  // don't clobber an in-progress user flow (enrolling, recovery codes).
  if (step.value === 'loading' || step.value === 'error' || step.value === 'not_enrolled' || step.value === 'enrolled') {
    step.value = s.enabled ? 'enrolled' : 'not_enrolled'
  }
  // Only auto-enroll on the client to avoid SSR request-cross-contamination
  // and hydration mismatches. Set the guard before calling handleEnroll() to
  // prevent concurrent re-entry.
  if (import.meta.client && mounted && !s.enabled && !autoEnrollStarted.value && !enrollData.value && !isEnrolling.value) {
    autoEnrollStarted.value = true
    handleEnroll()
  }
}, { immediate: true })

// ─── Recovery codes ────────────────────────────────────────

const recoveryCodes = ref<string[]>([])
const recoveryCodesContext = ref<'enrollment' | 'regenerate'>('enrollment')

async function handleRecoveryCodesSaved() {
  if (step.value === 'completing_recovery_codes') return

  step.value = 'completing_recovery_codes'
  recoveryCodes.value = []
  try {
    await fetch2faStatus()
    toast.add({
      title: recoveryCodesContext.value === 'enrollment'
        ? t('profile.authentication.twoFactor.toasts.enabled')
        : t('profile.authentication.twoFactor.toasts.recoveryRegenerated'),
      icon: 'i-lucide-shield-check',
      color: 'success',
      class: toastClass,
    })
    await navigateTo('/profile/authentication')
  } finally {
    if (step.value === 'completing_recovery_codes') {
      step.value = 'show_recovery_codes'
    }
  }
}

async function copyRecoveryCodes() {
  try {
    await navigator.clipboard.writeText(recoveryCodes.value.join('\n'))
    toast.add({
      title: t('profile.authentication.twoFactor.toasts.recoveryCopied'),
      icon: 'i-lucide-clipboard-check',
      color: 'success',
      class: toastClass,
    })
  } catch {
    toast.add({
      title: t('profile.authentication.twoFactor.toasts.copyFailed'),
      icon: 'i-lucide-circle-alert',
      color: 'error',
      class: toastClass,
    })
  }
}

// ─── Disable flow ──────────────────────────────────────────

const showDisableModal = ref(false)
const disableCode = ref('')
const disablePassword = ref('')
const disableError = ref<string | null>(null)
const isDisabling = ref(false)
type DisableCodeMode = 'authenticator' | 'backup'
const disableCodeMode = ref<DisableCodeMode>('authenticator')
const isAuthenticatorDisableMode = computed(() => disableCodeMode.value === 'authenticator')

function normalizeAuthenticatorCode(value: string) {
  return value.replace(/\D/g, '').slice(0, 6)
}

function setDisableCode(value: string | number | null | undefined) {
  const rawValue = String(value ?? '')
  disableCode.value = isAuthenticatorDisableMode.value
    ? normalizeAuthenticatorCode(rawValue)
    : rawValue.replace(/[^a-zA-Z0-9]/g, '').slice(0, 10)
}

function setRegenerateCode(value: string | number | null | undefined) {
  regenerateCode.value = normalizeAuthenticatorCode(String(value ?? ''))
}

function preventNonNumericKey(event: KeyboardEvent) {
  if (event.ctrlKey || event.metaKey || event.altKey || event.key.length !== 1) return
  if (!/\d/.test(event.key)) event.preventDefault()
}

function preventInvalidDisableCodeKey(event: KeyboardEvent) {
  if (event.ctrlKey || event.metaKey || event.altKey || event.key.length !== 1) return
  const allowedPattern = isAuthenticatorDisableMode.value ? /\d/ : /[a-zA-Z0-9]/
  if (!allowedPattern.test(event.key)) event.preventDefault()
}

function switchDisableCodeMode(mode: DisableCodeMode): void {
  if (mode === disableCodeMode.value || isDisabling.value) return

  disableCodeMode.value = mode
  disableCode.value = ''
  disableError.value = null
}

const hasValidDisableCode = computed(() => isAuthenticatorDisableMode.value
  ? /^\d{6}$/.test(disableCode.value)
  : /^[a-zA-Z0-9]{10}$/.test(disableCode.value))

const canDisable = computed(() => {
  if (isDisabling.value || hasPassword.value === null || !hasValidDisableCode.value) {
    return false
  }

  return hasPassword.value === false || disablePassword.value.length > 0
})

function openDisableModal() {
  disableCode.value = ''
  disablePassword.value = ''
  disableError.value = null
  disableCodeMode.value = 'authenticator'
  showDisableModal.value = true
}

async function handleDisable() {
  if (!canDisable.value) return

  const code = disableCode.value.trim()
  isDisabling.value = true
  disableError.value = null
  try {
    await disableTwoFactor({
      code,
      password: hasPassword.value ? disablePassword.value : undefined,
    })
    showDisableModal.value = false
    disableCode.value = ''
    disablePassword.value = ''
    clearTwoFactorStatus()
    step.value = 'completing_disable'
    await fetch2faStatus()
    toast.add({
      title: t('profile.authentication.twoFactor.toasts.disabled'),
      icon: 'i-lucide-shield-off',
      color: 'info',
      class: toastClass,
    })
    await navigateTo('/profile/authentication')
  } catch (err) {
    if (step.value === 'completing_disable') {
      step.value = 'not_enrolled'
      return
    }
    disableError.value = getBffErrorMessage(err, 'profile.authentication.twoFactor.errors.disableFailed')
  } finally {
    isDisabling.value = false
  }
}

// ─── Regenerate recovery codes ─────────────────────────────

const showRegenerateModal = ref(false)
const regenerateCode = ref('')
const regenerateError = ref<string | null>(null)
const isRegenerating = ref(false)

function openRegenerateModal() {
  regenerateCode.value = ''
  regenerateError.value = null
  showRegenerateModal.value = true
}

async function handleRegenerate() {
  const code = regenerateCode.value.trim()
  if (!code) return
  isRegenerating.value = true
  regenerateError.value = null
  try {
    const data = await regenerateRecoveryCodes(code)
    clearTwoFactorStatus()
    recoveryCodes.value = data.recovery_codes
    recoveryCodesContext.value = 'regenerate'
    step.value = 'show_recovery_codes'
    showRegenerateModal.value = false
    regenerateCode.value = ''
  } catch (err) {
    regenerateError.value = getBffErrorMessage(err, 'profile.authentication.twoFactor.errors.invalidCode')
  } finally {
    isRegenerating.value = false
  }
}

// ─── Clipboard helpers ─────────────────────────────────────

async function copySecret() {
  if (!enrollData.value?.secret_display) return
  try {
    await navigator.clipboard.writeText(enrollData.value.secret_display)
    toast.add({
      title: t('profile.authentication.twoFactor.toasts.secretCopied'),
      icon: 'i-lucide-clipboard-check',
      color: 'success',
      class: toastClass,
    })
  } catch {
    toast.add({
      title: t('profile.authentication.twoFactor.toasts.secretCopyFailed'),
      icon: 'i-lucide-circle-alert',
      color: 'error',
      class: toastClass,
    })
  }
}

// ─── Error translation ─────────────────────────────────────

const BFF_ERROR_MESSAGE_KEYS: Record<string, string> = {
  UNAUTHORIZED: 'profile.authentication.twoFactor.errors.unauthorized',
  SESSION_EXPIRED: 'profile.authentication.twoFactor.errors.sessionExpired',
  SESSION_REVOKED: 'profile.authentication.twoFactor.errors.sessionRevoked',
  VALIDATION_ERROR: 'profile.authentication.twoFactor.errors.validation',
  INVALID_2FA_CODE: 'profile.authentication.twoFactor.errors.invalidCode',
  UPSTREAM_AUTH_ERROR: 'profile.authentication.twoFactor.errors.serviceUnavailable',
  NETWORK_ERROR: 'profile.authentication.twoFactor.errors.network',
  SERVER_ERROR: 'profile.authentication.twoFactor.errors.generic',
}

function getBffErrorMessage(err: unknown, fallbackKey: string): string {
  if (err && typeof err === 'object') {
    const e = err as { statusMessage?: string; statusCode?: number; data?: { error?: string }; message?: string }
    const code = e.statusMessage || e.data?.error || e.message
    if (code && typeof code === 'string' && BFF_ERROR_MESSAGE_KEYS[code]) {
      return t(BFF_ERROR_MESSAGE_KEYS[code])
    }
  }
  return t(fallbackKey)
}

// ─── Cleanup on unmount ────────────────────────────────────

onMounted(() => {
  isMounted.value = true
})

onBeforeUnmount(() => {
  qrGenerationRun += 1
  autoEnrollStarted.value = false
  enrollData.value = null
  recoveryCodes.value = []
  qrCodeDataUrl.value = null
  qrCodeError.value = null
})

// ─── Shared card UI presets ────────────────────────────────

const compactSettingsCardUi = {
  body: 'px-6 py-4 sm:px-7 sm:py-4',
}

const darkHeaderCardUi = {
  header: 'p-0',
  body: 'px-6 py-4 sm:px-7 sm:py-4',
}

const enrollDate = computed(() => {
  const at = status.value?.totp_enrolled_at
  if (!at) return ''
  return new Intl.DateTimeFormat(locale.value === 'es' ? 'es-MX' : 'en-US', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
    timeZone: 'UTC',
  }).format(new Date(at))
})
</script>

<template>
  <UToaster :expand="false">
    <div
      v-if="step === 'completing_recovery_codes' || step === 'completing_disable'"
      class="flex min-h-[24rem] flex-col items-center justify-center gap-4 text-center"
      role="status"
      aria-live="polite"
    >
      <UIcon name="i-lucide-loader-circle" class="size-6 animate-spin text-muted" aria-hidden="true" />
      <p class="text-sm font-medium text-default">
        {{ $t(step === 'completing_disable' ? 'profile.authentication.twoFactor.loading.updatingSettings' : 'profile.authentication.twoFactor.loading.finishingSetup') }}
      </p>
    </div>

    <div v-else class="mx-auto max-w-5xl space-y-4">
      <!-- ═══ Back link ═══════════════════════════════════════ -->
      <NuxtLink
        to="/profile/authentication"
        class="inline-flex items-center gap-1.5 text-sm text-muted hover:text-default transition-colors"
      >
        <UIcon name="i-lucide-arrow-left" class="size-4" />
        {{ $t('profile.authentication.twoFactor.back') }}
      </NuxtLink>

      <h1 class="text-2xl font-semibold text-default">{{ $t('profile.authentication.title') }}</h1>

      <!-- ═══ Loading ═════════════════════════════════════════ -->
      <template v-if="step === 'loading'">
        <UCard :ui="darkHeaderCardUi" class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto">
          <div class="space-y-6 py-1">
            <div class="grid gap-6 xl:grid-cols-[minmax(0,1.05fr)_20rem]">
              <div class="space-y-4">
                <USkeleton class="h-5 w-48 rounded-md" />
                <div class="space-y-3">
                  <USkeleton class="h-16 w-full rounded-xl" />
                  <USkeleton class="h-16 w-full rounded-xl" />
                  <USkeleton class="h-16 w-full rounded-xl" />
                </div>
              </div>
              <USkeleton class="aspect-square min-h-[18rem] w-full rounded-2xl" />
            </div>

            <div class="space-y-3 rounded-2xl border border-border-subtle bg-elevated/30 p-4">
              <USkeleton class="h-4 w-40 rounded-md" />
              <div class="flex gap-3">
                <USkeleton class="h-11 flex-1 rounded-xl" />
                <USkeleton class="h-11 w-28 rounded-xl" />
              </div>
            </div>
          </div>
        </UCard>

        <UCard :ui="darkHeaderCardUi" class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto">
          <div class="space-y-4 py-1">
            <div class="space-y-2">
              <USkeleton class="h-5 w-44 rounded-md" />
              <USkeleton class="h-4 w-80 rounded-md" />
            </div>
            <div class="flex flex-wrap gap-3">
              <USkeleton
                v-for="slot in 6"
                :key="slot"
                class="h-14 w-12 rounded-xl"
              />
            </div>
            <div class="flex flex-col gap-3 sm:flex-row">
              <USkeleton class="h-11 w-32 rounded-xl" />
              <USkeleton class="h-11 w-40 rounded-xl" />
            </div>
          </div>
        </UCard>
      </template>

      <!-- ═══ Error ═══════════════════════════════════════════ -->
      <UAlert
        v-else-if="step === 'error'"
        color="error"
        variant="soft"
        role="alert"
        :title="$t('profile.authentication.twoFactor.errors.statusTitle')"
        :description="$t('profile.authentication.twoFactor.errors.statusDescription')"
      />

      <!-- ═══ Not enrolled — Enable ═══════════════════════════ -->
      <template v-else-if="step === 'not_enrolled'">
        <UCard :ui="compactSettingsCardUi" class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto">
          <template #header>
            <div class="flex items-center gap-2">
              <UIcon name="i-lucide-shield-check" class="size-4 text-muted" />
              <h2 class="text-sm font-semibold text-default">{{ $t('profile.authentication.twoFactor.enable.title') }}</h2>
            </div>
          </template>

          <div class="space-y-4">
            <p class="text-sm text-muted">
              {{ $t('profile.authentication.twoFactor.enable.description') }}
            </p>

            <UAlert
              v-if="enrollmentError"
              color="error"
              variant="soft"
              role="alert"
              :title="$t('profile.authentication.twoFactor.errors.enrollmentFailed')"
              :description="enrollmentError || ''"
            />

            <div v-if="isEnrolling" class="flex items-center gap-2 text-sm text-muted">
              <UIcon name="i-lucide-loader-2" class="size-4 animate-spin" />
              {{ $t('profile.authentication.twoFactor.enable.starting') }}
            </div>
          </div>
        </UCard>
      </template>

      <!-- ═══ Enrolling — QR + secret + code input ════════════ -->
      <template v-else-if="step === 'enrolling'">
        <UCard :ui="darkHeaderCardUi" class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto">
          <template #header>
            <div class="-mx-6 rounded-t-[inherit] bg-[var(--color-session-header)] px-6 py-4 sm:-mx-7 sm:px-7 sm:py-4">
              <div class="space-y-1">
                <div class="flex items-center gap-2 max-desktop:px-3">
                  <UIcon name="i-lucide-shield-check" class="size-4 text-muted" />
                  <h2 class="text-sm font-semibold text-default max-desktop:whitespace-nowrap">{{ $t('profile.authentication.twoFactor.setup.title') }}</h2>
                </div>
                <p class="text-sm text-muted max-desktop:mt-[6px] max-desktop:px-3 max-desktop:whitespace-normal max-desktop:break-words">
                  {{ $t('profile.authentication.twoFactor.setup.description') }}
                </p>
              </div>
            </div>
          </template>

          <div class="space-y-5">
            <div class="grid gap-5 xl:grid-cols-[minmax(0,1fr)_17rem] xl:items-center">
              <div class="relative flex flex-col gap-5 pl-1">
                <div
                  v-for="(item, index) in setupSteps"
                  :key="item.title"
                  class="relative flex items-start gap-3"
                >
                  <div class="relative flex shrink-0 flex-col items-center">
                    <div class="flex size-7 items-center justify-center rounded-full border border-border-subtle bg-elevated/25 text-[0.72rem] font-semibold text-default">
                      {{ index + 1 }}
                    </div>
                    <div
                      v-if="index < setupSteps.length - 1"
                      class="mt-2 h-8 w-px bg-border-subtle/80"
                    />
                  </div>

                  <div class="min-w-0 pt-0.5">
                    <h3 class="text-[0.9rem] font-semibold text-default">
                      {{ item.title }}
                    </h3>
                    <p class="mt-0.75 max-w-[24rem] text-[0.83rem] leading-5 text-muted">
                      {{ item.description }}
                    </p>
                  </div>
                </div>
              </div>

              <div class="flex justify-center xl:justify-end">
                <div class="grid size-[16rem] place-items-center rounded-xl bg-[var(--color-qr-frame)] p-3">
                  <USkeleton
                    v-if="isGeneratingQrCode"
                    class="h-[14.5rem] w-[14.5rem] rounded-lg"
                  />

                  <img
                    v-else-if="qrCodeDataUrl"
                    :src="qrCodeDataUrl"
                    :alt="$t('profile.authentication.twoFactor.setup.qrAlt')"
                    class="block h-[14.5rem] w-[14.5rem] rounded-lg bg-white"
                  >

                  <UIcon
                    v-else
                    name="i-lucide-qr-code"
                    class="size-12 text-muted"
                    :aria-label="$t('profile.authentication.twoFactor.setup.qrUnavailable')"
                  />
                </div>
              </div>
            </div>

            <div class="rounded-2xl border border-border-subtle bg-elevated/20 p-4">
              <div class="space-y-3">
                <div class="space-y-0.5">
                  <h3 class="text-sm font-semibold text-default">{{ $t('profile.authentication.twoFactor.setup.manual.title') }}</h3>
                  <p class="text-sm text-muted">
                    {{ $t('profile.authentication.twoFactor.setup.manual.description') }}
                  </p>
                </div>

                <div class="flex flex-col gap-2.5 sm:flex-row">
                  <code class="two-factor-secret-key min-w-0 flex-1 rounded-xl border border-border-subtle bg-default px-4 py-2.5 text-sm font-mono text-default break-all max-desktop:block max-desktop:min-w-0 max-desktop:w-full max-desktop:max-w-full max-desktop:text-xs max-desktop:leading-[18px] max-desktop:tracking-[-0.15px] max-desktop:whitespace-nowrap max-desktop:break-normal max-desktop:overflow-x-auto max-desktop:overflow-y-hidden">
                    {{ enrollData?.secret_display ?? '—' }}
                  </code>
                  <UButton
                    v-if="enrollData?.secret_display"
                    class="btn-dark-secondary shrink-0"
                    icon="i-lucide-copy"
                    @click="copySecret"
                  >
                    {{ $t('profile.authentication.twoFactor.actions.copy') }}
                  </UButton>
                </div>

                <div v-if="qrCodeError" class="rounded-xl border border-border-subtle bg-elevated/30 px-3 py-2 text-xs text-muted">
                  {{ qrCodeError }}
                </div>

              </div>
            </div>
          </div>
        </UCard>

        <!-- Step 2: Verification code -->
        <UCard :ui="darkHeaderCardUi" class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto">
          <template #header>
            <div class="-mx-6 rounded-t-[inherit] bg-[var(--color-session-header)] px-6 py-4 sm:-mx-7 sm:px-7 sm:py-4">
              <div class="space-y-1">
                <div class="flex items-center gap-2 max-desktop:px-3">
                  <UIcon name="i-lucide-key-round" class="size-4 text-muted" />
                  <h2 class="text-sm font-semibold text-default max-desktop:whitespace-nowrap">{{ $t('profile.authentication.twoFactor.verify.title') }}</h2>
                </div>
                <p class="text-sm text-muted max-desktop:mt-[6px] max-desktop:px-3 max-desktop:whitespace-normal max-desktop:break-words">
                  {{ $t('profile.authentication.twoFactor.verify.description') }}
                </p>
              </div>
            </div>
          </template>

          <div class="space-y-3.5">
            <UAlert
              v-if="enrollmentError"
              color="error"
              variant="soft"
              role="alert"
              :title="$t('profile.authentication.twoFactor.errors.verificationFailed')"
              :description="enrollmentError || ''"
            />

            <div class="space-y-3.5">
              <UFormField :label="$t('profile.authentication.twoFactor.verify.codeLabel')" class="w-full">
                <UPinInput
                  v-model="verificationDigits"
                  :length="6"
                  type="number"
                  otp
                  autofocus
                  fixed
                  :disabled="isConfirming"
                  placeholder="○"
                  class="w-full"
                  :ui="{
                    root: 'relative flex w-full items-center gap-2.5 max-desktop:flex-nowrap max-desktop:gap-[6px] max-desktop:overflow-visible',
                    base: 'h-12 w-11 rounded-xl border border-border-subtle bg-elevated/30 text-center text-base font-semibold text-default shadow-none transition-colors focus:border-accented max-desktop:flex-[0_0_44px] max-desktop:w-[44px] max-desktop:min-w-[44px] max-desktop:max-w-[44px] max-desktop:h-[48px]',
                  }"
                  @complete="handleConfirm"
                />
              </UFormField>

              <div class="flex flex-col gap-2.5 sm:flex-row sm:items-center">
                <UButton
                  class="btn-cream"
                  :loading="isConfirming"
                  :disabled="isConfirming || verificationCode.trim().length < 6"
                  @click="handleConfirm"
                >
                  {{ $t('profile.authentication.twoFactor.actions.verify') }}
                </UButton>

                <UButton
                  class="btn-dark-secondary"
                  :disabled="isConfirming"
                  @click="cancelEnrollment"
                >
                  {{ $t('profile.authentication.twoFactor.actions.cancelEnrollment') }}
                </UButton>
              </div>
            </div>
          </div>
        </UCard>
      </template>

      <!-- ═══ Recovery codes ══════════════════════════════════ -->
      <template v-else-if="step === 'show_recovery_codes'">
        <UCard :ui="compactSettingsCardUi" class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto">
          <template #header>
            <div class="flex items-center gap-2">
              <UIcon name="i-lucide-file-lock" class="size-4 text-muted" />
              <h2 class="text-sm font-semibold text-default">{{ $t('profile.authentication.twoFactor.recovery.title') }}</h2>
            </div>
          </template>

          <div class="space-y-4">
            <UAlert
              color="warning"
              variant="soft"
              role="status"
              :title="$t('profile.authentication.twoFactor.recovery.saveTitle')"
              :description="$t('profile.authentication.twoFactor.recovery.saveDescription')"
            />

            <div class="grid grid-cols-1 gap-x-6 gap-y-1.5 sm:grid-cols-2">
              <div
                v-for="(code, index) in recoveryCodes"
                :key="index"
                class="flex items-center gap-2"
              >
                <span class="text-xs text-muted tabular-nums w-4 text-right">{{ index + 1 }}.</span>
                <code class="rounded bg-muted/10 px-2 py-1 text-sm font-mono text-default tracking-wide">
                  {{ code }}
                </code>
              </div>
            </div>

            <div class="flex flex-col gap-3 sm:flex-row">
              <UButton
                class="btn-dark-secondary"
                @click="copyRecoveryCodes"
              >
                <UIcon name="i-lucide-copy" class="size-4" />
                {{ $t('profile.authentication.twoFactor.recovery.copyAll') }}
              </UButton>
              <UButton
                class="btn-cream"
                @click="handleRecoveryCodesSaved"
              >
                {{ $t('profile.authentication.twoFactor.recovery.saved') }}
              </UButton>
            </div>
          </div>
        </UCard>
      </template>

      <!-- ═══ Enrolled — management ═══════════════════════════ -->
      <template v-else-if="step === 'enrolled'">
        <!-- Status card -->
        <UCard :ui="compactSettingsCardUi" class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto">
          <template #header>
            <div class="flex items-center gap-2">
              <UIcon name="i-lucide-shield-check" class="size-4 text-success" />
              <h2 class="text-sm font-semibold text-default">{{ $t('profile.authentication.title') }}</h2>
            </div>
          </template>

          <div class="space-y-4">
            <p class="text-sm text-muted">
              {{ $t('profile.authentication.twoFactor.management.description') }}
            </p>
            <dl class="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <dt class="text-xs font-medium text-muted">{{ $t('profile.authentication.twoFactor.management.status') }}</dt>
                <dd class="mt-0.5 text-sm text-default flex items-center gap-1.5">
                  <span class="inline-block size-2 rounded-full bg-success" />
                  {{ $t('profile.authentication.twoFactor.management.enabled') }}
                </dd>
              </div>
              <div v-if="enrollDate">
                <dt class="text-xs font-medium text-muted">{{ $t('profile.authentication.twoFactor.management.enrolledSince') }}</dt>
                <dd class="mt-0.5 text-sm text-default">{{ enrollDate }}</dd>
              </div>
              <div>
                <dt class="text-xs font-medium text-muted">{{ $t('profile.authentication.twoFactor.management.recoveryCodes') }}</dt>
                <dd class="mt-0.5 text-sm text-default">
                  {{ $t('profile.authentication.twoFactor.management.remaining', { count: status?.recovery_codes_count ?? 0 }) }}
                </dd>
              </div>
            </dl>

            <div class="flex flex-col gap-2.5 pt-2 sm:flex-row">
              <UButton
                class="btn-dark-secondary"
                @click="openRegenerateModal"
              >
                {{ $t('profile.authentication.twoFactor.regenerate.action') }}
              </UButton>
              <UButton
                color="error"
                variant="outline"
                @click="openDisableModal"
              >
                <UIcon name="i-lucide-trash-2" class="size-4" />
                {{ $t('profile.authentication.twoFactor.disable.action') }}
              </UButton>
            </div>
          </div>
        </UCard>

        <!-- ═══ Disable modal ═════════════════════════════════ -->
        <UModal
          v-model:open="showDisableModal"
          :title="$t('profile.authentication.twoFactor.disable.title')"
          :ui="{
            overlay: 'bg-[var(--color-backdrop)]',
            content: 'bg-[var(--color-modal-surface)]',
            footer: 'justify-end',
          }"
        >
          <template #body>
            <div class="space-y-4">
              <UAlert
                color="warning"
                variant="soft"
                role="status"
                :title="$t('profile.authentication.twoFactor.disable.warningTitle')"
                :description="$t('profile.authentication.twoFactor.disable.warningDescription')"
              />

              <UAlert
                v-if="disableError"
                color="error"
                variant="soft"
                role="alert"
                :title="$t('profile.authentication.twoFactor.errors.disableTitle')"
                :description="disableError || ''"
              />

              <UFormField :label="$t(isAuthenticatorDisableMode ? 'profile.authentication.twoFactor.fields.authenticatorCode' : 'profile.authentication.twoFactor.fields.backupCode')" required>
                <UInput
                  :model-value="disableCode"
                  :placeholder="isAuthenticatorDisableMode ? '000000' : 'ABCDEFGHIJ'"
                  :maxlength="isAuthenticatorDisableMode ? 6 : 10"
                  :inputmode="isAuthenticatorDisableMode ? 'numeric' : 'text'"
                  :pattern="isAuthenticatorDisableMode ? '[0-9]*' : '[A-Za-z0-9]*'"
                  autocomplete="one-time-code"
                  :disabled="isDisabling"
                  :class="isAuthenticatorDisableMode
                    ? 'w-full font-mono text-lg tracking-[0.3em] text-center'
                    : 'w-full font-mono text-lg tracking-[0.2em] text-center'"
                  @update:model-value="setDisableCode"
                  @keydown="preventInvalidDisableCodeKey"
                  @keydown.enter="handleDisable"
                />
                <UButton
                  type="button"
                  color="neutral"
                  variant="link"
                  class="secondary-link -ml-2 mt-1 w-fit px-2 text-sm font-medium"
                  :disabled="isDisabling"
                  @click="switchDisableCodeMode(isAuthenticatorDisableMode ? 'backup' : 'authenticator')"
                >
                  {{ $t(isAuthenticatorDisableMode ? 'profile.authentication.twoFactor.actions.useBackupCode' : 'profile.authentication.twoFactor.actions.useAuthenticatorCode') }}
                </UButton>
              </UFormField>

              <UFormField v-if="hasPassword === true" :label="$t('profile.authentication.twoFactor.fields.password')" required>
                <UInput
                  v-model="disablePassword"
                  type="password"
                  :placeholder="$t('profile.authentication.twoFactor.fields.passwordPlaceholder')"
                  autocomplete="current-password"
                  required
                  :disabled="isDisabling"
                  class="w-full"
                />
              </UFormField>

              <div v-else-if="hasPassword === null" class="space-y-2" aria-live="polite">
                <USkeleton class="h-4 w-20" />
                <USkeleton class="h-10 w-full" />
              </div>
            </div>
          </template>

          <template #footer>
            <UButton
              class="btn-dark-secondary !h-11"
              :disabled="isDisabling"
              @click="() => { showDisableModal = false }"
            >
              {{ $t('profile.authentication.twoFactor.actions.cancel') }}
            </UButton>
            <UButton
              color="error"
              class="!h-11 !border !border-[var(--color-error-border)]"
              :loading="isDisabling"
              :disabled="!canDisable"
              @click="handleDisable"
            >
              {{ $t('profile.authentication.twoFactor.disable.action') }}
            </UButton>
          </template>
        </UModal>

        <!-- ═══ Regenerate recovery codes modal ═══════════════ -->
        <UModal
          v-model:open="showRegenerateModal"
          :title="$t('profile.authentication.twoFactor.regenerate.title')"
          :ui="{
            overlay: 'bg-[var(--color-backdrop)]',
            content: 'bg-[var(--color-modal-surface)]',
            footer: 'justify-end',
          }"
        >
          <template #body>
            <div class="space-y-4">
              <UAlert
                color="warning"
                variant="soft"
                role="status"
                :title="$t('profile.authentication.twoFactor.regenerate.warningTitle')"
                :description="$t('profile.authentication.twoFactor.regenerate.warningDescription')"
              />

              <UAlert
                v-if="regenerateError"
                color="error"
                variant="soft"
                role="alert"
                :title="$t('profile.authentication.twoFactor.errors.verificationFailed')"
                :description="regenerateError || ''"
              />

              <UFormField :label="$t('profile.authentication.twoFactor.fields.authenticatorCode')" required>
                <UInput
                  :model-value="regenerateCode"
                  placeholder="000000"
                  maxlength="6"
                  inputmode="numeric"
                  pattern="[0-9]*"
                  autocomplete="one-time-code"
                  :disabled="isRegenerating"
                  class="w-full font-mono text-lg tracking-[0.3em] text-center"
                  @update:model-value="setRegenerateCode"
                  @keydown="preventNonNumericKey"
                  @keydown.enter="handleRegenerate"
                />
              </UFormField>
            </div>
          </template>

          <template #footer>
            <UButton
              class="btn-dark-secondary"
              :disabled="isRegenerating"
              @click="() => { showRegenerateModal = false }"
            >
              {{ $t('profile.authentication.twoFactor.actions.cancel') }}
            </UButton>
            <UButton
              class="btn-cream"
              :loading="isRegenerating"
              :disabled="isRegenerating || regenerateCode.trim().length < 6"
              @click="handleRegenerate"
            >
              {{ $t('profile.authentication.twoFactor.regenerate.action') }}
            </UButton>
          </template>
        </UModal>
      </template>
    </div>
  </UToaster>
</template>

<style scoped>
.secondary-link {
  color: var(--color-link);
}

.secondary-link:hover {
  color: var(--color-link-hover);
  text-decoration: underline;
  text-underline-offset: 3px;
}

.secondary-link:focus-visible {
  border-radius: 2px;
  outline: 2px solid var(--color-link-focus);
  outline-offset: 2px;
}

@media (max-width: 74.999rem) {
  .two-factor-secret-key {
    white-space: nowrap;
    overflow-x: auto;
    overflow-y: hidden;
    scrollbar-width: none;
    -ms-overflow-style: none;
  }

  .two-factor-secret-key::-webkit-scrollbar {
    display: none;
  }
}
</style>
