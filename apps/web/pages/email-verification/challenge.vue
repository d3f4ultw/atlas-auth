<script setup lang="ts">
import { clearAuthMe } from '~/composables/useAuthMe'
import { resolveRequestedPostAuthRoute } from '~/utils/post-auth-route'

import type { VerifyEmailResponse, ResendEmailResponse } from '~/composables/useWebAuth'

type ChallengeBootstrapState = 'checking' | 'valid' | 'error'

interface ChallengeStatusResponse {
  readonly valid: boolean
  readonly type?: string
  readonly email?: string
}

function isValidChallengeStatusResponse(value: unknown): value is ChallengeStatusResponse {
  if (typeof value !== 'object' || value === null) return false
  const record = value as Record<string, unknown>
  if (typeof record.valid !== 'boolean') return false
  if (record.valid === true && 'type' in record && typeof record.type !== 'string') return false
  if ('email' in record && typeof record.email !== 'string') return false
  if (record.valid === false && 'email' in record) return false
  return true
}

definePageMeta({
  layout: 'auth',
})

const {
  verifyEmailVerification,
  verifyRegistrationContinuation,
  resendEmailVerification,
  resendRegistrationContinuation,
} = useWebAuth()
const { refresh: refreshAuth } = useAuth()
const runtimeConfig = useRuntimeConfig()
const { t } = useI18n()
const route = useRoute()

const CODE_LENGTH = 8
const codeDigits = ref<string[]>(Array.from({ length: CODE_LENGTH }, () => ''))
const code = computed(() => codeDigits.value.join(''))
const codeCharacters = computed(() => codeDigits.value)
const codeInputs = ref<Array<HTMLInputElement | null>>([])
const destinationEmail = ref<string | null>(null)
const bootstrapState = ref<ChallengeBootstrapState>('checking')
const isVerifying = ref(false)
const isResending = ref(false)
const isCompleting = ref(false)
const errorMessage = ref<string | null>(null)
const challengeExpired = ref(false)
const rateLimited = ref(false)
const resendLimitReached = ref(false)
const accountLimitReached = ref(false)
const resendSuccess = ref(false)
const isCodeInvalid = ref(false)
const isCodeInputFocused = ref(false)
const activeCodeIndex = ref(0)
// C3 field-level descriptor: only present when the active error targets this
// specific input. Tied to the existing UAlert so no parallel message is added.
const codeErrorId = computed(() => isCodeInvalid.value ? 'email-verification-code-error' : null)

const RESEND_COOLDOWN_SECONDS = 180
const resendCooldownRemaining = ref(0)
let resendCooldownTimer: ReturnType<typeof setInterval> | null = null
let isClientReady = false
let codeEditRevision = 0
let lastAutoAttemptedRevision = -1
let stopAutoVerification: (() => void) | null = null

const {
  data: challengeBootstrap,
  error: challengeBootstrapError,
  refresh: refreshChallengeBootstrap,
} = await useAsyncData<unknown>('email-verification-challenge-bootstrap', async () => {
  if (import.meta.server) {
    const event = useRequestEvent()
    if (!event) throw new Error('SSR request context unavailable')

    const getChallengeStatus = event.context.getChallengeStatus as (() => Promise<unknown>) | undefined
    if (!getChallengeStatus) throw new Error('SSR challenge status helper unavailable')
    return getChallengeStatus()
  }

  return $fetch(route.query.codeSent === '1'
    ? '/api/bff/auth/registration-continuation-status'
    : '/api/bff/auth/challenge', {
    credentials: 'same-origin',
  })
}, {
  server: true,
})

function startResendCooldown(seconds: number) {
  if (resendCooldownTimer) {
    clearInterval(resendCooldownTimer)
    resendCooldownTimer = null
  }
  resendCooldownRemaining.value = seconds
  resendCooldownTimer = setInterval(() => {
    if (resendCooldownRemaining.value <= 1) {
      resendCooldownRemaining.value = 0
      if (resendCooldownTimer) {
        clearInterval(resendCooldownTimer)
        resendCooldownTimer = null
      }
      return
    }
    resendCooldownRemaining.value -= 1
  }, 1000)
}

function stopResendCooldown() {
  if (resendCooldownTimer) {
    clearInterval(resendCooldownTimer)
    resendCooldownTimer = null
  }
  resendCooldownRemaining.value = 0
}

const resendCooldownLabel = computed(() => {
  const m = Math.floor(resendCooldownRemaining.value / 60)
  const s = resendCooldownRemaining.value % 60
  return `${m}:${String(s).padStart(2, '0')}`
})

onBeforeUnmount(() => {
  isClientReady = false
  stopAutoVerification?.()
  stopResendCooldown()
})

async function applyChallengeBootstrap(response: unknown): Promise<void> {
  if (!isValidChallengeStatusResponse(response)) {
    bootstrapState.value = 'error'
    return
  }

  if (response.valid && route.query.codeSent === '1') {
    destinationEmail.value = null
    bootstrapState.value = 'valid'
    return
  }

  if (response.valid && response.type === 'email_verification_login') {
    destinationEmail.value = response.email ?? null
    bootstrapState.value = 'valid'
    return
  }

  if (response.valid && response.type === 'totp') {
    await navigateTo('/login', { replace: true })
    return
  }

  if (!response.valid) {
    destinationEmail.value = null
    await navigateTo('/login', { replace: true })
    return
  }

  bootstrapState.value = 'error'
}

async function checkBootstrap(): Promise<void> {
  bootstrapState.value = 'checking'

  try {
    await refreshChallengeBootstrap()
    if (challengeBootstrapError.value) {
      bootstrapState.value = 'error'
      return
    }

    await applyChallengeBootstrap(challengeBootstrap.value)
  }
  catch {
    bootstrapState.value = 'error'
  }
}

async function onRetry() {
  await checkBootstrap()
}

if (challengeBootstrapError.value) {
  bootstrapState.value = 'error'
}
else {
  await applyChallengeBootstrap(challengeBootstrap.value)
}

onMounted(() => {
  isClientReady = true
  if (bootstrapState.value === 'valid' && route.query.codeSent === '1') {
    startResendCooldown(RESEND_COOLDOWN_SECONDS)
  }
})

const errorMessages: Record<string, string> = {
  VALIDATION_ERROR: t('auth.emailVerification.errors.invalidCode'),
  SESSION_EXPIRED: t('auth.emailVerification.errors.expiredChallenge'),
  NETWORK_ERROR: t('auth.emailVerification.errors.network'),
  SERVER_ERROR: t('auth.emailVerification.errors.generic'),
}

function assignCodeInputRef(element: unknown, index: number): void {
  codeInputs.value[index] = element instanceof HTMLInputElement ? element : null
}

function sanitizeCode(value: string | number | null | undefined): string {
  return String(value ?? '').replace(/[^a-zA-Z0-9]/g, '').slice(0, 8)
}

function updateCodeDigits(nextDigits: readonly string[]): void {
  const normalizedDigits = Array.from(
    { length: CODE_LENGTH },
    (_, index) => sanitizeCode(nextDigits[index]).slice(0, 1),
  )
  const changed = normalizedDigits.some((digit, index) => digit !== codeDigits.value[index])

  if (changed) {
    codeDigits.value = normalizedDigits
    codeEditRevision += 1
  }

  // Editing the code clears the field-level invalid discriminator so the
  // stale `aria-invalid` / `aria-describedby` cannot linger while the
  // user is still typing. The next VALIDATION_ERROR response in onSubmit
  // (response branch or mapCaughtError) re-asserts it.
  isCodeInvalid.value = false
}

function setCode(value: string | number | null | undefined): void {
  const nextCode = String(value ?? '').replace(/[^a-zA-Z0-9]/g, '').slice(0, 8)
  const nextDigits = Array.from(
    { length: CODE_LENGTH },
    (_, index) => nextCode[index] ?? '',
  )

  updateCodeDigits(nextDigits)
  if (nextCode.length === 0) {
    activeCodeIndex.value = 0
  }
}

function setCodeDigit(index: number, value: string): void {
  const nextDigits = [...codeDigits.value]
  nextDigits[index] = value
  updateCodeDigits(nextDigits)
}

function setCodeDigitsAt(index: number, value: string): number {
  const characters = sanitizeCode(value)
    .slice(0, CODE_LENGTH - index)
    .split('')
  const nextDigits = [...codeDigits.value]

  if (characters.length === 0) {
    nextDigits[index] = ''
  }
  else {
    characters.forEach((character, offset) => {
      nextDigits[index + offset] = character
    })
  }

  updateCodeDigits(nextDigits)
  return characters.length
}

function focusCodeInput(index = activeCodeIndex.value): void {
  const nextIndex = Math.min(Math.max(index, 0), CODE_LENGTH - 1)
  activeCodeIndex.value = nextIndex

  nextTick(() => {
    const input = codeInputs.value[nextIndex]
    if (!input) return
    input.focus()
    input.select()
  })
}

function setCodeFromInput(event: Event, index: number): void {
  const input = event.currentTarget as HTMLInputElement
  const insertedLength = setCodeDigitsAt(index, input.value)
  input.value = codeCharacters.value[index] ?? ''

  if (insertedLength > 0) {
    focusCodeInput(Math.min(index + insertedLength, CODE_LENGTH - 1))
  }
}

function handleCodeInputFocus(index: number): void {
  isCodeInputFocused.value = true
  activeCodeIndex.value = index

  nextTick(() => {
    codeInputs.value[index]?.select()
  })
}

function handleCodeInputBlur(): void {
  isCodeInputFocused.value = false
}

function handleCodeInputClick(index: number): void {
  activeCodeIndex.value = index
  codeInputs.value[index]?.select()
}

function preventInvalidKey(event: KeyboardEvent, index: number): void {
  if (event.key === 'ArrowLeft' || event.key === 'ArrowRight' || event.key === 'Home' || event.key === 'End') {
    event.preventDefault()
    const nextIndex = event.key === 'ArrowLeft'
      ? index - 1
      : event.key === 'ArrowRight'
        ? index + 1
        : event.key === 'Home'
          ? 0
          : CODE_LENGTH - 1
    focusCodeInput(nextIndex)
    return
  }

  if (event.key === 'Backspace') {
    event.preventDefault()
    if (codeCharacters.value[index]) {
      setCodeDigit(index, '')
    }
    else if (index > 0) {
      setCodeDigit(index - 1, '')
      focusCodeInput(index - 1)
    }
    return
  }

  if (event.key === 'Delete') {
    event.preventDefault()
    setCodeDigit(index, '')
    return
  }

  if (event.ctrlKey || event.metaKey || event.altKey || event.key.length !== 1) return
  if (!/[a-zA-Z0-9]/.test(event.key)) {
    event.preventDefault()
    return
  }

  event.preventDefault()
  setCodeDigit(index, event.key)
  focusCodeInput(Math.min(index + 1, CODE_LENGTH - 1))
}

function handleCodePaste(event: ClipboardEvent, index: number): void {
  const pastedCode = event.clipboardData?.getData('text') ?? ''
  if (!pastedCode) {
    event.preventDefault()
    return
  }

  event.preventDefault()
  const insertedLength = setCodeDigitsAt(index, pastedCode)
  if (insertedLength > 0) {
    focusCodeInput(Math.min(index + insertedLength, CODE_LENGTH - 1))
  }
}

function hasValidCode(): boolean {
  return /^[a-zA-Z0-9]{8}$/.test(code.value)
}

function getErrorMessage(response: VerifyEmailResponse | ResendEmailResponse): string {
  if (response.error && response.error in errorMessages) {
    return errorMessages[response.error]!
  }
  return errorMessages.SERVER_ERROR!
}

function getStringProperty(value: unknown, key: string): string | null {
  if (typeof value !== 'object' || value === null || !(key in value)) return null
  const property = Reflect.get(value, key)
  return typeof property === 'string' ? property : null
}

function getBffErrorCode(error: unknown): string | null {
  const data = typeof error === 'object' && error !== null && 'data' in error
    ? Reflect.get(error, 'data')
    : null

  return getStringProperty(data, 'statusMessage')
    ?? getStringProperty(data, 'error')
    ?? getStringProperty(error, 'statusMessage')
}

function getErrorStatus(error: unknown): number | null {
  if (typeof error !== 'object' || error === null) return null

  const statusCode = 'statusCode' in error ? Reflect.get(error, 'statusCode') : null
  if (typeof statusCode === 'number') return statusCode

  const response = 'response' in error ? Reflect.get(error, 'response') : null
  if (typeof response !== 'object' || response === null) return null

  const status = 'status' in response ? Reflect.get(response, 'status') : null
  return typeof status === 'number' ? status : null
}

function enterExpiredState(): void {
  challengeExpired.value = true
  errorMessage.value = null
  isCodeInvalid.value = false
  resendSuccess.value = false
}

function mapCaughtError(error: unknown): void {
  const bffErrorCode = getBffErrorCode(error)
  const status = getErrorStatus(error)

  // Default: do not mark the code input invalid; only the explicit
  // VALIDATION_ERROR branch below opts in to field-level invalidity.
  isCodeInvalid.value = false

  if (bffErrorCode === 'SESSION_EXPIRED' || status === 401) {
    enterExpiredState()
    return
  }

  if (bffErrorCode === 'ACCOUNT_RESEND_LIMIT_REACHED') {
    accountLimitReached.value = true
    resendSuccess.value = false
    stopResendCooldown()
    errorMessage.value = t('auth.emailVerification.errors.accountLimitReached')
    return
  }

  if (bffErrorCode === 'RESEND_LIMIT_REACHED') {
    resendLimitReached.value = true
    resendSuccess.value = false
    stopResendCooldown()
    errorMessage.value = t('auth.emailVerification.errors.resendLimitReached')
    return
  }

  if (bffErrorCode === 'RESEND_COOLDOWN') {
    resendSuccess.value = false
    startResendCooldown(RESEND_COOLDOWN_SECONDS)
    errorMessage.value = null
    return
  }

  if (status === 429) {
    rateLimited.value = true
    startResendCooldown(RESEND_COOLDOWN_SECONDS)
    errorMessage.value = null
    return
  }

  if (bffErrorCode === 'VALIDATION_ERROR') {
    errorMessage.value = t('auth.emailVerification.errors.invalidCode')
    isCodeInvalid.value = true
    nextTick(() => {
      focusCodeInput(activeCodeIndex.value)
    })
    return
  }

  if (bffErrorCode === 'NETWORK_ERROR' || error instanceof TypeError) {
    errorMessage.value = t('auth.emailVerification.errors.network')
    return
  }

  errorMessage.value = t('auth.emailVerification.errors.generic')
}

async function onSubmit() {
  if (isVerifying.value || isResending.value || isCompleting.value || challengeExpired.value) return
  if (!hasValidCode()) return

  errorMessage.value = null
  isCodeInvalid.value = false
  resendSuccess.value = false
  rateLimited.value = false
  isVerifying.value = true

  try {
    const response = route.query.codeSent === '1'
      ? await verifyRegistrationContinuation(code.value)
      : await verifyEmailVerification(code.value)

    if (response.authenticated && response.user) {
      isCompleting.value = true
      clearAuthMe()

      // Refresh Sidebase `useAuth()` reactive state so the same tab sees the
      // newly-created Auth.js session cookie. `sessionRefresh` is disabled in
      // `nuxt.config.ts`, so this explicit refresh is required.
      await refreshAuth()

      await navigateTo(resolveRequestedPostAuthRoute(
        route.query.codeSent === '1' ? undefined : route.query.returnTo,
        runtimeConfig.public.postAuthRoute,
      ))
      return
    }

    if (response.error === 'SESSION_EXPIRED') {
      enterExpiredState()
      return
    }

    errorMessage.value = getErrorMessage(response)
    // Only mark the code input invalid for an actual validation rejection;
    // session/network/server failures stay form-level.
    isCodeInvalid.value = response.error === 'VALIDATION_ERROR'

    // Keep the input focused so the user can retry on INVALID_CODE.
    nextTick(() => {
      focusCodeInput(activeCodeIndex.value)
    })
  }
  catch (error) {
    mapCaughtError(error)
  }
  finally {
    isVerifying.value = false
  }
}

stopAutoVerification = watch(code, () => {
  if (
    !isClientReady
    || !hasValidCode()
    || isVerifying.value
    || isResending.value
    || isCompleting.value
    || challengeExpired.value
    || lastAutoAttemptedRevision === codeEditRevision
  ) return

  // Reserve this edit revision before calling the shared async submission
  // function. This makes a paste, watcher flush, and button click converge on
  // one request even when they occur in the same event loop turn.
  lastAutoAttemptedRevision = codeEditRevision
  void onSubmit()
})

async function onResend() {
  if (isResending.value || isVerifying.value || isCompleting.value || challengeExpired.value || resendLimitReached.value || accountLimitReached.value || resendCooldownRemaining.value > 0) return

  errorMessage.value = null
  isCodeInvalid.value = false
  resendSuccess.value = false
  rateLimited.value = false
  isResending.value = true

  try {
    const response = route.query.codeSent === '1'
      ? await resendRegistrationContinuation()
      : await resendEmailVerification()

    if (response.status === 'ok') {
      setCode('')
      resendSuccess.value = true
      startResendCooldown(
        typeof response.retryAfterSeconds === 'number' && response.retryAfterSeconds > 0
          ? response.retryAfterSeconds
          : RESEND_COOLDOWN_SECONDS,
      )
      return
    }

    if (response.error === 'SESSION_EXPIRED') {
      enterExpiredState()
      return
    }

    errorMessage.value = getErrorMessage(response)
  }
  catch (error) {
    mapCaughtError(error)
  }
  finally {
    isResending.value = false
  }
}
</script>

<template>
  <section
    v-if="bootstrapState === 'checking'"
    class="mx-auto flex w-full max-w-md flex-col items-center justify-center gap-4 py-16 text-center"
    role="status"
    aria-live="polite"
  >
    <UIcon name="i-lucide-loader-circle" class="size-6 animate-spin text-foreground-muted" aria-hidden="true" />
    <p class="text-sm font-medium text-foreground">
      {{ $t('auth.emailVerification.checkingAuthentication') }}
    </p>
  </section>

  <section
    v-else-if="bootstrapState === 'error'"
    class="mx-auto w-full max-w-md"
  >
    <div class="border-b border-border pb-6">
      <div class="mb-5 flex size-10 items-center justify-center rounded-[var(--radius-control)] border border-border bg-surface text-foreground">
        <UIcon name="i-lucide-alert-triangle" class="size-5" aria-hidden="true" />
      </div>
      <p class="text-sm font-medium text-foreground-muted">
        {{ $t('auth.emailVerification.eyebrow') }}
      </p>
      <h1 class="mt-2 text-3xl font-semibold tracking-tight text-foreground">
        {{ $t('auth.emailVerification.title') }}
      </h1>
      <p class="mt-3 text-sm leading-6 text-muted">
        {{ $t('auth.emailVerification.errors.connectionError') }}
      </p>
    </div>

    <div class="mt-6 flex flex-col gap-5">
      <UButton
        class="btn-cream"
        block
        @click="onRetry"
      >
        {{ $t('auth.emailVerification.actions.retry') }}
      </UButton>
      <NuxtLink to="/login" replace class="auth-link text-center text-sm font-medium">
        {{ $t('auth.emailVerification.actions.backToLogin') }}
      </NuxtLink>
    </div>
  </section>

  <section
    v-else-if="isCompleting"
    class="fixed inset-0 z-50 flex min-h-dvh items-center justify-center bg-background px-5 text-foreground"
    role="status"
    aria-live="polite"
  >
    <div class="flex flex-col items-center gap-4 text-center">
      <UIcon name="i-lucide-loader-circle" class="size-6 animate-spin text-foreground-muted" aria-hidden="true" />
      <p class="text-sm font-medium text-foreground">
        {{ $t('auth.emailVerification.signingIn') }}
      </p>
    </div>
  </section>

  <section v-else-if="bootstrapState === 'valid'" class="mx-auto w-full max-w-md">
    <div class="border-b border-border pb-6">
      <div class="mb-5 flex size-10 items-center justify-center rounded-[var(--radius-control)] border border-border bg-surface text-foreground">
        <UIcon name="i-lucide-mail-check" class="size-5" aria-hidden="true" />
      </div>
      <p class="text-sm font-medium text-foreground-muted">
        {{ $t('auth.emailVerification.eyebrow') }}
      </p>
      <h1 class="mt-2 text-3xl font-semibold tracking-tight text-foreground">
        {{ $t('auth.emailVerification.title') }}
      </h1>
      <p v-if="destinationEmail" class="mt-3 text-sm leading-6 text-muted">
        {{ $t('auth.emailVerification.codeSentTo') }}
        <strong class="break-all font-semibold text-foreground">{{ destinationEmail }}</strong>
      </p>
      <p v-else class="mt-3 text-sm leading-6 text-muted">
        {{ $t('auth.emailVerification.description') }}
      </p>
    </div>

    <UAlert
      v-if="errorMessage"
      :id="codeErrorId ?? undefined"
      role="alert"
      color="error"
      variant="soft"
      icon="i-lucide-circle-alert"
      :title="errorMessage"
      class="mt-6"
    />

    <UAlert
      v-if="resendSuccess"
      role="status"
      color="success"
      variant="soft"
      icon="i-lucide-check-circle"
      :title="$t('auth.emailVerification.codeResent')"
      class="mt-6"
    />

    <form class="mt-6 flex flex-col gap-5" @submit.prevent="onSubmit">
      <div class="flex flex-col gap-2">
        <label id="email-verification-code-label" for="email-verification-code-1" class="text-sm font-medium text-foreground">
          {{ $t('auth.emailVerification.codeLabel') }}
        </label>
        <div
          class="code-entry flex min-h-14 w-full min-w-0 items-center justify-center rounded-[var(--radius-control)] px-2"
          role="group"
          aria-labelledby="email-verification-code-label"
        >
          <div class="flex min-w-0 flex-1 gap-1.5">
            <input
              v-for="index in 4"
              :key="`code-box-left-${index}`"
              :id="`email-verification-code-${index}`"
              :ref="element => assignCodeInputRef(element, index - 1)"
              :value="codeCharacters[index - 1]"
              :aria-label="`${$t('auth.emailVerification.codeLabel')} ${index} of ${CODE_LENGTH}`"
              :aria-invalid="isCodeInvalid || undefined"
              :aria-describedby="codeErrorId ?? undefined"
              class="code-box flex h-12 min-w-0 flex-1 items-center justify-center rounded-[var(--radius-control)] border border-border bg-surface text-base font-semibold text-foreground sm:text-lg"
              :class="{
                'code-box-active': isCodeInputFocused && activeCodeIndex === index - 1,
                'code-box-invalid': isCodeInvalid && isCodeInputFocused && activeCodeIndex === index - 1,
              }"
              type="text"
              inputmode="text"
              pattern="[A-Za-z0-9]"
              maxlength="1"
              :name="index === 1 ? 'code' : `code-digit-${index}`"
              :autocomplete="index === 1 ? 'one-time-code' : 'off'"
              :placeholder="index === 1 ? $t('auth.emailVerification.codePlaceholder') : undefined"
              autocapitalize="none"
              spellcheck="false"
              required
              :disabled="isVerifying || isResending || isCompleting || challengeExpired"
              @input="setCodeFromInput($event, index - 1)"
              @focus="handleCodeInputFocus(index - 1)"
              @blur="handleCodeInputBlur"
              @click="handleCodeInputClick(index - 1)"
              @paste="handleCodePaste($event, index - 1)"
              @keydown="preventInvalidKey($event, index - 1)"
            >
          </div>
          <div class="mx-4 flex min-w-0 flex-1 gap-1.5 sm:mx-5">
            <input
              v-for="index in 4"
              :key="`code-box-right-${index}`"
              :id="`email-verification-code-${index + 4}`"
              :ref="element => assignCodeInputRef(element, index + 3)"
              :value="codeCharacters[index + 3]"
              :aria-label="`${$t('auth.emailVerification.codeLabel')} ${index + 4} of ${CODE_LENGTH}`"
              :aria-invalid="isCodeInvalid || undefined"
              :aria-describedby="codeErrorId ?? undefined"
              class="code-box flex h-12 min-w-0 flex-1 items-center justify-center rounded-[var(--radius-control)] border border-border bg-surface text-base font-semibold text-foreground sm:text-lg"
              :class="{
                'code-box-active': isCodeInputFocused && activeCodeIndex === index + 3,
                'code-box-invalid': isCodeInvalid && isCodeInputFocused && activeCodeIndex === index + 3,
              }"
              type="text"
              inputmode="text"
              pattern="[A-Za-z0-9]"
              maxlength="1"
              :name="`code-digit-${index + 4}`"
              autocomplete="off"
              autocapitalize="none"
              spellcheck="false"
              required
              :disabled="isVerifying || isResending || isCompleting || challengeExpired"
              @input="setCodeFromInput($event, index + 3)"
              @focus="handleCodeInputFocus(index + 3)"
              @blur="handleCodeInputBlur"
              @click="handleCodeInputClick(index + 3)"
              @paste="handleCodePaste($event, index + 3)"
              @keydown="preventInvalidKey($event, index + 3)"
            >
          </div>
        </div>
        <UButton
          v-if="!resendLimitReached && !accountLimitReached"
          type="button"
          color="neutral"
          variant="link"
          class="auth-link -ml-2 w-fit px-2 text-sm font-medium"
          :disabled="isResending || isVerifying || isCompleting || challengeExpired || resendCooldownRemaining > 0"
          :aria-label="isResending ? $t('auth.emailVerification.actions.resendingCode') : undefined"
          @click="onResend"
        >
          <span class="relative inline-grid place-items-center">
            <span :class="{ invisible: isResending }">
              {{ resendCooldownRemaining > 0
                ? $t('auth.emailVerification.actions.resendCodeIn', { time: resendCooldownLabel })
                : $t('auth.emailVerification.actions.resendCode') }}
            </span>
            <UIcon
              v-if="isResending"
              name="i-lucide-loader-circle"
              class="absolute size-4 animate-spin"
              aria-hidden="true"
            />
          </span>
        </UButton>
      </div>

      <UButton
        type="submit"
        :loading="isVerifying"
        :disabled="isVerifying || isResending || isCompleting || challengeExpired || !hasValidCode()"
        block
        class="btn-cream"
      >
        {{ isVerifying
          ? $t('auth.emailVerification.actions.confirming')
          : $t('auth.emailVerification.actions.confirmEmail') }}
      </UButton>
    </form>

    <NuxtLink
      to="/login"
      replace
      class="auth-link mx-auto mt-5 block w-fit text-sm font-medium"
    >
      {{ $t('auth.emailVerification.actions.goBack') }}
    </NuxtLink>

    <p v-if="challengeExpired || rateLimited || resendLimitReached || accountLimitReached" class="mt-5 text-sm text-muted">
      {{ challengeExpired
        ? $t('auth.emailVerification.errors.expiredChallenge')
        : rateLimited
          ? $t('auth.emailVerification.errors.rateLimited')
          : '' }}
      <NuxtLink to="/login" class="auth-link font-medium">
        {{ $t('auth.emailVerification.actions.backToLogin') }}
      </NuxtLink>
    </p>
  </section>
</template>

<style scoped>
.code-entry {
  background: var(--color-background);
}

.code-box {
  cursor: text;
  outline: none;
}

.code-box:disabled {
  cursor: not-allowed;
}

.code-box:focus-visible,
.code-box-active {
  border-color: var(--color-link-focus) !important;
  background-color: var(--color-surface-hover) !important;
  box-shadow: none !important;
  outline: 2px solid var(--color-link-focus) !important;
  outline-offset: 0;
}

.code-box-invalid {
  border-color: var(--color-error) !important;
}

.code-box-active.code-box-invalid {
  outline: 2px solid var(--color-error) !important;
  outline-offset: 0;
}

.code-box::placeholder {
  color: transparent;
}

.code-box {
  text-align: center;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', monospace;
  font-size: 1.125rem;
  font-weight: 600;
}

.auth-link {
  color: var(--color-link);
}

.auth-link:hover {
  color: var(--color-link-hover);
  text-decoration: underline;
  text-underline-offset: 3px;
}

.auth-link:focus-visible {
  border-radius: 2px;
  outline: 2px solid var(--color-link-focus);
  outline-offset: 2px;
}
</style>
