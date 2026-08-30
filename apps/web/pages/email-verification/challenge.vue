<script setup lang="ts">
import { clearAuthMe } from '~/composables/useAuthMe'
import { resolvePostAuthRoute } from '~/utils/post-auth-route'

import type { VerifyEmailResponse, ResendEmailResponse } from '~/composables/useWebAuth'

type ChallengeBootstrapState = 'checking' | 'valid' | 'error'

interface ChallengeStatusResponse {
  readonly valid: boolean
  readonly type?: string
}

function isValidChallengeStatusResponse(value: unknown): value is ChallengeStatusResponse {
  if (typeof value !== 'object' || value === null) return false
  const record = value as Record<string, unknown>
  if (typeof record.valid !== 'boolean') return false
  if (record.valid === true && 'type' in record && typeof record.type !== 'string') return false
  return true
}

definePageMeta({
  layout: 'auth',
})

const { verifyEmailVerification, resendEmailVerification } = useWebAuth()
const { refresh: refreshAuth } = useAuth()
const runtimeConfig = useRuntimeConfig()
const postAuthRoute = resolvePostAuthRoute(runtimeConfig.public.postAuthRoute)
const { t } = useI18n()
const route = useRoute()

const code = ref('')
const codeInput = ref<{ inputRef: HTMLInputElement | null } | null>(null)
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
// C3 field-level descriptor: only present when the active error targets this
// specific input. Tied to the existing UAlert so no parallel message is added.
const codeErrorId = computed(() => isCodeInvalid.value ? 'email-verification-code-error' : null)

const RESEND_COOLDOWN_SECONDS = 180
const resendCooldownRemaining = ref(0)
let resendCooldownTimer: ReturnType<typeof setInterval> | null = null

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

  return $fetch('/api/bff/auth/challenge', {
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
  stopResendCooldown()
})

async function applyChallengeBootstrap(response: unknown): Promise<void> {
  if (!isValidChallengeStatusResponse(response)) {
    bootstrapState.value = 'error'
    return
  }

  if (response.valid && response.type === 'email_verification_login') {
    bootstrapState.value = 'valid'
    return
  }

  if (response.valid && response.type === 'totp') {
    await navigateTo('/login', { replace: true })
    return
  }

  if (!response.valid) {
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

function setCode(value: string | number | null | undefined) {
  code.value = String(value ?? '').replace(/[^a-zA-Z0-9]/g, '').slice(0, 8)
  // Editing the code clears the field-level invalid discriminator so the
  // stale `aria-invalid` / `aria-describedby` cannot linger while the
  // user is still typing. The next VALIDATION_ERROR response in onSubmit
  // (response branch or mapCaughtError) re-asserts it.
  isCodeInvalid.value = false
}

function preventInvalidKey(event: KeyboardEvent) {
  if (event.ctrlKey || event.metaKey || event.altKey || event.key.length !== 1) return
  if (!/[a-zA-Z0-9]/.test(event.key)) event.preventDefault()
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
      codeInput.value?.inputRef?.focus()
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
    const response = await verifyEmailVerification(code.value)

    if (response.authenticated && response.user) {
      isCompleting.value = true
      clearAuthMe()

      // Refresh Sidebase `useAuth()` reactive state so the same tab sees the
      // newly-created Auth.js session cookie. `sessionRefresh` is disabled in
      // `nuxt.config.ts`, so this explicit refresh is required.
      await refreshAuth()

      await navigateTo(postAuthRoute)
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
      codeInput.value?.inputRef?.focus()
    })
  }
  catch (error) {
    mapCaughtError(error)
  }
  finally {
    isVerifying.value = false
  }
}

async function onResend() {
  if (isResending.value || isVerifying.value || isCompleting.value || challengeExpired.value || resendLimitReached.value || accountLimitReached.value || resendCooldownRemaining.value > 0) return

  errorMessage.value = null
  isCodeInvalid.value = false
  resendSuccess.value = false
  rateLimited.value = false
  isResending.value = true

  try {
    const response = await resendEmailVerification()

    if (response.status === 'ok') {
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
      <p class="mt-3 text-sm leading-6 text-muted">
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
        <label for="email-verification-code" class="text-sm font-medium text-foreground">
          {{ $t('auth.emailVerification.codeLabel') }}
        </label>
        <UInput
          id="email-verification-code"
          ref="codeInput"
          :model-value="code"
          type="text"
          inputmode="text"
          pattern="[A-Za-z0-9]*"
          :maxlength="8"
          name="code"
          :placeholder="$t('auth.emailVerification.codePlaceholder')"
          autocomplete="one-time-code"
          spellcheck="false"
          required
          size="xl"
          class="challenge-code"
          :disabled="isVerifying || isResending || isCompleting || challengeExpired"
          :aria-invalid="isCodeInvalid || undefined"
          :aria-describedby="codeErrorId ?? undefined"
          @update:model-value="setCode"
          @keydown="preventInvalidKey"
        />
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
          ? $t('auth.emailVerification.actions.verifying')
          : $t('auth.emailVerification.actions.verify') }}
      </UButton>
    </form>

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
.challenge-code :deep(input) {
  text-align: center;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', monospace;
  font-size: 1.125rem;
  font-weight: 600;
  letter-spacing: 0.35em;
  text-indent: 0.35em;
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
