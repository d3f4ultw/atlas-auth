<script setup lang="ts">
import type { Verify2faResponse } from '~/composables/useWebAuth'
import { clearTwoFactorStatus, type TwoFactorStatus } from '~/composables/useSecurity'
import { clearAuthMe } from '~/composables/useAuthMe'
import { resolveRequestedPostAuthRoute } from '~/utils/post-auth-route'

definePageMeta({
  layout: 'auth',
})

const { verify2fa } = useWebAuth()
const { refresh: refreshAuth } = useAuth()
const { status: twoFactorStatus } = useSecurity({ immediate: false })
const runtimeConfig = useRuntimeConfig()
const route = useRoute()
const { t } = useI18n()

type ChallengeMode = 'authenticator' | 'recovery'
type ChallengeBootstrapState = 'checking' | 'valid' | 'error'

interface ChallengeBootstrapResponse {
  valid: boolean
  type?: string
}

const code = ref('')
const AUTHENTICATOR_CODE_LENGTH = 6
const authenticatorDigits = ref<string[]>(Array.from({ length: AUTHENTICATOR_CODE_LENGTH }, () => ''))
const authenticatorInputs = ref<Array<HTMLInputElement | null>>([])
const activeAuthenticatorCodeIndex = ref(0)
const isAuthenticatorCodeInputFocused = ref(false)
let authenticatorCodeEditRevision = 0
let lastAutoAttemptedAuthenticatorCodeRevision = -1
const bootstrapState = ref<ChallengeBootstrapState>('checking')
const codeInput = ref<{ inputRef: HTMLInputElement | null } | null>(null)
const isLoading = ref(false)
const isCompleting = ref(false)
const errorMessage = ref<string | null>(null)
const isExpired = ref(false)
const challengeMode = ref<ChallengeMode>('authenticator')
const isAuthenticatorMode = computed(() => challengeMode.value === 'authenticator')
// C3 field-level discriminator: only true for an authenticator INVALID_CODE
// response or a recovery-mode caught VALIDATION_ERROR. Stays false for
// expired/network/server/form-level errors.
const isActiveCodeInvalid = ref(false)
// Stable per-mode error element id; null when no field-specific message is active.
const activeErrorId = computed(() => isActiveCodeInvalid.value
  ? (isAuthenticatorMode.value ? 'totp-code-error' : 'recovery-code-error')
  : null)

const errorMessages: Record<string, string> = {
  INVALID_CODE: t('auth.twoFactorChallenge.errors.invalidCode'),
  CHALLENGE_EXPIRED: t('auth.twoFactorChallenge.errors.expired'),
  NETWORK_ERROR: t('auth.twoFactorChallenge.errors.network'),
  SERVER_ERROR: t('auth.twoFactorChallenge.errors.generic'),
}

function setCode(value: string | number | null | undefined) {
  const rawValue = String(value ?? '')
  const normalized = isAuthenticatorMode.value
    ? rawValue.replace(/\D/g, '')
    : rawValue.replace(/[^a-zA-Z0-9]/g, '')

  code.value = normalized.slice(0, isAuthenticatorMode.value ? 6 : 10)
  // Editing the code clears the field-level invalid discriminator so the
  // stale `aria-invalid` / `aria-describedby` cannot linger while the
  // user is still typing. Subsequent authenticator INVALID_CODE or
  // recovery VALIDATION_ERROR responses set it again via onSubmit.
  isActiveCodeInvalid.value = false
}

function assignAuthenticatorInputRef(element: unknown, index: number): void {
  authenticatorInputs.value[index] = element instanceof HTMLInputElement ? element : null
}

function updateAuthenticatorDigits(nextDigits: readonly string[]): void {
  const normalizedDigits = Array.from(
    { length: AUTHENTICATOR_CODE_LENGTH },
    (_, index) => String(nextDigits[index] ?? '').replace(/\D/g, '').slice(0, 1),
  )
  const changed = normalizedDigits.some((digit, index) => digit !== authenticatorDigits.value[index])

  if (changed) {
    authenticatorDigits.value = normalizedDigits
    code.value = normalizedDigits.join('')
    authenticatorCodeEditRevision += 1
  }

  isActiveCodeInvalid.value = false
}

function setAuthenticatorDigitsAt(index: number, value: string): number {
  const digits = value.replace(/\D/g, '')
    .slice(0, AUTHENTICATOR_CODE_LENGTH - index)
    .split('')
  const nextDigits = [...authenticatorDigits.value]

  if (digits.length === 0) {
    nextDigits[index] = ''
  }
  else {
    digits.forEach((digit, offset) => {
      nextDigits[index + offset] = digit
    })
  }

  updateAuthenticatorDigits(nextDigits)
  return digits.length
}

function focusAuthenticatorInput(index = activeAuthenticatorCodeIndex.value): void {
  const nextIndex = Math.min(Math.max(index, 0), AUTHENTICATOR_CODE_LENGTH - 1)
  activeAuthenticatorCodeIndex.value = nextIndex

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

  if (insertedLength > 0) {
    focusAuthenticatorInput(Math.min(index + insertedLength, AUTHENTICATOR_CODE_LENGTH - 1))
  }
}

function handleAuthenticatorInputFocus(index: number): void {
  isAuthenticatorCodeInputFocused.value = true
  activeAuthenticatorCodeIndex.value = index

  nextTick(() => {
    authenticatorInputs.value[index]?.select()
  })
}

function handleAuthenticatorInputBlur(): void {
  isAuthenticatorCodeInputFocused.value = false
}

function handleAuthenticatorInputClick(index: number): void {
  activeAuthenticatorCodeIndex.value = index
  authenticatorInputs.value[index]?.select()
}

function preventAuthenticatorKey(event: KeyboardEvent, index: number): void {
  if (event.key === 'ArrowLeft' || event.key === 'ArrowRight' || event.key === 'Home' || event.key === 'End') {
    event.preventDefault()
    const nextIndex = event.key === 'ArrowLeft'
      ? index - 1
      : event.key === 'ArrowRight'
        ? index + 1
        : event.key === 'Home'
          ? 0
          : AUTHENTICATOR_CODE_LENGTH - 1
    focusAuthenticatorInput(nextIndex)
    return
  }

  if (event.key === 'Backspace') {
    event.preventDefault()
    if (authenticatorDigits.value[index]) {
      updateAuthenticatorDigitsAt(index, '')
    }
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
  if (!/\d/.test(event.key)) {
    event.preventDefault()
    return
  }

  event.preventDefault()
  updateAuthenticatorDigitsAt(index, event.key)
  focusAuthenticatorInput(Math.min(index + 1, AUTHENTICATOR_CODE_LENGTH - 1))
}

function updateAuthenticatorDigitsAt(index: number, value: string): void {
  const nextDigits = [...authenticatorDigits.value]
  nextDigits[index] = value
  updateAuthenticatorDigits(nextDigits)
}

function handleAuthenticatorPaste(event: ClipboardEvent, index: number): void {
  const pastedCode = event.clipboardData?.getData('text') ?? ''
  if (!pastedCode) {
    event.preventDefault()
    return
  }

  event.preventDefault()
  const insertedLength = setAuthenticatorDigitsAt(index, pastedCode)
  if (insertedLength > 0) {
    focusAuthenticatorInput(Math.min(index + insertedLength, AUTHENTICATOR_CODE_LENGTH - 1))
  }
}

function preventInvalidKey(event: KeyboardEvent) {
  if (event.ctrlKey || event.metaKey || event.altKey || event.key.length !== 1) return
  const allowedPattern = isAuthenticatorMode.value ? /\d/ : /[a-zA-Z0-9]/
  if (!allowedPattern.test(event.key)) event.preventDefault()
}

function switchChallengeMode(mode: ChallengeMode): void {
  if (mode === challengeMode.value || isLoading.value || isCompleting.value) return

  challengeMode.value = mode
  code.value = ''
  updateAuthenticatorDigits(Array.from({ length: AUTHENTICATOR_CODE_LENGTH }, () => ''))
  authenticatorCodeEditRevision += 1
  lastAutoAttemptedAuthenticatorCodeRevision = -1
  errorMessage.value = null
  isActiveCodeInvalid.value = false

  nextTick(() => {
    if (isAuthenticatorMode.value) {
      focusAuthenticatorInput()
    }
    else {
      codeInput.value?.inputRef?.focus()
    }
  })
}

function hasValidCode(): boolean {
  return isAuthenticatorMode.value
    ? /^\d{6}$/.test(code.value)
    : /^[a-zA-Z0-9]{10}$/.test(code.value)
}

function focusActiveCodeInput(): void {
  if (isAuthenticatorMode.value) {
    focusAuthenticatorInput()
  }
  else {
    codeInput.value?.inputRef?.focus()
  }
}

function getErrorMessage(response: Verify2faResponse): string {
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
  const statusMessage = getStringProperty(error, 'statusMessage')
  if (statusMessage) return statusMessage

  const data = typeof error === 'object' && error !== null && 'data' in error
    ? Reflect.get(error, 'data')
    : null

  return getStringProperty(data, 'statusMessage') ?? getStringProperty(data, 'error')
}

function isChallengeBootstrapResponse(value: unknown): value is ChallengeBootstrapResponse {
  if (typeof value !== 'object' || value === null) return false
  const response = value as Record<string, unknown>
  if (typeof response.valid !== 'boolean') return false
  return response.valid !== true || !('type' in response) || typeof response.type === 'string'
}

const {
  data: challengeBootstrap,
  error: challengeBootstrapError,
  refresh: refreshChallengeBootstrap,
} = await useAsyncData<unknown>('two-factor-challenge-bootstrap', async () => {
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

async function applyChallengeBootstrap(response: unknown): Promise<void> {
  if (!isChallengeBootstrapResponse(response)) {
    bootstrapState.value = 'error'
    return
  }

  if (!response.valid) {
    await navigateTo('/login', { replace: true })
    return
  }

  if (response.type === 'totp') {
    bootstrapState.value = 'valid'
    return
  }

  if (response.type === 'email_verification_login') {
    await navigateTo('/login', { replace: true })
    return
  }

  bootstrapState.value = 'error'
}

async function checkChallengeBootstrap(): Promise<void> {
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

if (challengeBootstrapError.value) {
  bootstrapState.value = 'error'
}
else {
  await applyChallengeBootstrap(challengeBootstrap.value)
}

async function onSubmit() {
  if (isLoading.value || isCompleting.value) return
  if (!hasValidCode()) return

  errorMessage.value = null
  isActiveCodeInvalid.value = false
  isExpired.value = false
  isLoading.value = true

  try {
    const response = await verify2fa(code.value)

    if (response.authenticated && response.user) {
      isCompleting.value = true
      clearAuthMe()
      clearTwoFactorStatus()

      // Refresh Sidebase `useAuth()` reactive state so the same tab sees the
      // newly-created Auth.js session cookie. `sessionRefresh` is disabled in
      // `nuxt.config.ts`, so this explicit refresh is required.
      await refreshAuth()

      // Use a direct BFF request after the session refresh, then update the
      // shared `useSecurity()` state. This bypasses Nuxt's async-data request
      // deduplication and cannot reuse a count from the previous session.
      twoFactorStatus.value = await $fetch<TwoFactorStatus>('/api/bff/security/2fa-status', {
        cache: 'no-store',
        credentials: 'same-origin',
      })

      await navigateTo(resolveRequestedPostAuthRoute(
        route.query.returnTo,
        runtimeConfig.public.postAuthRoute,
      ))
      return
    }

    if (response.error === 'CHALLENGE_EXPIRED') {
      isExpired.value = true
      // Expired challenge is form-level; the entered code itself is not invalid.
      isActiveCodeInvalid.value = false
    }
    else {
      // Field-level invalid only for an authenticator INVALID_CODE response.
      isActiveCodeInvalid.value = response.error === 'INVALID_CODE'
    }

    errorMessage.value = getErrorMessage(response)

    // Keep the input focused so the user can retry on INVALID_CODE.
    nextTick(focusActiveCodeInput)
  }
  catch (error) {
    isCompleting.value = false
    const bffErrorCode = getBffErrorCode(error)
    const isRecoveryInvalid = challengeMode.value === 'recovery' && bffErrorCode === 'VALIDATION_ERROR'
    errorMessage.value = isRecoveryInvalid
      ? t('auth.twoFactorChallenge.errors.invalidRecoveryCode')
      : errorMessages.NETWORK_ERROR!
    // Field-level invalid only when the caught error maps to an invalid
    // recovery code; network/server failures stay form-level.
    isActiveCodeInvalid.value = isRecoveryInvalid
  }
  finally {
    isLoading.value = false
  }
}

watch(
  authenticatorDigits,
  () => {
    if (
      !isAuthenticatorMode.value
      || bootstrapState.value !== 'valid'
      || !hasValidCode()
      || isLoading.value
      || isCompleting.value
      || lastAutoAttemptedAuthenticatorCodeRevision === authenticatorCodeEditRevision
    ) return

    lastAutoAttemptedAuthenticatorCodeRevision = authenticatorCodeEditRevision
    void onSubmit()
  },
  { deep: true },
)
</script>

<template>
  <div>
    <section
      v-if="bootstrapState === 'checking'"
    class="fixed inset-0 z-50 flex min-h-dvh items-center justify-center bg-background px-5 text-foreground"
    role="status"
    aria-live="polite"
  >
    <div class="flex flex-col items-center gap-4 text-center">
      <UIcon name="i-lucide-loader-circle" class="size-6 animate-spin text-foreground-muted" aria-hidden="true" />
      <p class="text-sm font-medium text-foreground">
        {{ $t('auth.twoFactorChallenge.checkingAuthentication') }}
      </p>
    </div>
  </section>

  <section
    v-else-if="bootstrapState === 'error'"
    class="mx-auto w-full max-w-md"
  >
    <div class="border-b border-border pb-6">
      <div class="mb-5 flex size-10 items-center justify-center rounded-[var(--radius-control)] border border-border bg-surface text-foreground">
        <UIcon name="i-lucide-shield-alert" class="size-5" aria-hidden="true" />
      </div>
      <p class="text-sm font-medium text-foreground-muted">
        {{ $t('auth.twoFactorChallenge.eyebrow') }}
      </p>
      <h1 class="mt-2 text-3xl font-semibold tracking-tight text-foreground">
        {{ $t('auth.twoFactorChallenge.title') }}
      </h1>
      <p class="mt-3 text-sm leading-6 text-muted">
        {{ $t('auth.twoFactorChallenge.errors.connectionError') }}
      </p>
    </div>

    <div class="mt-6 flex flex-col gap-5">
      <UButton
        type="button"
        block
        class="btn-cream"
        @click="checkChallengeBootstrap"
      >
        {{ $t('common.retry') }}
      </UButton>

      <NuxtLink to="/login" class="auth-link mx-auto text-sm font-medium">
        {{ $t('auth.twoFactorChallenge.actions.backToLogin') }}
      </NuxtLink>
    </div>
  </section>

  <template v-else-if="bootstrapState === 'valid'">
    <section
      v-if="isCompleting"
      class="fixed inset-0 z-50 flex min-h-dvh items-center justify-center bg-background px-5 text-foreground"
      role="status"
      aria-live="polite"
    >
      <div class="flex flex-col items-center gap-4 text-center">
        <UIcon name="i-lucide-loader-circle" class="size-6 animate-spin text-foreground-muted" aria-hidden="true" />
        <p class="text-sm font-medium text-foreground">
          {{ $t('auth.twoFactorChallenge.signingIn') }}
        </p>
      </div>
    </section>

    <section v-else class="mx-auto w-full max-w-md">
      <div class="border-b border-border pb-6">
        <div class="mb-5 flex size-10 items-center justify-center rounded-[var(--radius-control)] border border-border bg-surface text-foreground">
          <UIcon name="i-lucide-shield-check" class="size-5" aria-hidden="true" />
        </div>
        <p class="text-sm font-medium text-foreground-muted">
          {{ $t('auth.twoFactorChallenge.eyebrow') }}
        </p>
        <h1 class="mt-2 text-3xl font-semibold tracking-tight text-foreground">
          {{ $t('auth.twoFactorChallenge.title') }}
        </h1>
        <p class="mt-3 text-sm leading-6 text-muted">
          {{ isAuthenticatorMode
            ? $t('auth.twoFactorChallenge.authenticator.description')
            : $t('auth.twoFactorChallenge.recovery.description') }}
        </p>
      </div>

      <UAlert
        v-if="errorMessage"
        :id="activeErrorId ?? undefined"
        role="alert"
        color="error"
        variant="soft"
        icon="i-lucide-circle-alert"
        :title="errorMessage"
        class="mt-6"
      />

      <form class="mt-6 flex flex-col gap-5" @submit.prevent="onSubmit">
        <div class="flex flex-col gap-2">
          <label id="totp-code-label" :for="isAuthenticatorMode ? 'totp-code-1' : 'recovery-code'" class="text-sm font-medium text-foreground">
            {{ isAuthenticatorMode
              ? $t('auth.twoFactorChallenge.authenticator.label')
              : $t('auth.twoFactorChallenge.recovery.label') }}
          </label>
          <div
            v-if="isAuthenticatorMode"
            class="code-entry flex min-h-14 w-full min-w-0 items-center justify-center rounded-[var(--radius-control)] px-2"
            role="group"
            aria-labelledby="totp-code-label"
          >
            <div class="flex min-w-0 justify-center gap-1 sm:gap-1.5">
              <input
                v-for="index in AUTHENTICATOR_CODE_LENGTH"
                :key="`totp-code-box-${index}`"
                :id="`totp-code-${index}`"
                :ref="element => assignAuthenticatorInputRef(element, index - 1)"
                :value="authenticatorDigits[index - 1]"
                :aria-label="`${$t('auth.twoFactorChallenge.authenticator.label')} ${index} of ${AUTHENTICATOR_CODE_LENGTH}`"
                :aria-invalid="isActiveCodeInvalid || undefined"
                :aria-describedby="activeErrorId ?? undefined"
                class="code-box flex h-12 w-10 shrink-0 items-center justify-center rounded-[var(--radius-control)] border border-border bg-surface text-base font-semibold text-foreground sm:w-11 sm:text-lg"
                :class="{
                  'me-1 sm:me-2': index === 3,
                  'code-box-active': isAuthenticatorCodeInputFocused && activeAuthenticatorCodeIndex === index - 1,
                  'code-box-invalid': isActiveCodeInvalid && isAuthenticatorCodeInputFocused && activeAuthenticatorCodeIndex === index - 1,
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
                :disabled="isLoading || isCompleting"
                @input="handleAuthenticatorInput($event, index - 1)"
                @focus="handleAuthenticatorInputFocus(index - 1)"
                @blur="handleAuthenticatorInputBlur"
                @click="handleAuthenticatorInputClick(index - 1)"
                @paste="handleAuthenticatorPaste($event, index - 1)"
                @keydown="preventAuthenticatorKey($event, index - 1)"
              >
            </div>
          </div>
          <UInput
            v-else
            id="recovery-code"
            ref="codeInput"
            :model-value="code"
            type="text"
            inputmode="text"
            pattern="[A-Za-z0-9]*"
            maxlength="10"
            name="code"
            :placeholder="$t('auth.twoFactorChallenge.recovery.placeholder')"
            autocomplete="one-time-code"
            spellcheck="false"
            required
            size="xl"
            class="recovery-code"
            :disabled="isLoading || isCompleting"
            :aria-invalid="isActiveCodeInvalid || undefined"
            :aria-describedby="activeErrorId ?? undefined"
            @update:model-value="setCode"
            @keydown="preventInvalidKey"
          />
          <UButton
            type="button"
            color="neutral"
            variant="link"
            class="auth-link -ml-2 w-fit px-2 text-sm font-medium"
            :disabled="isLoading || isCompleting"
            @click="switchChallengeMode(isAuthenticatorMode ? 'recovery' : 'authenticator')"
          >
            {{ isAuthenticatorMode
              ? $t('auth.twoFactorChallenge.actions.useRecoveryCode')
              : $t('auth.twoFactorChallenge.actions.useAuthenticatorCode') }}
          </UButton>
        </div>

        <UButton
          type="submit"
          :loading="isLoading"
          :disabled="isLoading || isCompleting"
          block
          class="btn-cream"
        >
          {{ isLoading
            ? $t('auth.twoFactorChallenge.actions.verifying')
            : $t('auth.twoFactorChallenge.actions.verify') }}
        </UButton>
      </form>

      <p v-if="isExpired" class="mt-5 text-sm text-muted">
        {{ $t('auth.twoFactorChallenge.errors.expired') }}
        <NuxtLink to="/login" class="auth-link font-medium">
          {{ $t('auth.twoFactorChallenge.actions.backToLogin') }}
        </NuxtLink>
      </p>
    </section>
    </template>
  </div>
</template>

<style scoped>
.code-entry {
  background: var(--color-background);
}

.code-box {
  cursor: text;
  outline: none;
  text-align: center;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', monospace;
  font-size: 1.125rem;
  font-weight: 600;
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

.recovery-code :deep(input) {
  text-align: center;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', monospace;
  font-weight: 600;
  letter-spacing: 0.25em;
  text-indent: 0.25em;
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
