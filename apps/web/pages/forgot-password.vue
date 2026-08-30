<script setup lang="ts">
definePageMeta({
  layout: 'auth',
  middleware: 'guest',
})

const { requestReset, verifyReset, confirmReset } = usePasswordReset()
const { t } = useI18n()

type ResetStage = 'email' | 'code' | 'password'

const COOLDOWN_SECONDS = 180
const MAX_REQUESTS_PER_CYCLE = 3
const LOCK_SECONDS = 1200
const STORAGE_KEY_PREFIX = 'pwdResetCycle_'

interface StoredCycleState {
  readonly count: number
  readonly lockedAtEpoch: number | null
}

interface RequestCycleConfig {
  readonly cooldownSeconds: number
  readonly maxRequestsPerCycle: number
  readonly lockSeconds: number
}

// Reset form values remain transient. Only the local response count and lock
// timestamp are kept in sessionStorage, under a hash-derived key.
const stage = ref<ResetStage>('email')
const email = ref('')
const code = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const isLoading = ref(false)
const errorMessage = ref<string | null>(null)
const infoMessage = ref<string | null>(null)
const isCodeInvalid = ref(false)
const isConfirmPasswordTouched = ref(false)
const requestCount = ref(0)
const isLocked = ref(false)
const cooldownRemaining = ref(0)
const lockRemaining = ref(0)
const currentEmailHash = ref('')
let cooldownInterval: ReturnType<typeof setInterval> | null = null
let lockInterval: ReturnType<typeof setInterval> | null = null
let currentNormalizedEmail = ''
let cycleScopeVersion = 0
let isComponentMounted = false

const codeInput = ref<{ inputRef: HTMLInputElement | null } | null>(null)

const canRequestReset = computed(() => /^\S+@\S+$/.test(email.value) && !isLoading.value)
const hasValidCode = computed(() => /^\d{8}$/.test(code.value))
const hasMinimumPasswordLength = computed(() => newPassword.value.length >= 8)
const hasUppercasePasswordLetter = computed(() => /[A-Z]/.test(newPassword.value))
const passwordsMatch = computed(() => newPassword.value === confirmPassword.value)
const canConfirmReset = computed(() =>
  hasMinimumPasswordLength.value
  && hasUppercasePasswordLetter.value
  && passwordsMatch.value
  && !isLoading.value,
)
// C3 field-level discriminator: only mark the code input invalid after a real
// verification rejection, not on transient/network/form-level errors.
const codeErrorId = computed(() => isCodeInvalid.value ? 'reset-code-error' : null)
// C3 field-level discriminator: only mark the confirmation input invalid once
// the user has interacted with it AND the values disagree. The blur path
// (`onConfirmPasswordBlur`) refuses to flip `isConfirmPasswordTouched` when the
// field is empty, so a non-empty length check would be redundant there.
// The submit path (`onConfirmReset`) DOES mark the field touched when the
// confirmation is empty but the new password is not, so the mismatch alert
// must also become live (and carry the aria-describedby association) in that
// case — otherwise the visible alert would be unannounced to assistive tech.
const isConfirmPasswordMismatch = computed(() =>
  isConfirmPasswordTouched.value
  && !passwordsMatch.value,
)
const confirmPasswordErrorId = computed(() =>
  isConfirmPasswordMismatch.value ? 'reset-confirm-password-error' : null,
)
const cooldownLabel = computed(() => {
  const minutes = Math.floor(cooldownRemaining.value / 60)
  const seconds = cooldownRemaining.value % 60
  return `${minutes}:${String(seconds).padStart(2, '0')}`
})

const lockLabel = computed(() => {
  const minutes = Math.floor(lockRemaining.value / 60)
  const seconds = lockRemaining.value % 60
  return `${minutes}:${String(seconds).padStart(2, '0')}`
})

function normalizeEmail(value: string): string {
  return value.trim().toLowerCase()
}

// Web Crypto is preferred. This deterministic FNV-style fallback is only a
// storage-key utility for browsers without SubtleCrypto; it never stores the email.
function fallbackEmailHash(value: string): string {
  let first = 2166136261
  let second = 2654435769

  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index)
    first = Math.imul(first ^ code, 16777619)
    second = Math.imul(second ^ (code + index), 16777619)
  }

  return `${(first >>> 0).toString(16).padStart(8, '0')}${(second >>> 0).toString(16).padStart(8, '0')}`
}

async function hashNormalizedEmail(value: string): Promise<string> {
  if (
    import.meta.client
    && typeof TextEncoder !== 'undefined'
    && typeof window.crypto?.subtle?.digest === 'function'
  ) {
    try {
      const digest = await window.crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(value),
      )
      return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0'))
        .slice(0, 16)
        .join('')
    }
    catch (error) {
      if (!(error instanceof DOMException)) throw error
    }
  }

  return fallbackEmailHash(value)
}

function cycleStorageKey(emailHash: string): string {
  return `${STORAGE_KEY_PREFIX}${emailHash}`
}

function runStorageAction<T>(action: (storage: Storage) => T, fallback: T): T {
  if (!import.meta.client) return fallback

  try {
    return action(window.sessionStorage)
  }
  catch (error) {
    if (!(error instanceof DOMException)) throw error
    return fallback
  }
}

function isStoredCycleState(value: unknown): value is StoredCycleState {
  if (typeof value !== 'object' || value === null) return false

  const count = 'count' in value ? Reflect.get(value, 'count') : null
  const lockedAtEpoch = 'lockedAtEpoch' in value ? Reflect.get(value, 'lockedAtEpoch') : null

  return typeof count === 'number'
    && Number.isInteger(count)
    && count >= 0
    && (lockedAtEpoch === null
      || (typeof lockedAtEpoch === 'number' && Number.isFinite(lockedAtEpoch) && lockedAtEpoch > 0))
}

function parseStoredCycle(raw: string): StoredCycleState | null {
  try {
    const value: unknown = JSON.parse(raw)
    return isStoredCycleState(value) ? value : null
  }
  catch (error) {
    if (error instanceof SyntaxError) return null
    throw error
  }
}

function loadCycle(emailHash: string): StoredCycleState | null {
  const raw = runStorageAction(storage => storage.getItem(cycleStorageKey(emailHash)), null)
  if (raw === null) return null

  const state = parseStoredCycle(raw)
  if (state !== null) return state

  runStorageAction((storage) => {
    storage.removeItem(cycleStorageKey(emailHash))
  }, undefined)
  return null
}

function saveCycle(count: number, lockedAtEpoch: number | null): void {
  if (!currentEmailHash.value) return

  runStorageAction((storage) => {
    storage.setItem(
      cycleStorageKey(currentEmailHash.value),
      JSON.stringify({ count, lockedAtEpoch }),
    )
  }, undefined)
}

function clearCycleByHash(emailHash: string): void {
  if (!emailHash) return

  runStorageAction((storage) => {
    storage.removeItem(cycleStorageKey(emailHash))
  }, undefined)
}

async function clearCycleForEmail(value: string): Promise<void> {
  const normalizedEmail = normalizeEmail(value)
  if (!normalizedEmail) return

  const emailHash = await hashNormalizedEmail(normalizedEmail)
  if (isComponentMounted) clearCycleByHash(emailHash)
}

function stopCooldown() {
  if (cooldownInterval !== null) {
    clearInterval(cooldownInterval)
    cooldownInterval = null
  }
  cooldownRemaining.value = 0
}

function startCooldown(seconds: number) {
  stopCooldown()
  cooldownRemaining.value = seconds

  if (seconds <= 0) return

  cooldownInterval = setInterval(() => {
    if (cooldownRemaining.value <= 1) {
      stopCooldown()
      return
    }
    cooldownRemaining.value -= 1
  }, 1000)
}

function stopLockTimer(): void {
  if (lockInterval !== null) {
    clearInterval(lockInterval)
    lockInterval = null
  }
  lockRemaining.value = 0
}

function finishLockCycle(): void {
  stopLockTimer()
  stopCooldown()
  requestCount.value = 0
  isLocked.value = false
  clearCycleByHash(currentEmailHash.value)
  errorMessage.value = null
  infoMessage.value = null
}

function startLockTimer(lockEndsAtEpoch: number): void {
  stopLockTimer()
  isLocked.value = true

  const updateLockRemaining = () => {
    lockRemaining.value = Math.max(0, Math.ceil((lockEndsAtEpoch - Date.now()) / 1000))
    if (lockRemaining.value === 0) finishLockCycle()
  }

  updateLockRemaining()
  if (lockRemaining.value > 0) lockInterval = setInterval(updateLockRemaining, 1000)
}

function resetCycleState(): void {
  stopCooldown()
  stopLockTimer()
  requestCount.value = 0
  isLocked.value = false
}

function restoreCycle(emailHash: string): void {
  const stored = loadCycle(emailHash)
  if (stored === null) return

  requestCount.value = stored.count
  if (stored.lockedAtEpoch === null) return

  const lockEndsAtEpoch = stored.lockedAtEpoch + LOCK_SECONDS * 1000
  if (lockEndsAtEpoch <= Date.now()) {
    requestCount.value = 0
    clearCycleByHash(emailHash)
    return
  }

  errorMessage.value = t('auth.resetPassword.errors.maxRequestsReached')
  infoMessage.value = null
  startLockTimer(lockEndsAtEpoch)
}

async function changeCycleScope(nextValue: string, previousValue: string): Promise<void> {
  const nextNormalizedEmail = normalizeEmail(nextValue)
  const previousNormalizedEmail = normalizeEmail(previousValue)

  if (nextNormalizedEmail && nextNormalizedEmail === currentNormalizedEmail && currentEmailHash.value) return

  const scopeVersion = ++cycleScopeVersion
  const previousEmailHash = currentEmailHash.value

  resetCycleState()
  errorMessage.value = null
  infoMessage.value = null
  currentNormalizedEmail = ''
  currentEmailHash.value = ''

  clearCycleByHash(previousEmailHash)
  if (previousNormalizedEmail && previousNormalizedEmail !== nextNormalizedEmail) {
    void clearCycleForEmail(previousNormalizedEmail)
  }

  if (!nextNormalizedEmail) return

  const nextEmailHash = await hashNormalizedEmail(nextNormalizedEmail)
  if (
    !isComponentMounted
    || scopeVersion !== cycleScopeVersion
    || normalizeEmail(email.value) !== nextNormalizedEmail
  ) return

  currentNormalizedEmail = nextNormalizedEmail
  currentEmailHash.value = nextEmailHash
  restoreCycle(nextEmailHash)
}

async function ensureCycleScope(value: string): Promise<void> {
  const normalizedEmail = normalizeEmail(value)
  if (normalizedEmail === currentNormalizedEmail && currentEmailHash.value) return
  await changeCycleScope(value, currentNormalizedEmail)
}

function getNumberProperty(value: unknown, key: string): number | null {
  if (typeof value !== 'object' || value === null || !(key in value)) return null
  const property = Reflect.get(value, key)
  return typeof property === 'number' ? property : null
}

function getPositiveInteger(value: number | null, fallback: number): number {
  return value !== null && Number.isFinite(value) && value > 0
    ? Math.floor(value)
    : fallback
}

function getRequestCycleConfig(response: unknown): RequestCycleConfig {
  return {
    cooldownSeconds: getPositiveInteger(getNumberProperty(response, 'cooldownSeconds'), COOLDOWN_SECONDS),
    maxRequestsPerCycle: getPositiveInteger(getNumberProperty(response, 'maxRequestsPerCycle'), MAX_REQUESTS_PER_CYCLE),
    lockSeconds: getPositiveInteger(getNumberProperty(response, 'lockSeconds'), LOCK_SECONDS),
  }
}

function recordSuccessfulRequest(config: RequestCycleConfig): boolean {
  const nextCount = Math.min(requestCount.value + 1, config.maxRequestsPerCycle)
  requestCount.value = nextCount

  if (nextCount < config.maxRequestsPerCycle) {
    saveCycle(nextCount, null)
    return false
  }

  const lockedAtEpoch = Date.now()
  saveCycle(nextCount, lockedAtEpoch)
  stopCooldown()
  startLockTimer(lockedAtEpoch + config.lockSeconds * 1000)
  return true
}

watch(email, (nextValue, previousValue) => {
  void changeCycleScope(nextValue, previousValue)
})

onMounted(() => {
  isComponentMounted = true
  void changeCycleScope(email.value, '')
})

onBeforeUnmount(() => {
  isComponentMounted = false
  cycleScopeVersion += 1
  stopCooldown()
  stopLockTimer()
})

function getErrorStatus(error: unknown): number | null {
  const statusCode = (error as { statusCode?: number })?.statusCode
  if (typeof statusCode === 'number') return statusCode
  const responseStatus = (error as { response?: { status?: number } })?.response?.status
  return typeof responseStatus === 'number' ? responseStatus : null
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

// Never render raw server messages; always map to a translated, generic key.
function mapStageError(error: unknown, scope: 'request' | 'reset'): string {
  const namespace = scope === 'request' ? 'auth.forgotPassword.errors' : 'auth.resetPassword.errors'
  if (getErrorStatus(error) === 429) return t(`${namespace}.tooManyRequests`)
  if (error instanceof TypeError) return t(`${namespace}.network`)
  return t(`${namespace}.generic`)
}

function setCode(value: string | number | null | undefined) {
  const rawValue = String(value ?? '')
  code.value = rawValue.replace(/\D/g, '').slice(0, 8)
  // Editing the code clears the field-level invalid discriminator so the
  // stale `aria-invalid` / `aria-describedby` cannot linger while the
  // user is still typing. The next invalid-code response in onVerifyCode
  // re-asserts it.
  isCodeInvalid.value = false
}

function preventInvalidKey(event: KeyboardEvent) {
  if (event.ctrlKey || event.metaKey || event.altKey || event.key.length !== 1) return
  if (!/\d/.test(event.key)) event.preventDefault()
}

function focusCodeInput() {
  nextTick(() => {
    codeInput.value?.inputRef?.focus()
  })
}

async function onRequestReset() {
  if (!canRequestReset.value) return

  errorMessage.value = null
  infoMessage.value = null
  isLoading.value = true

  try {
    await ensureCycleScope(email.value)
    const response = await requestReset(email.value)
    const config = getRequestCycleConfig(response)

    if (recordSuccessfulRequest(config)) {
      errorMessage.value = t('auth.resetPassword.errors.maxRequestsReached')
      infoMessage.value = null
      return
    }

    startCooldown(config.cooldownSeconds)
    errorMessage.value = null
    infoMessage.value = t('auth.forgotPassword.codeSent')
    stage.value = 'code'
    focusCodeInput()
  }
  catch (error) {
    errorMessage.value = mapStageError(error, 'request')
  }
  finally {
    isLoading.value = false
  }
}

async function onVerifyCode() {
  if (!hasValidCode.value || isLoading.value) return

  errorMessage.value = null
  isCodeInvalid.value = false
  isLoading.value = true

  try {
    const response = await verifyReset(email.value, code.value)

    if (response.valid) {
      errorMessage.value = null
      infoMessage.value = null
      isCodeInvalid.value = false
      stage.value = 'password'
      return
    }

    // Keep the entered code so the user can correct a typo.
    errorMessage.value = t('auth.resetPassword.errors.invalidCode')
    isCodeInvalid.value = true
    focusCodeInput()
  }
  catch (error) {
    // Network/rate-limit/server failures stay form-level; the code input is
    // not invalid for them.
    errorMessage.value = mapStageError(error, 'reset')
    isCodeInvalid.value = false
  }
  finally {
    isLoading.value = false
  }
}

async function onResendCode() {
  if (isLoading.value || cooldownRemaining.value > 0 || isLocked.value) return

  errorMessage.value = null
  infoMessage.value = null
  // Resend invalidates the previously entered code, so any stale
  // code-invalid state must be cleared along with the form-level error.
  isCodeInvalid.value = false
  isLoading.value = true

  try {
    await ensureCycleScope(email.value)
    const response = await requestReset(email.value)
    const config = getRequestCycleConfig(response)

    if (recordSuccessfulRequest(config)) {
      errorMessage.value = t('auth.resetPassword.errors.maxRequestsReached')
      infoMessage.value = null
      return
    }

    startCooldown(config.cooldownSeconds)
    infoMessage.value = t('auth.resetPassword.codeResent')
  }
  catch (error) {
    errorMessage.value = mapStageError(error, 'reset')
  }
  finally {
    isLoading.value = false
  }
}

function onConfirmPasswordBlur() {
  if (confirmPassword.value.length === 0) return
  isConfirmPasswordTouched.value = true
  if (!passwordsMatch.value) {
    errorMessage.value = t('auth.resetPassword.errors.passwordsDontMatch')
  }
}

function clearSensitiveState() {
  code.value = ''
  newPassword.value = ''
  confirmPassword.value = ''
  isCodeInvalid.value = false
  isConfirmPasswordTouched.value = false
}

async function onConfirmReset() {
  if (isLoading.value) return

  errorMessage.value = null
  isCodeInvalid.value = false

  if (!passwordsMatch.value) {
    errorMessage.value = t('auth.resetPassword.errors.passwordsDontMatch')
    isConfirmPasswordTouched.value = true
    return
  }

  if (!canConfirmReset.value) return

  isLoading.value = true

  try {
    await confirmReset(email.value, code.value, newPassword.value)
    clearSensitiveState()
    await navigateTo('/login?reset=success')
  }
  catch (error) {
    const status = getErrorStatus(error)
    const bffErrorCode = getBffErrorCode(error)

    if (status === 429) {
      errorMessage.value = t('auth.resetPassword.errors.tooManyRequests')
    }
    else if (status === 400 || bffErrorCode === 'VALIDATION_ERROR') {
      // A failed confirm may have consumed the code; offer a fresh start.
      errorMessage.value = t('auth.resetPassword.errors.expiredCode')
    }
    else if (error instanceof TypeError) {
      errorMessage.value = t('auth.resetPassword.errors.network')
    }
    else {
      errorMessage.value = t('auth.resetPassword.errors.generic')
    }
  }
  finally {
    isLoading.value = false
  }
}
</script>

<template>
  <section class="mx-auto w-full max-w-md">
    <div class="mb-8">
      <UButton
        to="/login"
        icon="i-lucide-arrow-left"
        :label="$t('auth.forgotPassword.back')"
        color="neutral"
        variant="ghost"
        :aria-label="$t('auth.forgotPassword.backToLogin')"
        class="cursor-pointer"
      />
    </div>

    <div class="border-b border-border pb-6">
      <p class="text-sm font-medium text-foreground-muted">
        {{ $t('auth.forgotPassword.eyebrow') }}
      </p>
      <h1 class="mt-2 text-3xl font-semibold tracking-tight text-foreground">
        {{ stage === 'email'
          ? $t('auth.forgotPassword.title')
          : stage === 'code'
            ? $t('auth.resetPassword.titleCode')
            : $t('auth.resetPassword.titlePassword') }}
      </h1>
      <p v-if="stage !== 'password'" class="mt-3 text-sm leading-6 text-foreground-muted">
        {{ stage === 'email'
          ? $t('auth.forgotPassword.description')
          : $t('auth.resetPassword.codeSentTo', { email }) }}
      </p>
    </div>

    <UAlert
      v-if="errorMessage"
      :id="codeErrorId ?? confirmPasswordErrorId ?? undefined"
      role="alert"
      color="error"
      variant="soft"
      icon="i-lucide-circle-alert"
      :title="errorMessage"
      class="mt-6"
    />

    <UAlert
      v-if="infoMessage"
      role="status"
      color="success"
      variant="soft"
      icon="i-lucide-check-circle"
      :title="infoMessage"
      class="mt-6"
    />

    <!-- Stage 1: request the reset code -->
    <form
      v-if="stage === 'email'"
      class="mt-6 flex flex-col gap-5"
      @submit.prevent="onRequestReset"
    >
      <div class="flex flex-col gap-2">
        <label for="forgot-email" class="text-sm font-medium text-foreground">
          {{ $t('auth.fields.email') }}
        </label>
        <UInput
          id="forgot-email"
          v-model="email"
          type="email"
          name="email"
          :placeholder="$t('auth.fields.emailPlaceholder')"
          autocomplete="email"
          required
          :disabled="isLoading"
          size="xl"
        />
      </div>

      <UButton
        type="submit"
        block
        class="btn-cream mt-1"
        :loading="isLoading"
        :disabled="!canRequestReset"
      >
        {{ $t('auth.forgotPassword.submit') }}
      </UButton>
    </form>

    <!-- Stage 2: verify the 8-digit code -->
    <form
      v-else-if="stage === 'code'"
      class="mt-6 flex flex-col gap-5"
      @submit.prevent="onVerifyCode"
    >
      <div class="flex flex-col gap-2">
        <label for="reset-code" class="text-sm font-medium text-foreground">
          {{ $t('auth.resetPassword.codeLabel') }}
        </label>
        <UInput
          id="reset-code"
          ref="codeInput"
          :model-value="code"
          type="text"
          inputmode="numeric"
          pattern="[0-9]*"
          :maxlength="8"
          name="code"
          :placeholder="$t('auth.resetPassword.codePlaceholder')"
          autocomplete="one-time-code"
          spellcheck="false"
          required
          size="xl"
          class="challenge-code"
          :disabled="isLoading"
          :aria-invalid="isCodeInvalid || undefined"
          :aria-describedby="codeErrorId ?? undefined"
          @update:model-value="setCode"
          @keydown="preventInvalidKey"
        />
        <div class="flex flex-wrap items-center gap-x-4">
          <UButton
            type="button"
            color="neutral"
            variant="link"
            class="auth-link -ml-2 w-fit px-2 text-sm font-medium"
            :disabled="isLoading || cooldownRemaining > 0 || isLocked"
            @click="onResendCode"
          >
            {{ isLocked
              ? $t('auth.resetPassword.resendCodeIn', { time: lockLabel })
              : cooldownRemaining > 0
              ? $t('auth.resetPassword.resendCodeIn', { time: cooldownLabel })
              : $t('auth.resetPassword.resendCode') }}
          </UButton>
        </div>
      </div>

      <UButton
        type="submit"
        block
        class="btn-cream mt-1"
        :loading="isLoading"
        :disabled="!hasValidCode || isLoading"
      >
        {{ $t('auth.resetPassword.continue') }}
      </UButton>
    </form>

    <!-- Stage 3: set the new password -->
    <form
      v-else
      class="mt-6 flex flex-col gap-5"
      @submit.prevent="onConfirmReset"
    >
      <div class="flex flex-col gap-2">
        <label for="reset-new-password" class="text-sm font-medium text-foreground">
          {{ $t('auth.resetPassword.newPasswordLabel') }}
        </label>
        <UInput
          id="reset-new-password"
          v-model="newPassword"
          type="password"
          name="new-password"
          placeholder="••••••••"
          autocomplete="new-password"
          required
          minlength="8"
          :disabled="isLoading"
          size="xl"
        />
        <AuthPasswordRequirements
          :has-minimum-length="hasMinimumPasswordLength"
          :has-uppercase-letter="hasUppercasePasswordLetter"
        />
      </div>

      <div class="flex flex-col gap-2">
        <label for="reset-confirm-password" class="text-sm font-medium text-foreground">
          {{ $t('auth.resetPassword.confirmPasswordLabel') }}
        </label>
        <UInput
          id="reset-confirm-password"
          v-model="confirmPassword"
          type="password"
          name="confirm-password"
          placeholder="••••••••"
          autocomplete="new-password"
          required
          minlength="8"
          :disabled="isLoading"
          size="xl"
          :aria-invalid="isConfirmPasswordMismatch || undefined"
          :aria-describedby="confirmPasswordErrorId ?? undefined"
          @blur="onConfirmPasswordBlur"
        />
      </div>

      <UButton
        type="submit"
        block
        class="btn-cream mt-1"
        :loading="isLoading"
        :disabled="!canConfirmReset"
      >
        {{ $t('auth.resetPassword.submit') }}
      </UButton>
    </form>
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
