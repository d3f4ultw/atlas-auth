<script setup lang="ts">
import type { LoginResponse } from '~/composables/useWebAuth'
import { clearAuthMe } from '~/composables/useAuthMe'
import { clearTwoFactorStatus } from '~/composables/useSecurity'
import { resolveRequestedPostAuthRoute, resolveReturnPath } from '~/utils/post-auth-route'

definePageMeta({
  layout: 'auth',
  middleware: 'guest',
})

const { login } = useWebAuth()
const { refresh: refreshAuth } = useAuth()
const route = useRoute()
const runtimeConfig = useRuntimeConfig()
const returnPath = computed(() => resolveReturnPath(route.query.returnTo))
const { t } = useI18n()

const email = ref('')
const password = ref('')
const showPassword = ref(false)
const isLoading = ref(false)
const isCompleting = ref(false)
const isGoogleOAuthRedirecting = ref(false)
const turnstileToken = ref('')
const turnstileRef = ref<{ reset: () => void } | null>(null)
const isTurnstileEnabled = computed(() => Boolean(runtimeConfig.public.turnstileSiteKey))
const isAppMounted = ref(false)

onMounted(() => {
  window.setTimeout(() => {
    isAppMounted.value = true
  }, 0)
})

const {
  googleOAuthEnabled,
  showGoogleOAuthSection,
  oauthCapabilitiesPending,
} = await useOAuthCapabilities()

const turnstileOptions = computed(() => ({
  action: 'login',
  appearance: 'interaction-only' as const,
  'expired-callback': () => {
    turnstileToken.value = ''
  },
  'error-callback': () => {
    turnstileToken.value = ''
    turnstileRef.value?.reset()
  },
}))

const canLogin = computed(() =>
  !isTurnstileEnabled.value || turnstileToken.value.length > 0,
)

function getOAuthErrorMessage(value: unknown): string | null {
  switch (value) {
    case 'oauth_account_conflict':
      return t('auth.login.errors.oauthAccountConflict')
    case 'oauth':
      return t('auth.login.errors.oauth')
    default:
      return null
  }
}

const errorMessage = ref<string | null>(getOAuthErrorMessage(route.query.error))
const infoMessage = ref<string | null>(route.query.registered === '1' ? t('auth.login.registered') : null)
const successMessage = ref<string | null>(route.query.reset === 'success' ? t('auth.login.resetSuccess') : null)

const errorMessages: Record<string, string> = {
  UNAUTHORIZED: t('auth.login.errors.invalidCredentials'),
  VALIDATION_ERROR: t('auth.login.errors.validation'),
  SESSION_EXPIRED: t('auth.login.errors.sessionExpired'),
  SESSION_REVOKED: t('auth.login.errors.sessionRevoked'),
  CHALLENGE_INVALID: t('auth.login.errors.challengeInvalid'),
  RATE_LIMITED: t('auth.login.errors.generic'),
  NETWORK_ERROR: t('auth.login.errors.network'),
  SERVER_ERROR: t('auth.login.errors.generic'),
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function getBffErrorDetails(error: unknown): { code?: string; hasResponse: boolean } {
  if (!isRecord(error)) {
    return { hasResponse: false }
  }

  const data = isRecord(error.data) ? error.data : undefined
  const code = data && typeof data.statusMessage === 'string'
    ? data.statusMessage
    : undefined

  return {
    code,
    hasResponse: error.response !== undefined,
  }
}

function getErrorMessage(response: LoginResponse): string {
  if (response.error && response.error in errorMessages) {
    return errorMessages[response.error]!
  }
  return errorMessages.SERVER_ERROR!
}

function togglePasswordVisibility() {
  showPassword.value = !showPassword.value
}

function continueWithGoogle(): void {
  if (!googleOAuthEnabled.value || isGoogleOAuthRedirecting.value) {
    return
  }

  isGoogleOAuthRedirecting.value = true
  const start = new URL('/api/bff/auth/oauth/google', window.location.origin)
  if (returnPath.value) start.searchParams.set('returnTo', returnPath.value)
  window.location.assign(start.pathname + start.search)
}

async function onSubmit() {
  if (!isAppMounted.value || isLoading.value || isGoogleOAuthRedirecting.value || !canLogin.value) return

  const returnTo = returnPath.value ?? undefined
  errorMessage.value = null
  successMessage.value = null
  isLoading.value = true

  try {
    const response = await login(email.value, password.value, turnstileToken.value || undefined)

    if (response.requiresEmailVerification) {
      await navigateTo({ path: '/email-verification/challenge', query: { codeSent: '0', returnTo } })
      return
    }

    if (response.requires2fa) {
      clearTwoFactorStatus()
      await navigateTo({ path: '/2fa/challenge', query: { returnTo } })
      return
    }

    if (response.authenticated && response.user) {
      isCompleting.value = true
      clearAuthMe()
      clearTwoFactorStatus()

      // Refresh Sidebase `useAuth()` reactive state so the same tab sees the
      // newly-created Auth.js session cookie. `sessionRefresh` is disabled in
      // `nuxt.config.ts`, so this explicit refresh is required.
      await refreshAuth()
      await navigateTo(resolveRequestedPostAuthRoute(returnTo, runtimeConfig.public.postAuthRoute))
      return
    }

    errorMessage.value = getErrorMessage(response)
  }
  catch (err: unknown) {
    isCompleting.value = false

    const { code: bffCode, hasResponse } = getBffErrorDetails(err)

    if (bffCode && Object.prototype.hasOwnProperty.call(errorMessages, bffCode)) {
      errorMessage.value = errorMessages[bffCode]!
    } else {
      errorMessage.value = hasResponse
        ? errorMessages.SERVER_ERROR!
        : errorMessages.NETWORK_ERROR!
    }
  }
  finally {
    isLoading.value = false
    turnstileToken.value = ''
    turnstileRef.value?.reset()
  }
}
</script>

<template>
  <section
    v-if="isCompleting"
    class="fixed inset-0 z-50 flex min-h-dvh items-center justify-center bg-background px-5 text-foreground"
    role="status"
    aria-live="polite"
  >
    <div class="flex flex-col items-center gap-4 text-center">
      <UIcon name="i-lucide-loader-circle" class="size-6 animate-spin text-foreground-muted" aria-hidden="true" />
      <p class="text-sm font-medium text-foreground">
        {{ $t('auth.login.signingIn') }}
      </p>
    </div>
  </section>

  <section v-else class="mx-auto w-full max-w-md">
    <div>
      <div class="border-b border-border pb-6">
        <p class="text-sm font-medium text-foreground-muted">
          {{ $t('auth.login.welcomeBack') }}
        </p>
        <h1 class="mt-2 text-3xl font-semibold tracking-tight text-foreground">
          {{ $t('auth.login.title') }}
        </h1>
      </div>

      <UAlert
        v-if="infoMessage"
        color="neutral"
        variant="soft"
        icon="i-lucide-info"
        :title="infoMessage"
        role="status"
        class="mt-6"
      />

      <UAlert
        v-if="successMessage"
        color="success"
        variant="soft"
        icon="i-lucide-circle-check"
        :title="successMessage"
        role="status"
        class="mt-6"
      />

      <UAlert
        v-if="errorMessage"
        color="error"
        variant="soft"
        icon="i-lucide-circle-alert"
        :title="errorMessage"
        role="alert"
        class="mt-6"
      />

      <div v-if="isAppMounted && showGoogleOAuthSection" class="mt-6 min-h-[5.5rem] space-y-4">
        <USkeleton
          v-if="oauthCapabilitiesPending"
          class="h-10 w-full rounded-lg"
        />
        <UButton
          v-else
          block
          class="btn-dark-secondary"
          :loading="isGoogleOAuthRedirecting"
          :disabled="isLoading || isGoogleOAuthRedirecting"
          @click="continueWithGoogle"
        >
          <img
            src="/google-g.svg"
            alt=""
            aria-hidden="true"
            class="size-4 shrink-0"
          >
          {{ $t('auth.login.continueWithGoogle') }}
        </UButton>

        <div class="flex items-center gap-3 text-xs text-foreground-muted">
          <div class="h-px flex-1 bg-border" />
          <span>{{ $t('auth.or') }}</span>
          <div class="h-px flex-1 bg-border" />
        </div>
      </div>

      <form method="post" :class="isAppMounted && showGoogleOAuthSection ? 'mt-0' : 'mt-6'" class="flex flex-col gap-5" @submit.prevent="onSubmit">
        <div class="flex flex-col gap-2">
          <label for="login-email" class="text-sm font-medium text-foreground">
            {{ $t('auth.fields.email') }}
          </label>
          <UInput
            id="login-email"
            v-model="email"
            type="email"
            name="email"
            autocomplete="email"
            required
            :disabled="isLoading || isGoogleOAuthRedirecting"
            size="xl"
          />
        </div>

        <div class="flex flex-col gap-2">
          <div class="flex items-center justify-between gap-4">
            <label for="login-password" class="text-sm font-medium text-foreground">
              {{ $t('auth.fields.password') }}
            </label>
            <NuxtLink to="/forgot-password" class="auth-link text-sm font-medium">
              {{ $t('auth.login.forgotPassword') }}
            </NuxtLink>
          </div>
          <UInput
            id="login-password"
            v-model="password"
            :type="showPassword ? 'text' : 'password'"
            name="password"
            autocomplete="current-password"
            required
            :disabled="isLoading || isGoogleOAuthRedirecting"
            size="xl"
            :ui="{ trailing: 'pe-1' }"
          >
            <template #trailing>
              <UButton
                type="button"
                color="neutral"
                variant="link"
                size="sm"
                :icon="showPassword ? 'i-lucide-eye-off' : 'i-lucide-eye'"
                :aria-label="showPassword ? $t('auth.actions.hidePassword') : $t('auth.actions.showPassword')"
                :aria-pressed="showPassword"
                aria-controls="login-password"
                :disabled="isLoading || isGoogleOAuthRedirecting"
                @click="togglePasswordVisibility"
              />
            </template>
          </UInput>
        </div>

        <NuxtTurnstile
          v-if="isAppMounted && isTurnstileEnabled"
          ref="turnstileRef"
          v-model="turnstileToken"
          :options="turnstileOptions"
        />

        <UButton
          type="submit"
          color="primary"
          :loading="isLoading"
          :disabled="!isAppMounted || isLoading || isGoogleOAuthRedirecting || !canLogin"
          block
          class="btn-auth-blue mt-1"
        >
          {{ $t('auth.login.submit') }}
        </UButton>
      </form>

      <p class="mt-5 text-center text-sm text-muted">
        {{ $t('auth.login.newAccount') }}
        <NuxtLink to="/register" class="auth-link font-medium">
          {{ $t('auth.login.createAccount') }}
        </NuxtLink>
      </p>

    </div>
  </section>
</template>

<style scoped>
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
