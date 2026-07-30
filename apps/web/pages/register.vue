<script setup lang="ts">
import type { RegisterResponse } from '~/composables/useWebAuth'

definePageMeta({
  layout: 'auth',
  middleware: 'guest',
})

const { register } = useWebAuth()
const runtimeConfig = useRuntimeConfig()
const { t } = useI18n()

const name = ref('')
const email = ref('')
const password = ref('')
const showPassword = ref(false)
const isLoading = ref(false)
const isGoogleOAuthRedirecting = ref(false)
const errorMessage = ref<string | null>(null)
const turnstileToken = ref('')
const turnstileRef = ref<{ reset: () => void } | null>(null)
const hasMinimumPasswordLength = computed(() => password.value.length >= 8)
const hasUppercasePasswordLetter = computed(() => /[A-Z]/.test(password.value))
const isTurnstileEnabled = computed(() => Boolean(runtimeConfig.public.turnstileSiteKey))
const canRegister = computed(() =>
  /^\S+@\S+$/.test(email.value)
  && hasMinimumPasswordLength.value
  && hasUppercasePasswordLetter.value
  && (!isTurnstileEnabled.value || turnstileToken.value.length > 0),
)

const turnstileOptions = computed(() => ({
  action: 'register',
  appearance: 'interaction-only' as const,
  'expired-callback': () => {
    turnstileToken.value = ''
  },
  'error-callback': () => {
    turnstileToken.value = ''
    turnstileRef.value?.reset()
  },
}))

interface OAuthCapabilities {
  readonly google_oauth_enabled: boolean
}

const {
  data: oauthCapabilities,
  pending: oauthCapabilitiesPending,
} = await useFetch<OAuthCapabilities>('/api/bff/auth/oauth/capabilities', {
  default: () => ({ google_oauth_enabled: false }),
})

const googleOAuthEnabled = computed(() => oauthCapabilities.value?.google_oauth_enabled === true)
const showGoogleOAuthSection = computed(() => oauthCapabilitiesPending.value || googleOAuthEnabled.value)

const errorMessages: Record<string, string> = {
  INVALID_CREDENTIALS: t('auth.register.errors.invalidCredentials'),
  VALIDATION_ERROR: t('auth.register.errors.validation'),
  ACCESS_TOKEN_EXPIRED: t('auth.register.errors.sessionExpired'),
  REFRESH_TOKEN_EXPIRED: t('auth.register.errors.sessionExpired'),
  REFRESH_REUSE_DETECTED: t('auth.register.errors.sessionExpired'),
  SESSION_REVOKED: t('auth.register.errors.sessionRevoked'),
  CHALLENGE_INVALID: t('auth.register.errors.challengeInvalid'),
  NETWORK_ERROR: t('auth.register.errors.network'),
  SERVER_ERROR: t('auth.register.errors.generic'),
}

function getErrorMessage(response: RegisterResponse): string {
  if (response.error && response.error in errorMessages) {
    return errorMessages[response.error]!
  }
  return errorMessages.SERVER_ERROR!
}

function getBffErrorMessage(error: unknown, fallback: string): string {
  if (error && typeof error === 'object') {
    const candidate = error as Record<string, unknown>
    const response = candidate.data
    const responseCode = response && typeof response === 'object'
      ? (response as Record<string, unknown>).statusMessage
        ?? (response as Record<string, unknown>).error
      : undefined
    const code = candidate.statusMessage
      ?? responseCode

    if (typeof code === 'string' && code in errorMessages) {
      return errorMessages[code]!
    }
  }

  return fallback
}

function togglePasswordVisibility() {
  showPassword.value = !showPassword.value
}

function signUpWithGoogle(): void {
  if (!googleOAuthEnabled.value || isGoogleOAuthRedirecting.value) {
    return
  }

  isGoogleOAuthRedirecting.value = true
  window.location.assign('/api/bff/auth/oauth/google')
}

async function onSubmit() {
  if (!canRegister.value) return

  errorMessage.value = null
  isLoading.value = true

  try {
    const response = await register(email.value, password.value, name.value || undefined, turnstileToken.value || undefined)

    if (response.requiresEmailVerification === true) {
      await navigateTo('/email-verification/challenge?codeSent=1')
      return
    }

    if (response.status === 'ok') {
      await navigateTo('/login?registered=1')
      return
    }

    errorMessage.value = getErrorMessage(response)
  }
  catch (error) {
    errorMessage.value = getBffErrorMessage(error, errorMessages.NETWORK_ERROR!)
  }
  finally {
    isLoading.value = false
    turnstileToken.value = ''
    turnstileRef.value?.reset()
  }
}
</script>

<template>
  <section class="mx-auto w-full max-w-md">
    <div>
      <div class="mb-8">
        <UButton
          to="/login"
          icon="i-lucide-arrow-left"
          :label="$t('auth.register.back')"
          color="neutral"
          variant="ghost"
          :aria-label="$t('auth.register.backToLogin')"
          class="cursor-pointer"
        />
      </div>

      <div class="border-b border-border pb-6">
        <p class="text-sm font-medium text-foreground-muted">
          {{ $t('auth.register.getStarted') }}
        </p>
        <h1 class="mt-2 text-3xl font-semibold tracking-tight text-foreground">
          {{ $t('auth.register.title') }}
        </h1>
      </div>

      <UAlert
        v-if="errorMessage"
        color="error"
        variant="soft"
        icon="i-lucide-circle-alert"
        :title="errorMessage"
        class="mt-6"
        role="alert"
      />

      <div v-if="showGoogleOAuthSection" class="mt-6 min-h-[5.5rem] space-y-4">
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
          @click="signUpWithGoogle"
        >
          <img
            src="/google-g.svg"
            alt=""
            aria-hidden="true"
            class="size-4 shrink-0"
          >
          {{ $t('auth.register.signUpWithGoogle') }}
        </UButton>

        <div class="flex items-center gap-3 text-xs text-foreground-muted">
          <div class="h-px flex-1 bg-border" />
          <span>{{ $t('auth.or') }}</span>
          <div class="h-px flex-1 bg-border" />
        </div>
      </div>

      <form :class="showGoogleOAuthSection ? 'mt-0' : 'mt-6'" class="flex flex-col gap-5" @submit.prevent="onSubmit">
        <div class="flex flex-col gap-2">
          <label for="register-name" class="text-sm font-medium text-foreground">
            {{ $t('auth.register.name') }}
          </label>
          <UInput
            id="register-name"
            v-model="name"
            type="text"
            name="name"
            :placeholder="$t('auth.register.namePlaceholder')"
            autocomplete="name"
            :disabled="isLoading || isGoogleOAuthRedirecting"
            size="xl"
          />
        </div>

        <div class="flex flex-col gap-2">
          <label for="register-email" class="text-sm font-medium text-foreground">
            {{ $t('auth.fields.email') }}
          </label>
          <UInput
            id="register-email"
            v-model="email"
            type="email"
            name="email"
            :placeholder="$t('auth.fields.emailPlaceholder')"
            autocomplete="email"
            required
            :disabled="isLoading || isGoogleOAuthRedirecting"
            size="xl"
          />
        </div>

        <div class="flex flex-col gap-2">
          <label for="register-password" class="text-sm font-medium text-foreground">
            {{ $t('auth.fields.password') }}
          </label>
          <UInput
            id="register-password"
            v-model="password"
            :type="showPassword ? 'text' : 'password'"
            name="password"
            placeholder="••••••••"
            autocomplete="new-password"
            required
            minlength="8"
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
                aria-controls="register-password"
                :disabled="isLoading || isGoogleOAuthRedirecting"
                class="cursor-pointer"
                @click="togglePasswordVisibility"
              />
            </template>
          </UInput>
        <AuthPasswordRequirements
          :has-minimum-length="hasMinimumPasswordLength"
          :has-uppercase-letter="hasUppercasePasswordLetter"
        />
      </div>

      <ClientOnly>
        <NuxtTurnstile
          v-if="isTurnstileEnabled"
          ref="turnstileRef"
          v-model="turnstileToken"
          :options="turnstileOptions"
        />
      </ClientOnly>

      <UButton
        type="submit"
        :loading="isLoading"
        :disabled="isLoading || isGoogleOAuthRedirecting || !canRegister"
        block
        class="btn-cream mt-1"
      >
        {{ $t('auth.register.submit') }}
      </UButton>
    </form>

    </div>
  </section>
</template>
