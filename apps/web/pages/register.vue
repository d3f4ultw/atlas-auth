<script setup lang="ts">
import type { RegisterResponse } from '~/composables/useWebAuth'

definePageMeta({
  layout: 'auth',
  middleware: 'guest',
})

const { register } = useWebAuth()
const runtimeConfig = useRuntimeConfig()
const { t } = useI18n()

const firstName = ref('')
const lastName = ref('')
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
const hasValidNamePart = (value: string) => {
  const trimmed = value.trim()
  return trimmed.length > 0 && Array.from(trimmed).length <= 100
}
const hasValidFirstName = computed(() => hasValidNamePart(firstName.value))
const hasValidLastName = computed(() => hasValidNamePart(lastName.value))
const isTurnstileEnabled = computed(() => Boolean(runtimeConfig.public.turnstileSiteKey))
const isAppMounted = ref(false)

onMounted(() => {
  window.setTimeout(() => {
    isAppMounted.value = true
  }, 0)
})

const canRegister = computed(() =>
  hasValidFirstName.value
  && hasValidLastName.value
  && /^\S+@\S+$/.test(email.value)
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

const {
  googleOAuthEnabled,
  showGoogleOAuthSection,
  oauthCapabilitiesPending,
} = await useOAuthCapabilities()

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
    const response = await register(
      firstName.value,
      lastName.value,
      email.value,
      password.value,
      turnstileToken.value || undefined,
    )

    if (response.status === 'accepted') {
      await navigateTo('/email-verification/challenge?codeSent=1')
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

      <form :class="isAppMounted && showGoogleOAuthSection ? 'mt-0' : 'mt-6'" class="flex flex-col gap-5" @submit.prevent="onSubmit">
        <div class="grid grid-cols-1 gap-5 sm:grid-cols-2">
          <div class="flex flex-col gap-2">
            <label for="register-first-name" class="text-sm font-medium text-foreground">
              {{ $t('auth.register.firstName') }}
            </label>
            <UInput
              id="register-first-name"
              v-model="firstName"
              type="text"
              name="firstName"
              autocomplete="given-name"
              required
              :disabled="isLoading || isGoogleOAuthRedirecting"
              size="xl"
            />
          </div>

          <div class="flex flex-col gap-2">
            <label for="register-last-name" class="text-sm font-medium text-foreground">
              {{ $t('auth.register.lastName') }}
            </label>
            <UInput
              id="register-last-name"
              v-model="lastName"
              type="text"
              name="lastName"
              autocomplete="family-name"
              required
              :disabled="isLoading || isGoogleOAuthRedirecting"
              size="xl"
            />
          </div>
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
        color="primary"
        :loading="isLoading"
        :disabled="isLoading || isGoogleOAuthRedirecting || !canRegister"
        block
        class="btn-auth-blue mt-1"
      >
        {{ $t('auth.register.submit') }}
      </UButton>
    </form>

    </div>
  </section>
</template>
