<script setup lang="ts">
definePageMeta({
  layout: 'authenticated',
  middleware: 'auth',
})

const securityState = useSecurity()
const authMeState = useAuthMe()
await Promise.all([
  securityState.ready,
  authMeState.ready,
])
const { status, pending, error, refresh } = securityState
const {
  data: authMeData,
  pending: authMePending,
  error: authMeError,
  refresh: refreshAuthMe,
} = authMeState
const { t } = useI18n()
const route = useRoute()

type ConfirmAccessPresentation = 'password' | 'google'

const compactSettingsCardUi = {
  body: 'px-6 py-4 sm:px-7 sm:py-4',
}

const statusIsKnown = computed(() => status.value !== undefined && !error.value)
const statusIsPending = computed(() => pending.value && !statusIsKnown.value)
const statusHasError = computed(() => !pending.value && !statusIsKnown.value && Boolean(error.value))
const confirmAccessMethod = computed<ConfirmAccessPresentation | null>(() => {
  const hasPassword = authMeData.value?.user?.has_password
  if (hasPassword === true) return 'password'
  if (hasPassword === false) return 'google'
  return null
})
const presentationIsKnown = computed(() => confirmAccessMethod.value !== null)
const presentationIsPending = computed(() => authMePending.value && !presentationIsKnown.value)
const presentationHasError = computed(() => !authMePending.value && !presentationIsKnown.value && Boolean(authMeError.value))
const pageBootstrapPending = computed(() => statusIsPending.value || presentationIsPending.value)
const pageHasRetryableError = computed(() => statusHasError.value || presentationHasError.value)
const pageIsReady = computed(() => statusIsKnown.value && presentationIsKnown.value)
const buttonDisabled = computed(() => pageBootstrapPending.value || (!pageIsReady.value && !pageHasRetryableError.value))
const showConfirmAccessModal = ref(false)
const reauthErrorMessage = computed(() => {
  const value = route.query.reauth_error
  if (typeof value !== 'string') return null
  const messages: Record<string, string> = {
    failed: 'profile.authentication.twoFactor.confirmAccess.providerFailed',
    'identity-mismatch': 'profile.authentication.twoFactor.confirmAccess.identityMismatch',
    expired: 'profile.authentication.twoFactor.confirmAccess.transactionExpired',
  }
  const key = messages[value]
  return key ? t(key) : null
})

const buttonLabel = computed<string>(() => {
  if (pageIsReady.value && status.value) {
    return status.value.enabled ? t('profile.authentication.delete') : t('profile.authentication.add')
  }

  return pageHasRetryableError.value ? t('common.retry') : ''
})

async function handleButton() {
  if (pageIsReady.value && status.value && confirmAccessMethod.value) {
    showConfirmAccessModal.value = true
    return
  }

  if (!pageHasRetryableError.value) return

  const refreshes: Promise<unknown>[] = []
  if (statusHasError.value) {
    refreshes.push(refresh())
  }
  if (presentationHasError.value) {
    refreshes.push(refreshAuthMe())
  }
  if (refreshes.length > 0) {
    await Promise.all(refreshes)
  }

  if (pageIsReady.value && status.value && confirmAccessMethod.value) {
    showConfirmAccessModal.value = true
  }
}

async function handleAccessCompleted(): Promise<void> {
  await navigateTo('/profile/authentication/two-factor')
}
</script>

<template>
  <UToaster :expand="false">
    <div class="mx-auto max-w-5xl space-y-4">
      <UCard
        :ui="compactSettingsCardUi"
        class="!bg-surface !w-full sm:!w-[48rem] !max-w-full !mx-auto"
      >
        <UAlert
          v-if="reauthErrorMessage"
          class="mb-4"
          color="error"
          variant="soft"
          role="alert"
          :title="$t('profile.authentication.twoFactor.confirmAccess.errorTitle')"
          :description="reauthErrorMessage"
        />
        <UAlert
          v-if="statusHasError"
          class="mb-4"
          color="error"
          variant="soft"
          role="alert"
          :title="$t('profile.authentication.twoFactor.errors.statusTitle')"
          :description="$t('profile.authentication.twoFactor.errors.statusDescription')"
        />
        <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between py-1">
          <div class="min-w-0 flex-1">
            <h2 class="text-sm font-semibold text-default sm:text-base">
              {{ $t('profile.authentication.title') }}
            </h2>
            <p class="mt-1 text-sm text-muted">
              {{ $t('profile.authentication.description') }}
            </p>
          </div>

          <div class="flex w-full items-center justify-end sm:w-auto">
            <UButton
              type="button"
              :disabled="buttonDisabled"
              :loading="pageBootstrapPending"
              class="btn-dark-secondary w-full sm:w-auto"
              @click="handleButton"
            >
              <span>{{ buttonLabel }}</span>
            </UButton>
          </div>
        </div>
      </UCard>

      <ProfileConfirmAccessModal
        v-if="confirmAccessMethod"
        v-model:open="showConfirmAccessModal"
        :presentation="confirmAccessMethod"
        @completed="handleAccessCompleted"
      />
    </div>
  </UToaster>
</template>
