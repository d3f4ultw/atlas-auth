<script setup lang="ts">
definePageMeta({
  layout: 'authenticated',
  middleware: 'auth',
})

const compactSettingsCardUi = {
  body: 'px-6 py-4 sm:px-7 sm:py-4',
}

const { data: meData, pending: mePending } = useAuthMe()
const securityState = useSecurity()
if (import.meta.server) await securityState.ready
const {
  status: twoFactorStatus,
  error: twoFactorError,
  refresh: refreshTwoFactorStatus,
} = securityState
const { toast, toastClass } = useScopedToast('password')
const { t } = useI18n()

const hasPassword = computed<boolean | null>(() => {
  if (mePending.value) return null
  const hp = meData.value?.user?.has_password
  return typeof hp === 'boolean' ? hp : null
})

watch(hasPassword, async (value) => {
  if (value === false) {
    await navigateTo('/profile/settings')
  }
}, { immediate: true })

const isPasswordAccessModalOpen = ref(false)
const isCheckingTwoFactor = ref(false)

async function openPasswordFlow(): Promise<void> {
  if (isCheckingTwoFactor.value) return

  isCheckingTwoFactor.value = true

  try {
    // Do not use the cached status for this authorization-sensitive branch.
    await refreshTwoFactorStatus()

    if (twoFactorError.value || !twoFactorStatus.value) {
      toast.add({
        title: t('profile.password.errors.generic'),
        icon: 'i-lucide-circle-alert',
        color: 'error',
        class: toastClass,
      })
      return
    }

    if (twoFactorStatus.value.enabled) {
      isPasswordAccessModalOpen.value = true
      return
    }

    await navigateTo('/profile/password/update')
  } catch {
    toast.add({
      title: t('profile.password.errors.generic'),
      icon: 'i-lucide-circle-alert',
      color: 'error',
      class: toastClass,
    })
  } finally {
    isCheckingTwoFactor.value = false
  }
}

function handlePasswordAccessGranted(): void {
  void navigateTo('/profile/password/update')
}
</script>

<template>
  <UToaster :expand="false">
    <div class="mx-auto max-w-5xl space-y-4">
      <UCard
        :ui="compactSettingsCardUi"
        class="!bg-surface !w-full sm:!w-[48rem] !max-w-full !mx-auto"
      >
        <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between py-1">
          <div class="min-w-0 flex-1">
            <h2 class="text-sm font-semibold text-default sm:text-base">
              {{ $t('profile.password.title') }}
            </h2>
            <p class="mt-1 text-sm text-muted">
              {{ $t('profile.password.description') }}
            </p>
            <p
              v-if="hasPassword === false"
              class="mt-2 text-sm text-muted"
            >
              {{ $t('profile.password.localPasswordUnavailable') }}
            </p>
          </div>

          <div class="flex w-full items-center justify-end sm:w-auto">
            <UButton
              v-if="hasPassword === null"
              type="button"
              disabled
              class="btn-dark-secondary w-full sm:w-auto"
            >
              {{ $t('profile.password.update') }}
            </UButton>
            <UButton
              v-else-if="hasPassword === true"
              type="button"
              :loading="isCheckingTwoFactor"
              :disabled="isCheckingTwoFactor"
              class="btn-dark-secondary w-full sm:w-auto"
              @click="openPasswordFlow"
            >
              {{ $t('profile.password.update') }}
            </UButton>
            <UButton
              v-else
              type="button"
              disabled
              class="btn-dark-secondary w-full sm:w-auto"
            >
              {{ $t('profile.password.update') }}
            </UButton>
          </div>
        </div>
      </UCard>

      <ProfileSensitiveTwoFactorReauthModal
        v-if="hasPassword === true"
        v-model:open="isPasswordAccessModalOpen"
        action="accessPasswordUpdate"
        @completed="handlePasswordAccessGranted"
      />
    </div>
  </UToaster>
</template>
