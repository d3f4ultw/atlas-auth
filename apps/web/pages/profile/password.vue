<script setup lang="ts">
definePageMeta({
  layout: 'authenticated',
  middleware: 'auth',
})

const compactSettingsCardUi = {
  body: 'px-6 py-4 sm:px-7 sm:py-4',
}

interface MeUser {
  id: string
  email: string
  name?: string
  has_password?: boolean
}

interface MeResponse {
  user?: MeUser
  authenticated?: boolean
}

const { data: meData, pending: mePending } = useFetch<MeResponse>('/api/bff/auth/me')
const { status: twoFactorStatus, pending: twoFactorPending } = useSecurity()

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

const isPasswordModalOpen = ref(false)

const twoFactorEnabled = computed<boolean | null>(() => {
  if (twoFactorPending.value || !twoFactorStatus.value) return null
  return twoFactorStatus.value.enabled
})

function openPasswordModal(): void {
  isPasswordModalOpen.value = true
}
</script>

<template>
  <UToaster :expand="false">
    <div class="mx-auto max-w-5xl space-y-4">
      <UCard
        :ui="compactSettingsCardUi"
        class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto"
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
              class="btn-dark-secondary w-full sm:w-auto"
              @click="openPasswordModal"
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

      <ProfilePasswordChangeModal
        v-if="hasPassword === true"
        v-model:open="isPasswordModalOpen"
        :two-factor-enabled="twoFactorEnabled"
      />
    </div>
  </UToaster>
</template>
