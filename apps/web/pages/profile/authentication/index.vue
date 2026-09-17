<script setup lang="ts">
definePageMeta({
  layout: 'authenticated',
  middleware: 'auth',
})

const { status, pending, error, refresh } = useSecurity()
const { t } = useI18n()

const compactSettingsCardUi = {
  body: 'px-6 py-4 sm:px-7 sm:py-4',
}

const statusIsKnown = computed(() => status.value !== undefined && !error.value)
const statusIsPending = computed(() => pending.value && !statusIsKnown.value)
const statusHasError = computed(() => !pending.value && !statusIsKnown.value && Boolean(error.value))
const showConfirmAccessModal = ref(false)

const buttonLabel = computed<string>(() => {
  if (statusIsKnown.value && status.value) {
    return status.value.enabled ? t('profile.authentication.delete') : t('profile.authentication.add')
  }

  return statusHasError.value ? t('common.retry') : ''
})

async function handleButton() {
  if (!statusIsKnown.value || !status.value) {
    await refresh()
    return
  }

  showConfirmAccessModal.value = true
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
              :disabled="statusIsPending"
              :loading="statusIsPending"
              class="btn-dark-secondary w-full sm:w-auto"
              @click="handleButton"
            >
              <span>{{ buttonLabel }}</span>
            </UButton>
          </div>
        </div>
      </UCard>

      <ProfileConfirmAccessModal
        v-model:open="showConfirmAccessModal"
        @completed="handleAccessCompleted"
      />
    </div>
  </UToaster>
</template>
