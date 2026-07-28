<script setup lang="ts">
definePageMeta({
  layout: 'authenticated',
  middleware: 'auth',
})

const { status, pending } = useSecurity()
const { t } = useI18n()

const compactSettingsCardUi = {
  body: 'px-6 py-4 sm:px-7 sm:py-4',
}

const buttonLabel = computed<string>(() =>
  status.value?.enabled === true ? t('profile.authentication.delete') : t('profile.authentication.add'),
)

function openTwoFactorPage() {
  navigateTo('/profile/authentication/two-factor')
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
              {{ $t('profile.authentication.title') }}
            </h2>
            <p class="mt-1 text-sm text-muted">
              {{ $t('profile.authentication.description') }}
            </p>
          </div>

          <div class="flex w-full items-center justify-end sm:w-auto">
            <UButton
              type="button"
              :disabled="pending"
              :loading="pending"
              class="btn-dark-secondary w-full sm:w-auto"
              @click="openTwoFactorPage"
            >
              <span v-if="!pending">{{ buttonLabel }}</span>
            </UButton>
          </div>
        </div>
      </UCard>

    </div>
  </UToaster>
</template>
