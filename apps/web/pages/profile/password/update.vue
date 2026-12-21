<script setup lang="ts">
import { usePasswordChangeForm } from '~/components/profile/usePasswordChangeForm'

definePageMeta({
  layout: 'authenticated',
  middleware: ['auth', 'password-update-access'],
})

const compactSettingsCardUi = {
  body: 'px-6 py-4 sm:px-7 sm:py-4',
}

const showCurrentPassword = ref(false)
const showNewPassword = ref(false)
const showConfirmPassword = ref(false)

// Keep the success toast visible while returning to the parent profile page.
useScopedToast('password', { cleanupOnUnmount: false })

const {
  confirmPassword,
  currentPassword,
  displayedConfirmPasswordError,
  displayedCurrentPasswordError,
  displayedNewPasswordError,
  hasMinimumPasswordLength,
  hasUppercaseLetter,
  isNewPasswordSameAsCurrent,
  isChangingPassword,
  newPassword,
  passwordChangeError,
  passwordFieldsTouched,
  submitPasswordChange,
} = usePasswordChangeForm(
  undefined,
  () => {
    void navigateTo('/profile/password', { replace: true })
  },
  () => {
    void navigateTo('/profile/password', { replace: true })
  },
)

function toggleCurrentPassword(): void {
  showCurrentPassword.value = !showCurrentPassword.value
}

function toggleNewPassword(): void {
  showNewPassword.value = !showNewPassword.value
}

function toggleConfirmPassword(): void {
  showConfirmPassword.value = !showConfirmPassword.value
}

function cancelPasswordUpdate(): void {
  if (isChangingPassword.value) return
  void navigateTo('/profile/password')
}
</script>

<template>
  <UToaster :expand="false">
    <div class="mx-auto max-w-5xl space-y-4">
      <UCard
        :ui="compactSettingsCardUi"
        class="!bg-surface !w-full sm:!w-[48rem] !max-w-full !mx-auto"
      >
        <template #header>
          <div>
            <h1 class="text-base font-semibold text-default sm:text-lg">
              {{ $t('profile.password.modal.title') }}
            </h1>
            <p class="mt-1 text-sm text-muted">
              {{ $t('profile.password.description') }}
            </p>
          </div>
        </template>

        <form id="password-update-form" class="space-y-4" @submit.prevent="submitPasswordChange">
          <UAlert
            v-if="passwordChangeError"
            color="error"
            variant="subtle"
            icon="i-lucide-circle-alert"
            role="alert"
            :title="$t('profile.password.modal.changeFailed')"
            :description="passwordChangeError"
            :ui="{
              root: 'border-l-2 border-error px-3 py-2',
              icon: 'size-4',
              title: 'text-sm font-medium',
              description: 'mt-0.5 text-xs',
            }"
          />

          <UFormField :label="$t('profile.password.fields.current')" required :error="displayedCurrentPasswordError">
            <UInput
              v-model="currentPassword"
              :type="showCurrentPassword ? 'text' : 'password'"
              :placeholder="$t('profile.password.fields.currentPlaceholder')"
              autocomplete="current-password"
              :disabled="isChangingPassword"
              :ui="{ trailing: 'pe-1' }"
              class="w-full"
              @blur="passwordFieldsTouched.current = true"
              @keydown.enter="submitPasswordChange"
            >
              <template #trailing>
                <UButton
                  type="button"
                  color="neutral"
                  variant="link"
                  size="sm"
                  :icon="showCurrentPassword ? 'i-lucide-eye-off' : 'i-lucide-eye'"
                  :aria-label="$t(showCurrentPassword ? 'profile.password.actions.hideCurrent' : 'profile.password.actions.showCurrent')"
                  :aria-pressed="showCurrentPassword"
                  :disabled="isChangingPassword"
                  @click="toggleCurrentPassword"
                />
              </template>
            </UInput>
          </UFormField>

          <UFormField :label="$t('profile.password.fields.new')" required :error="displayedNewPasswordError">
            <UInput
              v-model="newPassword"
              :type="showNewPassword ? 'text' : 'password'"
              :placeholder="$t('profile.password.requirements.minimumLength')"
              autocomplete="new-password"
              :disabled="isChangingPassword"
              :ui="{ trailing: 'pe-1' }"
              class="w-full"
              @blur="passwordFieldsTouched.next = true"
              @keydown.enter="submitPasswordChange"
            >
              <template #trailing>
                <UButton
                  type="button"
                  color="neutral"
                  variant="link"
                  size="sm"
                  :icon="showNewPassword ? 'i-lucide-eye-off' : 'i-lucide-eye'"
                  :aria-label="$t(showNewPassword ? 'profile.password.actions.hideNew' : 'profile.password.actions.showNew')"
                  :aria-pressed="showNewPassword"
                  :disabled="isChangingPassword"
                  @click="toggleNewPassword"
                />
              </template>
            </UInput>
            <ul class="mt-2 space-y-1" :aria-label="$t('profile.password.requirements.label')">
              <li
                class="flex items-center gap-1.5 text-xs"
                :class="hasMinimumPasswordLength ? 'text-success' : 'text-muted'"
              >
                <UIcon :name="hasMinimumPasswordLength ? 'i-lucide-check' : 'i-lucide-circle'" class="size-3.5" />
                {{ $t('profile.password.requirements.minimumLength') }}
              </li>
              <li
                class="flex items-center gap-1.5 text-xs"
                :class="hasUppercaseLetter ? 'text-success' : 'text-muted'"
              >
                <UIcon :name="hasUppercaseLetter ? 'i-lucide-check' : 'i-lucide-circle'" class="size-3.5" />
                {{ $t('profile.password.requirements.uppercase') }}
              </li>
            </ul>
          </UFormField>

          <UFormField :label="$t('profile.password.fields.confirm')" required :error="displayedConfirmPasswordError">
            <UInput
              v-model="confirmPassword"
              :type="showConfirmPassword ? 'text' : 'password'"
              :placeholder="$t('profile.password.fields.confirmPlaceholder')"
              autocomplete="new-password"
              :disabled="isChangingPassword || isNewPasswordSameAsCurrent"
              :ui="{ trailing: 'pe-1' }"
              class="w-full"
              @blur="passwordFieldsTouched.confirm = true"
              @keydown.enter="submitPasswordChange"
            >
              <template #trailing>
                <UButton
                  type="button"
                  color="neutral"
                  variant="link"
                  size="sm"
                  :icon="showConfirmPassword ? 'i-lucide-eye-off' : 'i-lucide-eye'"
                  :aria-label="$t(showConfirmPassword ? 'profile.password.actions.hideConfirm' : 'profile.password.actions.showConfirm')"
                  :aria-pressed="showConfirmPassword"
                  :disabled="isChangingPassword"
                  @click="toggleConfirmPassword"
                />
              </template>
            </UInput>
          </UFormField>
        </form>

        <template #footer>
          <div class="flex items-center gap-3">
            <UButton
              type="button"
              class="btn-dark-secondary"
              :disabled="isChangingPassword"
              @click="cancelPasswordUpdate"
            >
              {{ $t('profile.password.actions.cancel') }}
            </UButton>
            <UButton
              type="submit"
              form="password-update-form"
              class="btn-cream"
              :loading="isChangingPassword"
              :disabled="isChangingPassword"
            >
              {{ $t('profile.password.actions.update') }}
            </UButton>
          </div>
        </template>
      </UCard>
    </div>
  </UToaster>
</template>
