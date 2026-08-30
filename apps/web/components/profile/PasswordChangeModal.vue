<script setup lang="ts">
import { toRef, watch } from 'vue'
import { usePasswordChangeForm } from './usePasswordChangeForm'

const open = defineModel<boolean>('open', { required: true })
const showCurrentPassword = ref(false)
const showNewPassword = ref(false)
const showConfirmPassword = ref(false)

const props = defineProps<{
  readonly twoFactorEnabled: boolean | null
}>()

const emit = defineEmits<{
  changed: []
}>()

const {
  confirmPassword,
  currentPassword,
  displayedConfirmPasswordError,
  displayedCurrentPasswordError,
  displayedNewPasswordError,
  displayedVerificationCodeError,
  hasMinimumPasswordLength,
  hasUppercaseLetter,
  isNewPasswordSameAsCurrent,
  isAuthenticatorMode,
  isChangingPassword,
  isPasswordFormValid,
  newPassword,
  passwordChangeError,
  passwordFieldsTouched,
  preventInvalidVerificationCodeKey,
  resetForm,
  setVerificationCode,
  submitPasswordChange,
  switchVerificationMode,
  verificationCode,
} = usePasswordChangeForm(toRef(props, 'twoFactorEnabled'), () => {
  open.value = false
  emit('changed')
})

function closeModal(): void {
  open.value = false
}

function toggleCurrentPassword(): void {
  showCurrentPassword.value = !showCurrentPassword.value
}

function toggleNewPassword(): void {
  showNewPassword.value = !showNewPassword.value
}

function toggleConfirmPassword(): void {
  showConfirmPassword.value = !showConfirmPassword.value
}

watch(open, (isOpen) => {
  if (!isOpen) return

  resetForm()
  showCurrentPassword.value = false
  showNewPassword.value = false
  showConfirmPassword.value = false
})
</script>

<template>
  <UModal
    v-model:open="open"
    :title="$t('profile.password.modal.title')"
    :ui="{
      overlay: 'bg-[var(--color-backdrop)]',
      content: 'bg-[var(--color-modal-surface)]',
      footer: 'justify-end',
    }"
  >
    <template #body>
      <div class="space-y-4">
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

        <div v-if="twoFactorEnabled === null" class="space-y-2" aria-live="polite">
          <USkeleton class="h-4 w-32" />
          <USkeleton class="h-10 w-full" />
        </div>

        <UFormField
          v-else-if="twoFactorEnabled"
          :label="$t(isAuthenticatorMode ? 'profile.password.fields.authenticationCode' : 'profile.password.fields.backupCode')"
          required
          :error="displayedVerificationCodeError"
        >
          <UInput
            :model-value="verificationCode"
            :placeholder="isAuthenticatorMode ? '000000' : 'ABCDEFGHIJ'"
            :maxlength="isAuthenticatorMode ? 6 : 10"
            :inputmode="isAuthenticatorMode ? 'numeric' : 'text'"
            :pattern="isAuthenticatorMode ? '[0-9]*' : '[A-Za-z0-9]*'"
            autocomplete="one-time-code"
            :disabled="isChangingPassword"
            :class="isAuthenticatorMode
              ? 'w-full font-mono text-lg tracking-[0.3em] text-center'
              : 'w-full font-mono text-lg tracking-[0.2em] text-center'"
            @update:model-value="setVerificationCode"
            @blur="passwordFieldsTouched.verificationCode = true"
            @keydown="preventInvalidVerificationCodeKey"
            @keydown.enter="submitPasswordChange"
          />
          <UButton
            type="button"
            color="neutral"
            variant="link"
            class="secondary-link -ml-2 mt-1 w-fit px-2 text-sm font-medium"
            :disabled="isChangingPassword"
            @click="switchVerificationMode(isAuthenticatorMode ? 'backup' : 'authenticator')"
          >
            {{ $t(isAuthenticatorMode ? 'profile.password.actions.useBackupCode' : 'profile.password.actions.useAuthenticatorCode') }}
          </UButton>
        </UFormField>
      </div>
    </template>

    <template #footer>
      <UButton class="btn-dark-secondary" :disabled="isChangingPassword" @click="closeModal">
        {{ $t('profile.password.actions.cancel') }}
      </UButton>
      <UButton
        class="btn-cream"
        :loading="isChangingPassword"
        :disabled="isChangingPassword || !isPasswordFormValid"
        @click="submitPasswordChange"
      >
        {{ $t('profile.password.actions.update') }}
      </UButton>
    </template>
  </UModal>
</template>

<style scoped>
.secondary-link {
  color: var(--color-link);
}

.secondary-link:hover:not(:disabled) {
  color: var(--color-link-hover);
}

.secondary-link:focus-visible {
  outline: 2px solid var(--color-link-focus);
  outline-offset: 2px;
}
</style>
