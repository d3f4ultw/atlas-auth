<script setup lang="ts">
const { t } = useI18n()

defineProps<{
  readonly hasMinimumLength: boolean
  readonly hasUppercaseLetter: boolean
}>()
</script>

<template>
  <ul class="mt-2 space-y-1" :aria-label="t('auth.passwordRequirements.label')">
    <li
      class="flex items-center gap-1.5 text-xs"
      :class="hasMinimumLength ? 'text-success' : 'text-muted'"
    >
      <UIcon :name="hasMinimumLength ? 'i-lucide-check' : 'i-lucide-circle'" class="size-3.5" />
      {{ $t('auth.passwordRequirements.minimumLength') }}
    </li>
    <li
      class="flex items-center gap-1.5 text-xs"
      :class="hasUppercaseLetter ? 'text-success' : 'text-muted'"
    >
      <UIcon :name="hasUppercaseLetter ? 'i-lucide-check' : 'i-lucide-circle'" class="size-3.5" />
      {{ $t('auth.passwordRequirements.uppercase') }}
    </li>
  </ul>
</template>
