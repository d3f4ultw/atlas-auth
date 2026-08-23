<script setup lang="ts">
import { isConfirmedSessionLoss } from '~/composables/useAuthSessionLoss'
import { resolveAppLogo } from '~/utils/app-logo'

definePageMeta({
  layout: 'authenticated',
  middleware: 'auth',
})

const { data, status } = useAuth()
const runtimeConfig = useRuntimeConfig()
const appLogo = resolveAppLogo(runtimeConfig.public.appLogo)
const { profile, error: profileError } = useProfile()
const { handleSessionLoss } = useAuthSessionLoss()

watch(profileError, (error) => {
  if (import.meta.client && isConfirmedSessionLoss(error)) {
    void handleSessionLoss()
  }
}, { immediate: true })

const user = computed(() => data.value?.user)
const isProfileError = computed(() => !!profileError.value)
const greeting = computed(() => {
  const name = profile.value?.display_name || user.value?.name
  return name ? `Welcome back, ${name}!` : 'Welcome back!'
})
</script>

<template>
  <div class="space-y-6">
    <div class="flex items-center gap-3">
      <NuxtImg v-if="appLogo" :src="appLogo" :alt="runtimeConfig.public.appName" class="size-8 rounded-lg" />
      <h1 class="text-2xl font-semibold text-default">
        Dashboard
      </h1>
    </div>

    <!-- Loading state -->
    <UCard v-if="status === 'loading'">
      <template #header>
        <div class="flex items-center gap-2">
          <UIcon name="i-lucide-user-circle" />
          <h2 class="text-sm font-medium text-muted">
            Loading profile
          </h2>
        </div>
      </template>
      <div class="space-y-3">
        <USkeleton class="h-8 w-64" />
        <USkeleton class="h-4 w-48" />
      </div>
    </UCard>

    <!-- Authenticated user greeting -->
    <UCard v-else-if="status === 'authenticated' && user">
      <template #header>
        <div class="flex items-center gap-2">
          <UIcon name="i-lucide-user-circle" />
          <h2 class="text-sm font-medium text-muted">
            Profile
          </h2>
        </div>
      </template>
      <div class="space-y-3">
        <h2 class="text-2xl font-semibold text-default">
          {{ greeting }}
        </h2>
        <UBadge color="neutral" variant="soft" :label="user.email ?? ''" />
      </div>
    </UCard>

    <UAlert
      v-if="status === 'authenticated' && user && isProfileError"
      color="neutral"
      variant="soft"
      title="App profile unavailable"
      description="App profile is unavailable right now."
    />

    <div class="grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
      <UCard>
        <template #header>
          <div class="flex items-center gap-2">
            <UIcon name="i-lucide-monitor" />
            <h2 class="text-sm font-medium text-muted">
              Total sessions
            </h2>
          </div>
        </template>
        <p class="mt-2 text-3xl font-bold text-default">
          —
        </p>
        <p class="text-sm text-muted mt-4">
          Session metrics will appear once auth is integrated.
        </p>
      </UCard>

      <UCard>
        <template #header>
          <div class="flex items-center gap-2">
            <UIcon name="i-lucide-shield-check" />
            <h2 class="text-sm font-medium text-muted">
              2FA status
            </h2>
          </div>
        </template>
        <p class="mt-2 text-3xl font-bold text-default">
          —
        </p>
        <p class="text-sm text-muted mt-4">
          2FA status will appear once auth is integrated.
        </p>
      </UCard>

      <UCard>
        <template #header>
          <div class="flex items-center gap-2">
            <UIcon name="i-lucide-activity" />
            <h2 class="text-sm font-medium text-muted">
              Recent events
            </h2>
          </div>
        </template>
        <p class="mt-2 text-3xl font-bold text-default">
          —
        </p>
        <p class="text-sm text-muted mt-4">
          Recent security events will appear once auth is integrated.
        </p>
      </UCard>
    </div>
  </div>
</template>
