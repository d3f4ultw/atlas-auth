<script setup lang="ts">
import { isConfirmedSessionLoss } from '~/composables/useAuthSessionLoss'
import { resolveAppLogo } from '~/utils/app-logo'
import { displayAuthIdentity } from '~/utils/auth-identity'

definePageMeta({
  layout: 'authenticated',
  middleware: 'auth',
})

const { data, status } = useAuth()
const runtimeConfig = useRuntimeConfig()
const appLogo = resolveAppLogo(runtimeConfig.public.appLogo)
const { profile, error: profileError } = useProfile()
const { data: authMeData } = useAuthMe()
const { handleSessionLoss } = useAuthSessionLoss()

watch(profileError, (error) => {
  if (import.meta.client && isConfirmedSessionLoss(error)) {
    void handleSessionLoss()
  }
}, { immediate: true })

const user = computed(() => data.value?.user)
const isProfileError = computed(() => !!profileError.value)
const greeting = computed(() => {
  const name = profile.value?.display_name
    || displayAuthIdentity(authMeData.value?.user)
    || displayAuthIdentity(user.value)
  return name ? `Welcome back, ${name}!` : 'Welcome back!'
})

const dashboardCardUi = {
  root: [
    '!bg-dashboard-card !text-dashboard-card-text',
    'light:!border light:!border-dashboard-card-border light:!shadow-none light:!ring-0 light:!bg-none light:!divide-y-0',
  ].join(' '),
  header: [
    '!bg-dashboard-card-header text-dashboard-card-secondary',
    'light:!border-b light:!border-dashboard-card-divider',
  ].join(' '),
  body: '!bg-dashboard-card text-dashboard-card-text',
}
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
    <UCard v-if="status === 'loading'" :ui="dashboardCardUi">
      <template #header>
        <div class="flex items-center gap-2">
          <UIcon name="i-lucide-user-circle" class="text-dashboard-card-muted" />
          <h2 class="text-sm font-medium text-dashboard-card-secondary">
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
    <UCard v-else-if="status === 'authenticated' && user" :ui="dashboardCardUi">
      <template #header>
        <div class="flex items-center gap-2">
          <UIcon name="i-lucide-user-circle" class="text-dashboard-card-muted" />
          <h2 class="text-sm font-medium text-dashboard-card-secondary">
            Profile
          </h2>
        </div>
      </template>
      <div class="space-y-3">
        <h2 class="text-2xl font-semibold text-dashboard-card-text">
          {{ greeting }}
        </h2>
        <UBadge
          color="neutral"
          variant="soft"
          :label="user.email ?? ''"
          class="light:!box-border light:!inline-flex light:!w-fit light:!max-w-full light:!items-center light:!whitespace-nowrap light:!rounded-md light:!border light:!border-dashboard-email-border light:!bg-dashboard-email light:!px-2 light:!py-1 light:!text-sm light:!font-medium light:!leading-tight light:!text-dashboard-email-text"
        />
      </div>
    </UCard>

    <UAlert
      v-if="status === 'authenticated' && user && isProfileError"
      color="neutral"
      variant="soft"
      title="App profile unavailable"
      description="App profile is unavailable right now."
    />

    <div class="grid gap-6 sm:grid-cols-2 desktop:grid-cols-3">
      <UCard :ui="dashboardCardUi">
        <template #header>
          <div class="flex items-center gap-2">
            <UIcon name="i-lucide-monitor" class="text-dashboard-card-muted" />
            <h2 class="text-sm font-medium text-dashboard-card-secondary">
              Total sessions
            </h2>
          </div>
        </template>
        <p class="mt-2 text-3xl font-bold text-dashboard-card-text">
          —
        </p>
        <p class="mt-4 text-sm text-dashboard-card-muted">
          Session metrics will appear once auth is integrated.
        </p>
      </UCard>

      <UCard :ui="dashboardCardUi">
        <template #header>
          <div class="flex items-center gap-2">
            <UIcon name="i-lucide-shield-check" class="text-dashboard-card-muted" />
            <h2 class="text-sm font-medium text-dashboard-card-secondary">
              2FA status
            </h2>
          </div>
        </template>
        <p class="mt-2 text-3xl font-bold text-dashboard-card-text">
          —
        </p>
        <p class="mt-4 text-sm text-dashboard-card-muted">
          2FA status will appear once auth is integrated.
        </p>
      </UCard>

      <UCard :ui="dashboardCardUi">
        <template #header>
          <div class="flex items-center gap-2">
            <UIcon name="i-lucide-activity" class="text-dashboard-card-muted" />
            <h2 class="text-sm font-medium text-dashboard-card-secondary">
              Recent events
            </h2>
          </div>
        </template>
        <p class="mt-2 text-3xl font-bold text-dashboard-card-text">
          —
        </p>
        <p class="mt-4 text-sm text-dashboard-card-muted">
          Recent security events will appear once auth is integrated.
        </p>
      </UCard>
    </div>
  </div>
</template>
