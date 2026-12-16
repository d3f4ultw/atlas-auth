<script setup lang="ts">
import { setResponseStatus } from 'h3'
import { isAdminUuid } from '~/utils/admin-id'
import { adminUsersLocationQuery, parseAdminUsersQuery } from '~/utils/admin-users-query'
import UserSessions from '~/components/admin/UserSessions.vue'

definePageMeta({
  middleware: 'admin',
  layout: 'authenticated',
  adminSection: 'users',
  key: route => route.path,
})

const route = useRoute()
const { t } = useI18n()
const userId = typeof route.params.id === 'string' ? route.params.id : ''
const validUserId = isAdminUuid(userId)
const listQuery = computed(() => adminUsersLocationQuery(parseAdminUsersQuery(route.query)))
const user = validUserId ? useAdminUser(userId) : null
const { context: adminContext } = useAdminContext()
const canViewSessions = computed(() => adminContext.value?.capabilities.includes('view_third_party_sessions') ?? false)
const mounted = ref(false)
onMounted(() => { mounted.value = true })

if (import.meta.server) {
  const event = useRequestEvent()
  await user?.ready
  if (event && (!validUserId || user?.error.value === 404)) setResponseStatus(event, 404)
}

function roleLabel(role: 'user' | 'support' | 'admin') {
  return t(`admin.users.roles.${role}`)
}

function statusLabel(status: 'active' | 'pending_verification' | 'disabled' | 'locked' | 'suspended') {
  return t(`admin.users.statuses.${status}`)
}
</script>

<template>
  <main
    data-testid="admin-user-detail-page"
    class="min-w-0 space-y-6 text-[var(--color-foreground)]"
  >
    <nav :aria-label="t('admin.users.detail.breadcrumbLabel')">
      <ol class="flex flex-wrap items-center gap-2 text-sm text-[var(--color-foreground-muted)]">
        <li>
          <NuxtLink
            data-testid="admin-user-detail-back"
            :to="{ path: '/admin/users', query: listQuery }"
            class="rounded-sm underline-offset-4 hover:text-[var(--color-foreground)] hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--color-focus)]"
          >
            {{ t('admin.users.title') }}
          </NuxtLink>
        </li>
        <li aria-hidden="true">/</li>
        <li aria-current="page" class="max-w-full truncate text-[var(--color-foreground)]">
          {{ user?.data.value?.email ?? t('admin.users.detail.title') }}
        </li>
      </ol>
    </nav>

    <header class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
      <div class="space-y-1">
        <h1 class="text-2xl font-semibold tracking-tight text-[var(--color-foreground)]">
          {{ t('admin.users.detail.title') }}
        </h1>
        <p class="max-w-2xl text-sm leading-6 text-[var(--color-foreground-muted)]">
          {{ t('admin.users.detail.description') }}
        </p>
      </div>
      <UButton
        v-if="user"
        data-testid="admin-user-detail-refresh"
        type="button"
        color="neutral"
        variant="outline"
        icon="i-lucide-refresh-cw"
        :loading="user.pending.value"
        :disabled="!mounted || user.pending.value"
        :aria-label="t('admin.users.actions.refresh')"
        class="min-h-11 shrink-0"
        @click="user.refresh"
      >
        {{ t('admin.users.actions.refresh') }}
      </UButton>
    </header>

    <section
      class="overflow-hidden rounded-xl border border-[var(--color-border)] bg-[var(--color-surface)]"
      :aria-label="t('admin.users.detail.accountSection')"
    >
      <div
        v-if="!validUserId"
        data-testid="admin-user-detail-unavailable"
        class="flex min-h-40 items-center px-5 py-8 text-sm text-[var(--color-foreground-muted)]"
        role="status"
      >
        {{ t('admin.users.detail.unavailable') }}
      </div>
      <div
        v-else-if="user?.pending.value"
        data-testid="admin-user-detail-loading"
        class="flex min-h-40 items-center justify-center gap-3 px-5 py-8 text-sm text-[var(--color-foreground-muted)]"
        role="status"
        aria-live="polite"
      >
        <UIcon name="i-lucide-loader-circle" class="size-5 animate-spin motion-reduce:animate-none" aria-hidden="true" />
        <span>{{ t('admin.users.detail.loading') }}</span>
      </div>
      <div
        v-else-if="user?.error.value === 404"
        data-testid="admin-user-detail-unavailable"
        class="flex min-h-40 items-center px-5 py-8 text-sm text-[var(--color-foreground-muted)]"
        role="status"
      >
        {{ t('admin.users.detail.unavailable') }}
      </div>
      <div
        v-else-if="user && user.error.value !== null"
        data-testid="admin-user-detail-error"
        class="flex min-h-40 flex-col items-center justify-center gap-3 px-5 py-8 text-center"
        role="alert"
      >
        <UIcon name="i-lucide-circle-alert" class="size-6 text-[var(--color-error-foreground)]" aria-hidden="true" />
        <p class="max-w-xl text-sm text-[var(--color-foreground)]">
          {{ t('admin.users.detail.error') }}
        </p>
        <UButton
          type="button"
          color="neutral"
          variant="outline"
          :disabled="!mounted"
          class="min-h-11"
          @click="user?.refresh()"
        >
          {{ t('common.retry') }}
        </UButton>
      </div>
      <dl v-else-if="user?.data.value" class="divide-y divide-[var(--color-border)]">
        <div class="grid gap-1 px-5 py-4 sm:grid-cols-[minmax(10rem,0.4fr)_minmax(0,1fr)] sm:gap-6">
          <dt class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.users.columns.email') }}</dt>
          <dd data-testid="admin-user-detail-email" class="break-all text-sm font-medium text-[var(--color-foreground)]">
            {{ user.data.value.email }}
          </dd>
        </div>
        <div class="grid gap-1 px-5 py-4 sm:grid-cols-[minmax(10rem,0.4fr)_minmax(0,1fr)] sm:gap-6">
          <dt class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.users.columns.role') }}</dt>
          <dd data-testid="admin-user-detail-role" class="text-sm text-[var(--color-foreground)]">
            {{ roleLabel(user.data.value.assigned_role) }}
          </dd>
        </div>
        <div class="grid gap-1 px-5 py-4 sm:grid-cols-[minmax(10rem,0.4fr)_minmax(0,1fr)] sm:gap-6">
          <dt class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.users.columns.status') }}</dt>
          <dd data-testid="admin-user-detail-status" class="text-sm text-[var(--color-foreground)]">
            {{ statusLabel(user.data.value.status) }}
          </dd>
        </div>
        <div class="grid gap-1 px-5 py-4 sm:grid-cols-[minmax(10rem,0.4fr)_minmax(0,1fr)] sm:gap-6">
          <dt class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.users.columns.emailVerification') }}</dt>
          <dd data-testid="admin-user-detail-verification" class="text-sm text-[var(--color-foreground)]">
            {{ user.data.value.email_verified ? t('admin.users.verification.verified') : t('admin.users.verification.unverified') }}
          </dd>
        </div>
      </dl>
    </section>

    <UserSessions
      v-if="validUserId && canViewSessions && user?.error.value !== 404"
      :key="userId"
      :user-id="userId"
    />
  </main>
</template>
