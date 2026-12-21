<script setup lang="ts">
import { formatDateTime } from '~/utils/formatDateTime'
import type { AdminExpectedTarget } from '~/server/utils/admin-mutation-contract'
import UserSessionManagement from './UserSessionManagement.vue'

const props = withDefaults(defineProps<{
  userId: string
  manageEnabled?: boolean
  expectedTarget?: AdminExpectedTarget | null
}>(), { manageEnabled: false, expectedTarget: null })
const { t, locale } = useI18n()
const pageSize = 20
const offset = ref(0)
const sessions = useAdminSessions(() => props.userId, () => ({ limit: pageSize, offset: offset.value }))
const mounted = ref(false)
onMounted(() => { mounted.value = true })

if (import.meta.server) await sessions.ready

const rows = computed(() => sessions.data.value?.items ?? [])
const hasMore = computed(() => sessions.data.value?.has_more ?? false)
const nextOffset = computed(() => Math.min(100000, (sessions.data.value?.offset ?? offset.value)
  + (sessions.data.value?.limit ?? pageSize)))
const canGoNext = computed(() => hasMore.value && nextOffset.value > offset.value)
const canGoPrevious = computed(() => offset.value > 0)
const showPagination = ref(false)
watch(hasMore, (value) => {
  if (value) showPagination.value = true
}, { immediate: true })

function formatTimestamp(value: string | null) {
  return formatDateTime(value, { locale: locale.value, timezone: 'UTC' })
}

function deviceLabel(category: 'desktop' | 'mobile' | 'tablet' | 'unknown') {
  return t(`admin.users.sessions.devices.${category}`)
}

function stateLabel(state: 'active' | 'revoked') {
  return t(`admin.users.sessions.states.${state}`)
}

function goToPreviousPage() {
  if (canGoPrevious.value) offset.value = Math.max(0, offset.value - pageSize)
}

function goToNextPage() {
  if (canGoNext.value) offset.value = nextOffset.value
}
</script>

<template>
  <section
    data-testid="admin-user-sessions"
    class="space-y-4 rounded-xl border border-[var(--color-border)] bg-[var(--color-surface)] p-4 sm:p-5"
    aria-labelledby="admin-user-sessions-heading"
  >
    <header class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div class="space-y-1">
        <h2 id="admin-user-sessions-heading" class="text-lg font-semibold text-[var(--color-foreground)]">
          {{ t('admin.users.sessions.title') }}
        </h2>
        <p class="text-sm text-[var(--color-foreground-muted)]">
          {{ t('admin.users.sessions.description') }}
        </p>
      </div>
      <UButton
        data-testid="admin-user-sessions-refresh"
        type="button"
        color="neutral"
        variant="outline"
        icon="i-lucide-refresh-cw"
        class="min-h-11 shrink-0"
        :loading="sessions.pending.value"
        :disabled="!mounted || sessions.pending.value"
        :aria-label="t('admin.users.actions.refresh')"
        @click="sessions.refresh"
      >
        {{ t('admin.users.actions.refresh') }}
      </UButton>
    </header>

    <div
      v-if="sessions.pending.value && !sessions.data.value"
      data-testid="admin-user-sessions-loading"
      class="flex min-h-24 items-center justify-center gap-3 text-sm text-[var(--color-foreground-muted)]"
      role="status"
      aria-live="polite"
    >
      <UIcon name="i-lucide-loader-circle" class="size-5 animate-spin motion-reduce:animate-none" aria-hidden="true" />
      <span>{{ t('admin.users.sessions.loading') }}</span>
    </div>
    <div
      v-else-if="sessions.error.value !== null"
      data-testid="admin-user-sessions-error"
      class="flex min-h-24 flex-col items-center justify-center gap-3 text-center"
      role="alert"
    >
      <p class="text-sm text-[var(--color-foreground)]">{{ t('admin.users.sessions.error') }}</p>
      <UButton type="button" color="neutral" variant="outline" class="min-h-11" :disabled="!mounted || sessions.pending.value" @click="sessions.refresh">
        {{ t('common.retry') }}
      </UButton>
    </div>
    <div
      v-else-if="rows.length === 0"
      data-testid="admin-user-sessions-empty"
      class="flex min-h-24 items-center justify-center text-center text-sm text-[var(--color-foreground-muted)]"
      role="status"
      aria-live="polite"
    >
      {{ t('admin.users.sessions.empty') }}
    </div>
    <template v-else>
      <div class="sm:hidden space-y-3" data-testid="admin-user-sessions-cards">
        <article v-for="(session, index) in rows" :key="`${session.created_at}-${index}`" class="rounded-lg border border-[var(--color-border)] p-4">
          <dl class="grid gap-3 text-sm">
            <div>
              <dt class="text-[var(--color-foreground-muted)]">{{ t('admin.users.sessions.columns.device') }}</dt>
              <dd class="mt-1 font-medium text-[var(--color-foreground)]">{{ deviceLabel(session.device_category) }}</dd>
            </div>
            <div>
              <dt class="text-[var(--color-foreground-muted)]">{{ t('admin.users.sessions.columns.state') }}</dt>
              <dd class="mt-1 text-[var(--color-foreground)]">{{ stateLabel(session.state) }}</dd>
            </div>
            <div>
              <dt class="text-[var(--color-foreground-muted)]">{{ t('admin.users.sessions.columns.created') }}</dt>
              <dd class="mt-1 text-[var(--color-foreground)]"><time :datetime="session.created_at">{{ formatTimestamp(session.created_at) }}</time></dd>
            </div>
            <div>
              <dt class="text-[var(--color-foreground-muted)]">{{ t('admin.users.sessions.columns.lastSeen') }}</dt>
              <dd class="mt-1 text-[var(--color-foreground)]"><time v-if="session.last_seen_at" :datetime="session.last_seen_at">{{ formatTimestamp(session.last_seen_at) }}</time><span v-else>{{ t('admin.users.sessions.neverSeen') }}</span></dd>
            </div>
            <div>
              <dt class="text-[var(--color-foreground-muted)]">{{ t('admin.users.sessions.columns.expires') }}</dt>
              <dd class="mt-1 text-[var(--color-foreground)]"><time :datetime="session.expires_at">{{ formatTimestamp(session.expires_at) }}</time></dd>
            </div>
          </dl>
        </article>
      </div>

      <div
        class="hidden overflow-x-auto overscroll-x-contain focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-[var(--color-focus)] sm:block"
        data-testid="admin-user-sessions-table"
        role="region"
        :aria-label="t('admin.users.sessions.tableCaption')"
        tabindex="0"
      >
        <table class="w-full min-w-[42rem] text-left text-sm">
          <caption class="sr-only">{{ t('admin.users.sessions.tableCaption') }}</caption>
          <thead class="text-xs text-[var(--color-foreground-muted)]">
            <tr class="border-b border-[var(--color-border)]">
              <th scope="col" class="px-3 py-3 font-medium">{{ t('admin.users.sessions.columns.device') }}</th>
              <th scope="col" class="px-3 py-3 font-medium">{{ t('admin.users.sessions.columns.state') }}</th>
              <th scope="col" class="px-3 py-3 font-medium">{{ t('admin.users.sessions.columns.created') }}</th>
              <th scope="col" class="px-3 py-3 font-medium">{{ t('admin.users.sessions.columns.lastSeen') }}</th>
              <th scope="col" class="px-3 py-3 font-medium">{{ t('admin.users.sessions.columns.expires') }}</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[var(--color-border)]">
            <tr v-for="(session, index) in rows" :key="`${session.created_at}-${index}`">
              <td class="px-3 py-3 font-medium text-[var(--color-foreground)]">{{ deviceLabel(session.device_category) }}</td>
              <td class="px-3 py-3 text-[var(--color-foreground)]">{{ stateLabel(session.state) }}</td>
              <td class="px-3 py-3 text-[var(--color-foreground)]"><time :datetime="session.created_at">{{ formatTimestamp(session.created_at) }}</time></td>
              <td class="px-3 py-3 text-[var(--color-foreground)]"><time v-if="session.last_seen_at" :datetime="session.last_seen_at">{{ formatTimestamp(session.last_seen_at) }}</time><span v-else>{{ t('admin.users.sessions.neverSeen') }}</span></td>
              <td class="px-3 py-3 text-[var(--color-foreground)]"><time :datetime="session.expires_at">{{ formatTimestamp(session.expires_at) }}</time></td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
    <nav v-if="showPagination" :aria-label="t('admin.users.sessions.pagination.label')" class="flex flex-wrap items-center justify-between gap-3">
      <p data-testid="admin-user-sessions-page" class="text-sm text-[var(--color-foreground-muted)]">
        {{ t('admin.users.sessions.pagination.summary', { page: Math.floor(offset / pageSize) + 1 }) }}
      </p>
      <div class="flex gap-2">
        <UButton data-testid="admin-user-sessions-previous" type="button" color="neutral" variant="outline" class="min-h-11" :disabled="!mounted || !canGoPrevious || sessions.pending.value" @click="goToPreviousPage">
          {{ t('admin.users.sessions.pagination.previous') }}
        </UButton>
        <UButton data-testid="admin-user-sessions-next" type="button" color="neutral" variant="outline" class="min-h-11" :disabled="!mounted || !canGoNext || sessions.pending.value" @click="goToNextPage">
          {{ t('admin.users.sessions.pagination.next') }}
        </UButton>
      </div>
    </nav>
  </section>
  <UserSessionManagement
    v-if="manageEnabled && expectedTarget"
    :user-id="userId"
    :expected-target="expectedTarget"
    :enabled="manageEnabled"
  />
</template>
