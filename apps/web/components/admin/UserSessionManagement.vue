<script setup lang="ts">
import type { AdminExpectedTarget, AdminMutationIntent } from '~/server/utils/admin-mutation-contract'
import type { AdminReads } from '~/utils/admin-read'
import AdminConfirmAccessModal from './AdminConfirmAccessModal.vue'
import { formatDateTime } from '~/utils/formatDateTime'

const props = defineProps<{
  userId: string
  expectedTarget: AdminExpectedTarget
  enabled: boolean
}>()
type ManageableSessionView = AdminReads['manageableSessions']['items'][number]

const { t, locale } = useI18n()
const pageSize = 20
const offset = ref(0)
const sessions = useAdminManageableSessions(
  () => props.userId,
  () => ({ limit: pageSize, offset: offset.value }),
  () => props.enabled,
)
const selected = ref<ManageableSessionView | null>(null)
const expectedTargetAtSelection = ref<AdminExpectedTarget | null>(null)
const confirmationResultReceived = ref(false)
const actionIntent = computed<AdminMutationIntent | null>(() => selected.value
  && expectedTargetAtSelection.value
  ? {
      action: 'revoke_session',
      target_user_id: props.userId,
      expected_target: { ...expectedTargetAtSelection.value },
      parameters: { management_id: selected.value.management_id },
    }
  : null)
const rows = computed(() => sessions.data.value?.items ?? [])
const nextOffset = computed(() => Math.min(100000, (sessions.data.value?.offset ?? offset.value)
  + (sessions.data.value?.limit ?? pageSize)))
const canGoNext = computed(() => (sessions.data.value?.has_more ?? false) && nextOffset.value > offset.value)
const canGoPrevious = computed(() => offset.value > 0)
const now = ref(0)
const sessionIsEligible = computed(() => Boolean(selected.value && selected.value.state === 'active'
  && Date.parse(selected.value.expires_at) > now.value))

function formatTimestamp(value: string | null) {
  return formatDateTime(value, { locale: locale.value, timezone: 'UTC' })
}

function deviceLabel(category: ManageableSessionView['device_category']) {
  return t(`admin.users.sessions.devices.${category}`)
}

function isEligible(session: ManageableSessionView) {
  return session.state === 'active' && Number.isFinite(Date.parse(session.expires_at))
    && Date.parse(session.expires_at) > now.value
}

function beginRevocation(session: ManageableSessionView) {
  now.value = Date.now()
  if (!props.enabled || !isEligible(session)) return
  confirmationResultReceived.value = false
  expectedTargetAtSelection.value = { ...props.expectedTarget }
  selected.value = session
}

function closeConfirmation() {
  selected.value = null
  expectedTargetAtSelection.value = null
}

function recordConfirmationResult() {
  confirmationResultReceived.value = true
}

function resetStaleConfirmation() {
  selected.value = null
  expectedTargetAtSelection.value = null
  confirmationResultReceived.value = false
  void sessions.refresh()
}

function goToPreviousPage() {
  if (canGoPrevious.value) offset.value = Math.max(0, offset.value - pageSize)
}

function goToNextPage() {
  if (canGoNext.value) offset.value = nextOffset.value
}

onMounted(() => { now.value = Date.now() })
let eligibilityTimer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  eligibilityTimer = setInterval(() => { now.value = Date.now() }, 1000)
})
onScopeDispose(() => {
  if (eligibilityTimer !== undefined) clearInterval(eligibilityTimer)
})
watch([rows, now], ([currentRows]) => {
  const current = selected.value
  if (!current || !sessions.data.value || confirmationResultReceived.value) return
  const refreshed = currentRows.find(session => session.management_id === current.management_id)
  if (!refreshed || !isEligible(refreshed)) selected.value = null
}, { deep: false })
watch(() => props.enabled, (enabled) => {
  if (!enabled) selected.value = null
}, { flush: 'sync' })
watch(() => props.expectedTarget, (target) => {
  if (selected.value && expectedTargetAtSelection.value
    && JSON.stringify(target) !== JSON.stringify(expectedTargetAtSelection.value)) {
    resetStaleConfirmation()
  }
}, { deep: true, flush: 'sync' })
</script>

<template>
  <section
    class="space-y-4 border-t border-[var(--color-border)] pt-4"
    data-testid="admin-manageable-sessions"
    :aria-labelledby="'admin-manageable-sessions-heading-' + userId"
  >
    <header class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div class="space-y-1">
        <h3 :id="'admin-manageable-sessions-heading-' + userId" class="text-base font-semibold text-[var(--color-foreground)]">
          {{ t('admin.users.sessions.management.title') }}
        </h3>
        <p class="text-sm text-[var(--color-foreground-muted)]">
          {{ t('admin.users.sessions.management.description') }}
        </p>
      </div>
      <UButton
        data-testid="admin-manageable-sessions-refresh"
        type="button"
        color="neutral"
        variant="outline"
        icon="i-lucide-refresh-cw"
        class="min-h-11 shrink-0"
        :loading="sessions.pending.value"
        :disabled="sessions.pending.value || !enabled"
        :aria-label="t('admin.users.sessions.management.refresh')"
        @click="sessions.refresh"
      >
        {{ t('admin.users.sessions.management.refresh') }}
      </UButton>
    </header>

    <div v-if="sessions.pending.value && !sessions.data.value" role="status" aria-live="polite" class="min-h-20 flex items-center justify-center text-sm text-[var(--color-foreground-muted)]">
      {{ t('admin.users.sessions.management.loading') }}
    </div>
    <div v-else-if="sessions.error.value !== null" role="alert" class="flex min-h-20 flex-col items-center justify-center gap-3 text-center">
      <p class="text-sm">{{ t('admin.users.sessions.management.error') }}</p>
      <UButton type="button" color="neutral" variant="outline" class="min-h-11" :disabled="sessions.pending.value" @click="sessions.refresh">
        {{ t('common.retry') }}
      </UButton>
    </div>
    <p v-else-if="rows.length === 0" role="status" aria-live="polite" class="py-4 text-sm text-[var(--color-foreground-muted)]">
      {{ t('admin.users.sessions.management.empty') }}
    </p>
    <div v-else class="overflow-x-auto overscroll-x-contain focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-[var(--color-focus)]" data-testid="admin-manageable-sessions-table" role="region" :aria-label="t('admin.users.sessions.management.tableCaption')" tabindex="0">
      <table class="w-full min-w-[48rem] text-left text-sm">
        <caption class="sr-only">{{ t('admin.users.sessions.management.tableCaption') }}</caption>
        <thead class="text-xs text-[var(--color-foreground-muted)]">
          <tr class="border-b border-[var(--color-border)]">
            <th scope="col" class="px-3 py-3 font-medium">{{ t('admin.users.sessions.columns.device') }}</th>
            <th scope="col" class="px-3 py-3 font-medium">{{ t('admin.users.sessions.columns.created') }}</th>
            <th scope="col" class="px-3 py-3 font-medium">{{ t('admin.users.sessions.columns.lastSeen') }}</th>
            <th scope="col" class="px-3 py-3 font-medium">{{ t('admin.users.sessions.columns.expires') }}</th>
            <th scope="col" class="px-3 py-3 font-medium">{{ t('admin.users.sessions.management.actions') }}</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-[var(--color-border)]">
          <tr v-for="session in rows" :key="session.management_id">
            <td class="px-3 py-3 font-medium text-[var(--color-foreground)]">{{ deviceLabel(session.device_category) }}</td>
            <td class="px-3 py-3 text-[var(--color-foreground)]"><time :datetime="session.created_at">{{ formatTimestamp(session.created_at) }}</time></td>
            <td class="px-3 py-3 text-[var(--color-foreground)]"><time v-if="session.last_seen_at" :datetime="session.last_seen_at">{{ formatTimestamp(session.last_seen_at) }}</time><span v-else>{{ t('admin.users.sessions.neverSeen') }}</span></td>
            <td class="px-3 py-3 text-[var(--color-foreground)]"><time :datetime="session.expires_at">{{ formatTimestamp(session.expires_at) }}</time></td>
            <td class="px-3 py-3">
              <UButton type="button" color="error" variant="outline" class="min-h-11" :disabled="!enabled || sessions.pending.value || !isEligible(session)" @click="beginRevocation(session)">
                {{ t('admin.users.sessions.management.revoke') }}
              </UButton>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <nav v-if="rows.length > 0 || offset > 0" :aria-label="t('admin.users.sessions.pagination.label')" class="flex flex-wrap items-center justify-between gap-3">
      <p class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.users.sessions.pagination.summary', { page: Math.floor(offset / pageSize) + 1 }) }}</p>
      <div class="flex gap-2">
        <UButton type="button" color="neutral" variant="outline" class="min-h-11" :disabled="!canGoPrevious || sessions.pending.value" @click="goToPreviousPage">{{ t('admin.users.sessions.pagination.previous') }}</UButton>
        <UButton type="button" color="neutral" variant="outline" class="min-h-11" :disabled="!canGoNext || sessions.pending.value" @click="goToNextPage">{{ t('admin.users.sessions.pagination.next') }}</UButton>
      </div>
    </nav>

    <AdminConfirmAccessModal
      :intent="actionIntent"
      :session-label="selected ? t('admin.users.sessions.management.sessionLabel', { device: deviceLabel(selected.device_category), created: formatTimestamp(selected.created_at) }) : undefined"
      :enabled="enabled && sessionIsEligible"
      :lifecycle-version="2"
      :conflict-requires-review="true"
      @close="closeConfirmation"
      @stale="resetStaleConfirmation"
      @result="recordConfirmationResult"
    />
  </section>
</template>
