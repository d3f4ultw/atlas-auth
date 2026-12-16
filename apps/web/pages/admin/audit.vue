<script setup lang="ts">
import { isAdminUuid } from '~/utils/admin-id'
import { formatDateTime } from '~/utils/formatDateTime'

definePageMeta({
  middleware: 'admin',
  layout: 'authenticated',
  adminSection: 'audit',
})

const { t, locale } = useI18n()
const route = useRoute()
const { context } = useAdminContext()
const initialTarget = typeof route.query.target_user_id === 'string' && isAdminUuid(route.query.target_user_id)
  ? route.query.target_user_id
  : ''
const targetInput = ref(initialTarget)
const filterState = ref({ target: initialTarget, offset: 0 })
const invalidTarget = ref(false)
const pageSize = 20
const query = computed(() => ({
  limit: pageSize,
  offset: filterState.value.offset,
  ...(filterState.value.target ? { target_user_id: filterState.value.target } : {}),
}))
const audit = useAdminAudit(query)
const selectedEvent = ref<AuditEvent | null>(null)
const drawerOpen = ref(false)
const mounted = ref(false)
const activeTrigger = ref<HTMLElement | null>(null)
const restoreFocusToHeading = ref(false)
onMounted(() => { mounted.value = true })
const auditHeading = ref<HTMLElement | null>(null)
type AuditEvent = NonNullable<typeof audit.data.value>['items'][number]

if (import.meta.server) await audit.ready

const rows = computed(() => audit.data.value?.items ?? [])
const pageLimit = computed(() => audit.data.value?.limit ?? pageSize)
const hasMore = computed(() => audit.data.value?.has_more ?? false)
const showPagination = ref(false)
const canGoPrevious = computed(() => filterState.value.offset > 0)
const nextOffset = computed(() => Math.min(filterState.value.offset + pageLimit.value, 100000))
const canGoNext = computed(() => hasMore.value && nextOffset.value > filterState.value.offset)

watch(audit.data, (page) => {
  if (page) showPagination.value = page.offset > 0 || page.has_more
}, { immediate: true })

watch(query, () => closeDetails(true), { deep: true, flush: 'sync' })
watch(context, () => closeDetails(true), { deep: true, flush: 'sync' })

function closeDetails(restoreFocus: boolean) {
  restoreFocusToHeading.value = restoreFocus
  drawerOpen.value = false
  selectedEvent.value = null
}

function showDetails(event: AuditEvent, trigger: Event) {
  activeTrigger.value = trigger.currentTarget as HTMLElement
  selectedEvent.value = event
  drawerOpen.value = true
}

function onDrawerOpenChange(open: boolean) {
  drawerOpen.value = open
  if (open) return
  restoreFocusToHeading.value = false
}

function onDrawerAfterLeave() {
  selectedEvent.value = null
  if (restoreFocusToHeading.value) auditHeading.value?.focus()
  else if (activeTrigger.value?.isConnected) activeTrigger.value.focus()
  else auditHeading.value?.focus()
  restoreFocusToHeading.value = false
  activeTrigger.value = null
}

function submitFilter() {
  const candidate = targetInput.value.trim()
  if (candidate && !isAdminUuid(candidate)) {
    invalidTarget.value = true
    return
  }
  invalidTarget.value = false
  targetInput.value = candidate
  filterState.value = { target: candidate, offset: 0 }
}

function clearFilter() {
  targetInput.value = ''
  invalidTarget.value = false
  filterState.value = { target: '', offset: 0 }
}

function refresh() {
  closeDetails(true)
  return audit.refresh()
}

function goToPreviousPage() {
  if (canGoPrevious.value) filterState.value = { ...filterState.value, offset: Math.max(0, filterState.value.offset - pageLimit.value) }
}

function goToNextPage() {
  if (canGoNext.value) filterState.value = { ...filterState.value, offset: nextOffset.value }
}

function formatTimestamp(value: string) {
  return formatDateTime(value, {
    locale: locale.value === 'es' ? 'es-ES' : 'en-US',
    timezone: 'UTC',
  })
}

function actionLabel(action: AuditEvent['action']) {
  return t(`admin.audit.actions.${action}`)
}

function reasonLabel(reason: AuditEvent['reason']) {
  return t(`admin.audit.reasons.${reason}`)
}

function roleLabel(role: 'user' | 'support' | 'admin' | 'owner' | null) {
  return role ? t(`admin.audit.roles.${role}`) : t('admin.audit.notRecorded')
}

function statusLabel(status: 'active' | 'pending_verification' | 'disabled' | 'locked' | 'suspended' | null) {
  return status ? t(`admin.users.statuses.${status}`) : t('admin.audit.notRecorded')
}

function actorLabel(event: AuditEvent) {
  if (event.actor_kind === 'private_provisioner') return t('admin.audit.privateProvisioner')
  return event.actor_current_identity?.email ?? event.actor_user_id ?? t('admin.audit.notRecorded')
}

function targetLabel(event: AuditEvent) {
  return event.target_current_identity?.display_name
    ?? event.target_current_identity?.email
    ?? event.target_user_id
}

function identityEmail(identity: AuditEvent['actor_current_identity']) {
  return identity?.email ?? t('admin.audit.identityUnavailable')
}

function displayName(identity: AuditEvent['actor_current_identity']) {
  return identity?.display_name ?? t('admin.audit.notRecorded')
}
</script>

<template>
  <main data-testid="admin-audit-page" class="min-w-0 space-y-6 text-[var(--color-foreground)]">
    <header class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
      <div class="space-y-1">
        <h1 id="admin-audit-heading" ref="auditHeading" tabindex="-1" class="text-2xl font-semibold tracking-tight text-[var(--color-foreground)] focus-visible:outline-2 focus-visible:outline-[var(--color-focus)]">
          {{ t('admin.audit.title') }}
        </h1>
        <p class="max-w-2xl text-sm leading-6 text-[var(--color-foreground-muted)]">
          {{ t('admin.audit.description') }}
        </p>
      </div>
      <UButton
        data-testid="admin-audit-refresh"
        type="button"
        color="neutral"
        variant="outline"
        icon="i-lucide-refresh-cw"
        class="min-h-11 shrink-0"
        :loading="audit.pending.value"
        :disabled="!mounted || audit.pending.value"
        :aria-label="t('admin.audit.refresh')"
        @click="refresh"
      >
        {{ t('admin.audit.refresh') }}
      </UButton>
    </header>

    <form role="search" class="flex flex-col gap-3 sm:flex-row sm:items-end" @submit.prevent="submitFilter">
      <UFormField :label="t('admin.audit.filter.label')" :error="invalidTarget ? t('admin.audit.filter.invalid') : undefined" class="w-full sm:max-w-xl">
        <UInput
          v-model="targetInput"
          data-testid="admin-audit-filter"
          type="text"
          inputmode="text"
          autocomplete="off"
          spellcheck="false"
          :placeholder="t('admin.audit.filter.placeholder')"
          class="w-full font-mono"
          @update:model-value="invalidTarget = false"
        />
      </UFormField>
      <div class="flex gap-2">
        <UButton data-testid="admin-audit-apply" type="submit" :disabled="!mounted" color="primary" icon="i-lucide-filter" class="min-h-11">
          {{ t('admin.audit.filter.apply') }}
        </UButton>
        <UButton v-if="filterState.target || targetInput" data-testid="admin-audit-clear" type="button" :disabled="!mounted" color="neutral" variant="outline" class="min-h-11" @click="clearFilter">
          {{ t('admin.audit.filter.clear') }}
        </UButton>
      </div>
    </form>

    <section class="overflow-hidden rounded-xl border border-[var(--color-border)] bg-[var(--color-surface)]">
      <div v-if="audit.pending.value && !audit.data.value" data-testid="admin-audit-loading" class="flex min-h-40 items-center justify-center gap-3 px-4 py-8 text-sm text-[var(--color-foreground-muted)]" role="status" aria-live="polite">
        <UIcon name="i-lucide-loader-circle" class="size-5 animate-spin motion-reduce:animate-none" aria-hidden="true" />
        <span>{{ t('admin.audit.loading') }}</span>
      </div>
      <div v-else-if="audit.error.value !== null" data-testid="admin-audit-error" class="flex min-h-40 flex-col items-center justify-center gap-3 px-4 py-8 text-center" role="alert">
        <UIcon name="i-lucide-circle-alert" class="size-6 text-[var(--color-error-foreground)]" aria-hidden="true" />
        <p class="max-w-xl text-sm text-[var(--color-foreground)]">{{ t('admin.audit.error') }}</p>
        <UButton data-testid="admin-audit-retry" type="button" :disabled="!mounted" color="neutral" variant="outline" class="min-h-11" @click="refresh">
          {{ t('common.retry') }}
        </UButton>
      </div>
      <div v-else-if="rows.length === 0" data-testid="admin-audit-empty" class="flex min-h-40 flex-col items-center justify-center gap-2 px-4 py-8 text-center" role="status" aria-live="polite">
        <UIcon name="i-lucide-scroll-text" class="size-6 text-[var(--color-foreground-muted)]" aria-hidden="true" />
        <p class="text-sm font-medium text-[var(--color-foreground)]">{{ t('admin.audit.empty.title') }}</p>
        <p class="max-w-xl text-sm text-[var(--color-foreground-muted)]">{{ t('admin.audit.empty.description') }}</p>
      </div>
      <template v-else>
        <div class="sm:hidden divide-y divide-[var(--color-border)]" data-testid="admin-audit-cards">
          <article v-for="event in rows" :key="event.event_id" class="space-y-3 p-4" data-testid="admin-audit-row" :data-event-id="event.event_id">
            <div class="flex items-start justify-between gap-3">
              <div class="min-w-0">
                <p class="font-medium text-[var(--color-foreground)]">{{ actionLabel(event.action) }}</p>
                <p class="text-sm text-[var(--color-foreground-muted)]"><time :datetime="event.happened_at">{{ formatTimestamp(event.happened_at) }}</time></p>
              </div>
              <UBadge :color="event.outcome === 'success' ? 'success' : 'error'" variant="subtle">{{ t(`admin.audit.outcomes.${event.outcome}`) }}</UBadge>
            </div>
            <dl class="grid grid-cols-1 gap-2 text-sm">
              <div data-testid="admin-audit-card-actor"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.actor') }}</dt><dd class="break-words text-[var(--color-foreground)]">{{ actorLabel(event) }}</dd></div>
              <div data-testid="admin-audit-card-target"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.target') }}</dt><dd class="break-words text-[var(--color-foreground)]">{{ targetLabel(event) }}</dd></div>
              <div data-testid="admin-audit-card-reason"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.reason') }}</dt><dd class="text-[var(--color-foreground)]">{{ reasonLabel(event.reason) }}</dd></div>
            </dl>
            <UButton data-testid="admin-audit-event" :data-event-id="event.event_id" type="button" :disabled="!mounted" color="neutral" variant="outline" icon="i-lucide-info" class="min-h-11" @click="showDetails(event, $event)">
              {{ t('admin.audit.viewDetails') }}
            </UButton>
          </article>
        </div>
        <div class="hidden overflow-x-auto focus-visible:outline-2 focus-visible:outline-[var(--color-focus)] sm:block" role="region" :aria-label="t('admin.audit.events')" tabindex="0">
          <table data-testid="admin-audit-table" class="w-full min-w-[58rem] border-collapse text-left text-sm">
            <caption class="sr-only">{{ t('admin.audit.events') }}</caption>
            <thead class="border-b border-[var(--color-border)] text-xs font-semibold uppercase tracking-wide text-[var(--color-foreground-muted)]"><tr>
              <th scope="col" class="px-4 py-3">{{ t('admin.audit.columns.date') }}</th>
              <th scope="col" class="px-4 py-3">{{ t('admin.audit.columns.actor') }}</th>
              <th scope="col" class="px-4 py-3">{{ t('admin.audit.columns.action') }}</th>
              <th scope="col" class="px-4 py-3">{{ t('admin.audit.columns.target') }}</th>
              <th scope="col" class="px-4 py-3">{{ t('admin.audit.columns.outcome') }}</th>
              <th scope="col" class="px-4 py-3">{{ t('admin.audit.columns.reason') }}</th>
              <th scope="col" class="px-4 py-3"><span class="sr-only">{{ t('admin.audit.viewDetails') }}</span></th>
            </tr></thead>
            <tbody class="divide-y divide-[var(--color-border)]">
              <tr v-for="event in rows" :key="event.event_id" data-testid="admin-audit-row" :data-event-id="event.event_id">
                <td class="whitespace-nowrap px-4 py-3 text-[var(--color-foreground)]"><time :datetime="event.happened_at">{{ formatTimestamp(event.happened_at) }}</time></td>
                <td class="max-w-56 truncate px-4 py-3 text-[var(--color-foreground)]">{{ actorLabel(event) }}</td>
                <td class="px-4 py-3 text-[var(--color-foreground)]">{{ actionLabel(event.action) }}</td>
                <td class="max-w-56 truncate px-4 py-3 text-[var(--color-foreground)]">{{ targetLabel(event) }}</td>
                <td class="px-4 py-3"><UBadge :color="event.outcome === 'success' ? 'success' : 'error'" variant="subtle">{{ t(`admin.audit.outcomes.${event.outcome}`) }}</UBadge></td>
                <td class="px-4 py-3 text-[var(--color-foreground)]">{{ reasonLabel(event.reason) }}</td>
                <td class="px-4 py-3"><UButton data-testid="admin-audit-event" :data-event-id="event.event_id" type="button" :disabled="!mounted" color="neutral" variant="outline" icon="i-lucide-info" size="sm" :aria-label="t('admin.audit.viewDetailsFor', { action: actionLabel(event.action) })" @click="showDetails(event, $event)">{{ t('admin.audit.viewDetails') }}</UButton></td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>

      <nav v-if="filterState.offset > 0 || showPagination" :aria-label="t('admin.audit.pagination.label')" class="flex flex-wrap items-center justify-between gap-3 border-t border-[var(--color-border)] p-4">
          <span data-testid="admin-audit-page-number" class="text-sm text-[var(--color-foreground-muted)]">{{ t('admin.audit.pagination.summary', { page: Math.floor(filterState.offset / pageSize) + 1 }) }}</span>
          <div class="flex gap-2">
            <UButton data-testid="admin-audit-previous" type="button" color="neutral" variant="outline" class="min-h-11" :disabled="!mounted || !canGoPrevious || audit.pending.value" @click="goToPreviousPage">{{ t('admin.audit.pagination.previous') }}</UButton>
            <UButton data-testid="admin-audit-next" type="button" color="neutral" variant="outline" class="min-h-11" :disabled="!mounted || !canGoNext || audit.pending.value" @click="goToNextPage">{{ t('admin.audit.pagination.next') }}</UButton>
          </div>
        </nav>
    </section>

    <USlideover
      :open="drawerOpen"
      side="right"
      :title="selectedEvent ? actionLabel(selectedEvent.action) : t('admin.audit.detail.title')"
      :description="t('admin.audit.detail.description')"
      :ui="{ content: 'w-full max-w-xl bg-[var(--color-modal-surface)] admin-event-panel', overlay: 'admin-event-overlay' }"
      @update:open="onDrawerOpenChange"
      @after:leave="onDrawerAfterLeave"
    >
      <template #close>
        <UButton type="button" color="neutral" variant="ghost" icon="i-lucide-x" :aria-label="t('admin.audit.detail.close')" />
      </template>
      <template #body>
        <dl v-if="selectedEvent" data-testid="admin-audit-panel" class="grid grid-cols-1 gap-4 text-sm">
          <div><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.date') }}</dt><dd class="mt-1 text-[var(--color-foreground)]"><time :datetime="selectedEvent.happened_at">{{ formatTimestamp(selectedEvent.happened_at) }}</time></dd></div>
          <div data-testid="admin-audit-field-actor-kind"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.actorKind') }}</dt><dd class="mt-1 text-[var(--color-foreground)]">{{ t(`admin.audit.actorKinds.${selectedEvent.actor_kind}`) }}</dd></div>
          <div data-testid="admin-audit-field-actor"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.actor') }}</dt><dd class="mt-1 break-all text-[var(--color-foreground)]">{{ actorLabel(selectedEvent) }}</dd></div>
          <div data-testid="admin-audit-field-actor-email"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.actorEmail') }}</dt><dd class="mt-1 break-all text-[var(--color-foreground)]">{{ identityEmail(selectedEvent.actor_current_identity) }}</dd></div>
          <div data-testid="admin-audit-field-actor-display-name"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.actorDisplayName') }}</dt><dd class="mt-1 break-words text-[var(--color-foreground)]">{{ displayName(selectedEvent.actor_current_identity) }}</dd></div>
          <div data-testid="admin-audit-field-actor-role"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.actorRole') }}</dt><dd class="mt-1 text-[var(--color-foreground)]">{{ roleLabel(selectedEvent.actor_effective_role_at_event) }}</dd></div>
          <div data-testid="admin-audit-field-target"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.target') }}</dt><dd class="mt-1 break-all text-[var(--color-foreground)]">{{ targetLabel(selectedEvent) }}</dd></div>
          <div data-testid="admin-audit-field-target-email"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.targetEmail') }}</dt><dd class="mt-1 break-all text-[var(--color-foreground)]">{{ identityEmail(selectedEvent.target_current_identity) }}</dd></div>
          <div data-testid="admin-audit-field-target-display-name"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.targetDisplayName') }}</dt><dd class="mt-1 break-words text-[var(--color-foreground)]">{{ displayName(selectedEvent.target_current_identity) }}</dd></div>
          <div><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.action') }}</dt><dd class="mt-1 text-[var(--color-foreground)]">{{ actionLabel(selectedEvent.action) }}</dd></div>
          <div data-testid="admin-audit-field-outcome"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.outcome') }}</dt><dd class="mt-1 text-[var(--color-foreground)]">{{ t(`admin.audit.outcomes.${selectedEvent.outcome}`) }}</dd></div>
          <div data-testid="admin-audit-field-reason"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.reason') }}</dt><dd class="mt-1 text-[var(--color-foreground)]">{{ reasonLabel(selectedEvent.reason) }}</dd></div>
          <div data-testid="admin-audit-field-before-role"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.beforeRole') }}</dt><dd class="mt-1 text-[var(--color-foreground)]">{{ roleLabel(selectedEvent.before_role) }}</dd></div>
          <div data-testid="admin-audit-field-after-role"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.afterRole') }}</dt><dd class="mt-1 text-[var(--color-foreground)]">{{ roleLabel(selectedEvent.after_role) }}</dd></div>
          <div data-testid="admin-audit-field-before-status"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.beforeStatus') }}</dt><dd class="mt-1 text-[var(--color-foreground)]">{{ statusLabel(selectedEvent.before_status) }}</dd></div>
          <div data-testid="admin-audit-field-after-status"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.afterStatus') }}</dt><dd class="mt-1 text-[var(--color-foreground)]">{{ statusLabel(selectedEvent.after_status) }}</dd></div>
          <div><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.eventId') }}</dt><dd class="mt-1 break-all font-mono text-xs text-[var(--color-foreground-muted)]">{{ selectedEvent.event_id }}</dd></div>
          <div><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.targetId') }}</dt><dd class="mt-1 break-all font-mono text-xs text-[var(--color-foreground-muted)]">{{ selectedEvent.target_user_id }}</dd></div>
          <div v-if="selectedEvent.actor_user_id"><dt class="text-[var(--color-foreground-muted)]">{{ t('admin.audit.columns.actorId') }}</dt><dd class="mt-1 break-all font-mono text-xs text-[var(--color-foreground-muted)]">{{ selectedEvent.actor_user_id }}</dd></div>
        </dl>
      </template>
    </USlideover>
  </main>
</template>
