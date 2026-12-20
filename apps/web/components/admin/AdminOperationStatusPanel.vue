<script setup lang="ts">
import type { AdminOperationLedgerCursor, AdminOperationLedgerPage } from '~/shared/utils/admin-operation-ledger'
import type { AdminOperationPresentationStatus } from '~/shared/utils/admin-operation-status'

const service = useAdminOperationReconciliation()
const { t } = useI18n()
const app = useNuxtApp()
const { data: session, status: authStatus } = useAuth()
const entries = computed(() => service?.operations.value ?? [])
const pageSize = 16
const page = ref(0)
const pageCount = computed(() => Math.ceil(entries.value.length / pageSize))
const visible = computed(() => entries.value.slice(page.value * pageSize, (page.value + 1) * pageSize))
const history = shallowRef<AdminOperationLedgerPage | null>(null)
const historyStatuses = shallowRef(new Map<string, AdminOperationPresentationStatus>())
const historyBusy = ref(false)
const historyUnavailable = ref(false)
const historyScope = ref(0)
const receiptCheckUnavailable = ref(new Set<string>())
const hasEmailDispatchReceipt = (entry: { status: AdminOperationPresentationStatus }) =>
  entry.status.outcome === 'committed' && 'dispatch_state' in entry.status && entry.status.dispatch_state !== undefined

function historyStatusLabel(id: string) {
  const status = historyStatuses.value.get(id)
  if (!status) return ''
  const outcome = t(`admin.operationStatus.outcomes.${status.outcome}`)
  return status.outcome === 'committed' && status.dispatch_state
    ? `${outcome} ${t(`admin.operationStatus.dispatch.${status.dispatch_state}`)}`
    : outcome
}

watch(() => [app.$admin.generation.value, session.value?.adminSessionContinuity, authStatus.value] as const, () => {
  historyScope.value++
  history.value = null
  historyStatuses.value = new Map()
  receiptCheckUnavailable.value = new Set()
  historyBusy.value = false
  historyUnavailable.value = false
}, { flush: 'sync' })

async function loadHistory(cursor: AdminOperationLedgerCursor | null) {
  if (!service || historyBusy.value) return
  const scope = historyScope.value
  historyBusy.value = true
  historyUnavailable.value = false
  const result = await service.readHistory(cursor)
  if (scope !== historyScope.value) return
  historyBusy.value = false
  if (!result) {
    historyUnavailable.value = true
    return
  }
  history.value = result
  historyStatuses.value = new Map()
}

async function readEarlierStatus(id: string) {
  if (!service || historyBusy.value) return
  const scope = historyScope.value
  historyBusy.value = true
  const result = await service.readStatus(id, 2).catch(() => null)
  if (scope !== historyScope.value) return
  historyBusy.value = false
  historyStatuses.value = new Map(historyStatuses.value).set(id, result ?? { operation_id: id, outcome: 'unavailable' })
}

function openHistory(event: Event) {
  if (event.currentTarget instanceof HTMLDetailsElement && event.currentTarget.open && !history.value) {
    void loadHistory(null)
  }
}

watch(pageCount, (count) => {
  page.value = Math.min(page.value, Math.max(0, count - 1))
})

async function check(id: string, event: MouseEvent, mode: 'read' | 'resolve') {
  const button = event.currentTarget
  if (!(button instanceof HTMLElement)) return
  const row = button.closest('li')
  const restoreFocus = document.activeElement === button
  const scope = historyScope.value
  const receiptCheck = mode === 'read'
    && entries.value.some(entry => entry.operation_id === id && hasEmailDispatchReceipt(entry))
  if (receiptCheck) {
    const next = new Set(receiptCheckUnavailable.value)
    next.delete(id)
    receiptCheckUnavailable.value = next
  }
  try {
    const result = mode === 'read' ? await service?.retryStatus(id) : await service?.resolve(id)
    if (receiptCheck && scope === historyScope.value) {
      const next = new Set(receiptCheckUnavailable.value)
      if (!result || result.outcome === 'unavailable') next.add(id)
      else next.delete(id)
      receiptCheckUnavailable.value = next
    }
  } catch (error) {
    if (!receiptCheck) throw error
    if (scope === historyScope.value) receiptCheckUnavailable.value = new Set(receiptCheckUnavailable.value).add(id)
  }
  await nextTick()
  if (restoreFocus && !button.isConnected && document.activeElement === document.body) row?.focus()
}
</script>

<template>
  <section
    v-if="entries.length"
    aria-labelledby="admin-operation-status-title"
    class="mb-6 rounded-lg border border-default bg-default p-4"
    data-testid="admin-operation-status-panel"
  >
    <h2 id="admin-operation-status-title" class="text-base font-semibold text-highlighted">
      {{ t('admin.operationStatus.title') }}
    </h2>
    <ul class="divide-y divide-default">
      <li
        v-for="entry in visible"
        :key="entry.operation_id"
        class="flex flex-wrap items-center justify-between gap-3 py-3 last:pb-0"
        :data-operation-id="entry.operation_id"
        tabindex="-1"
      >
        <div class="min-w-0">
          <p aria-live="polite" aria-atomic="true" class="text-sm text-highlighted">
            {{ t(`admin.operationStatus.outcomes.${entry.checking ? 'checking' : entry.phase === 'submitting' ? 'submitting' : entry.status.outcome}`) }}
            <span v-if="entry.status.outcome === 'committed' && entry.status.dispatch_state">
              {{ t(`admin.operationStatus.dispatch.${entry.status.dispatch_state}`) }}
            </span>
          </p>
          <code :id="`admin-operation-${entry.operation_id}`" class="break-all text-xs text-muted">
            {{ entry.operation_id }}
          </code>
        </div>
        <div v-if="entry.phase === 'unresolved' || hasEmailDispatchReceipt(entry)" class="flex flex-wrap gap-2">
          <UButton
            v-if="entry.phase === 'unresolved'"
            type="button"
            color="neutral"
            variant="outline"
            size="sm"
            :aria-disabled="entry.checking"
            :aria-describedby="`admin-operation-${entry.operation_id}`"
            @click="!entry.checking && check(entry.operation_id, $event, 'read')"
          >
            {{ t('admin.operationStatus.retry') }}
          </UButton>
          <UButton
            v-if="entry.phase === 'resolved' && hasEmailDispatchReceipt(entry)"
            data-testid="admin-operation-email-dispatch-check"
            type="button"
            color="neutral"
            variant="outline"
            size="sm"
            :aria-disabled="entry.checking"
            :aria-describedby="`admin-operation-${entry.operation_id}`"
            @click="!entry.checking && check(entry.operation_id, $event, 'read')"
          >
            {{ t('admin.operationStatus.checkEmailDispatch') }}
          </UButton>
          <UButton
            v-if="entry.status.outcome === 'pending' && entry.expires_at"
            type="button"
            color="neutral"
            variant="ghost"
            size="sm"
            :aria-disabled="entry.checking"
            :aria-describedby="`admin-operation-${entry.operation_id}`"
            @click="!entry.checking && check(entry.operation_id, $event, 'resolve')"
          >
            {{ t('admin.operationStatus.resolve') }}
          </UButton>
        </div>
        <p
          v-if="receiptCheckUnavailable.has(entry.operation_id)"
          :data-testid="`admin-operation-email-dispatch-unavailable-${entry.operation_id}`"
          role="status"
          class="w-full text-sm text-muted"
        >
          {{ t('admin.operationStatus.outcomes.unavailable') }}
        </p>
      </li>
    </ul>
    <nav v-if="pageCount > 1" :aria-label="t('admin.operationStatus.title')" class="mt-3 flex items-center gap-3">
      <UButton
        type="button"
        color="neutral"
        variant="outline"
        size="sm"
        :disabled="page === 0"
        @click="page--"
      >
        {{ t('admin.operationStatus.previous') }}
      </UButton>
      <span aria-live="polite" class="text-sm text-muted">
        {{ t('admin.operationStatus.page', { current: page + 1, total: pageCount }) }}
      </span>
      <UButton
        type="button"
        color="neutral"
        variant="outline"
        size="sm"
        :disabled="page + 1 === pageCount"
        @click="page++"
      >
        {{ t('admin.operationStatus.next') }}
      </UButton>
    </nav>
  </section>
  <details v-if="authStatus === 'authenticated'" :key="historyScope" class="mb-4 rounded-lg border border-default px-4 py-2" @toggle="openHistory">
    <summary class="cursor-pointer text-sm font-medium text-highlighted">
      {{ t('admin.operationStatus.history') }}
    </summary>
    <p v-if="historyUnavailable" role="status" class="py-2 text-sm text-muted">
      {{ t('admin.operationStatus.outcomes.unavailable') }}
    </p>
    <ul v-if="history?.items.length" class="divide-y divide-default">
      <li v-for="item in history.items" :key="item.operation_id" class="flex flex-wrap items-center justify-between gap-2 py-2">
        <div class="min-w-0">
          <code class="break-all text-xs text-muted">{{ item.operation_id }}</code>
          <p v-if="historyStatuses.has(item.operation_id)" aria-live="polite" class="text-sm">
            {{ historyStatusLabel(item.operation_id) }}
          </p>
        </div>
        <UButton type="button" color="neutral" variant="outline" size="sm" :aria-disabled="historyBusy" @click="readEarlierStatus(item.operation_id)">
          {{ t('admin.operationStatus.retry') }}
        </UButton>
      </li>
    </ul>
    <p v-else-if="history" class="py-2 text-sm text-muted">
      {{ t('admin.operationStatus.historyEmpty') }}
    </p>
    <UButton v-if="history?.next_cursor" type="button" color="neutral" variant="outline" size="sm" :aria-disabled="historyBusy" @click="loadHistory(history.next_cursor)">
      {{ t('admin.operationStatus.next') }}
    </UButton>
    <UButton v-else-if="historyUnavailable" type="button" color="neutral" variant="outline" size="sm" :aria-disabled="historyBusy" @click="loadHistory(null)">
      {{ t('admin.operationStatus.retry') }}
    </UButton>
  </details>
</template>
