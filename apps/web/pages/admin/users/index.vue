<script setup lang="ts">
import { normalizeAdminSearch } from '~/utils/admin-search'
import { adminUsersLocationQuery, parseAdminUsersQuery } from '~/utils/admin-users-query'

definePageMeta({
  middleware: 'admin',
  layout: 'authenticated',
  adminSection: 'users',
  key: route => route.path,
})

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const pageSize = 20
const request = computed(() => parseAdminUsersQuery(route.query))
const searchText = ref(request.value.search)
const invalidSearch = ref(false)
const returnQuery = computed(() => adminUsersLocationQuery(request.value))
const query = computed(() => ({
  limit: pageSize,
  offset: request.value.offset,
  ...(request.value.search ? { search: request.value.search } : {}),
}))
const users = useAdminUsers(query)

if (import.meta.server) await users.ready

const accounts = computed(() => users.data.value?.items ?? [])
const total = computed(() => users.data.value?.total ?? 0)
const hasSearch = computed(() => normalizeAdminSearch(request.value.search).length > 0)
const pageLimit = computed(() => users.data.value?.limit ?? pageSize)
const rangeStart = computed(() => total.value === 0 ? 0 : request.value.offset + 1)
const rangeEnd = computed(() => Math.min(request.value.offset + accounts.value.length, total.value))
const canGoPrevious = computed(() => request.value.offset > 0)
const nextOffset = computed(() => Math.min(request.value.offset + pageLimit.value, 100000))
const canGoNext = computed(() => nextOffset.value > request.value.offset && nextOffset.value < total.value)

watch(() => route.query, (query) => {
  searchText.value = parseAdminUsersQuery(query).search
  invalidSearch.value = false
}, { deep: true })

function navigateToRequest(state: typeof request.value, replace = false) {
  const query = adminUsersLocationQuery(state)
  if (state.search === request.value.search && state.offset === request.value.offset) return
  const location = { path: route.path, query }
  void (replace ? router.replace(location) : router.push(location))
}

watch(users.data, (page) => {
  if (!page || page.offset === 0 || page.items.length > 0) return
  const lastOffset = Math.floor(Math.max(0, page.total - 1) / pageSize) * pageSize
  if (lastOffset < page.offset) navigateToRequest({ ...request.value, offset: lastOffset }, true)
})

function submitSearch() {
  const search = normalizeAdminSearch(searchText.value)
  invalidSearch.value = [...search].length > 254 || search.includes('\0')
  if (invalidSearch.value) return
  searchText.value = search
  navigateToRequest({ search, offset: 0 })
}

function clearSearch() {
  invalidSearch.value = false
  searchText.value = ''
  navigateToRequest({ search: '', offset: 0 })
}

function goToPreviousPage() {
  if (!canGoPrevious.value) return
  navigateToRequest({ ...request.value, offset: Math.max(0, request.value.offset - pageLimit.value) })
}

function goToNextPage() {
  if (!canGoNext.value) return
  navigateToRequest({ ...request.value, offset: nextOffset.value })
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
    data-testid="admin-users-page"
    class="min-w-0 space-y-6 text-[var(--color-foreground)]"
  >
    <header class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
      <div class="min-w-0 space-y-1">
        <h1 class="text-2xl font-semibold tracking-tight text-[var(--color-foreground)]">
          {{ t('admin.users.title') }}
        </h1>
        <p class="max-w-2xl text-sm leading-6 text-[var(--color-foreground-muted)]">
          {{ t('admin.users.description') }}
        </p>
      </div>
      <UButton
        data-testid="admin-users-refresh"
        type="button"
        color="neutral"
        variant="outline"
        icon="i-lucide-refresh-cw"
        :loading="users.pending.value"
        :disabled="users.pending.value"
        :aria-label="t('admin.users.actions.refresh')"
        class="min-h-11 shrink-0"
        @click="users.refresh"
      >
        {{ t('admin.users.actions.refresh') }}
      </UButton>
    </header>

    <form
      role="search"
      class="flex flex-col gap-3 sm:flex-row sm:items-end"
      @submit.prevent="submitSearch"
    >
      <UFormField
        :label="t('admin.users.search.label')"
        :error="invalidSearch ? t('admin.users.search.invalid') : undefined"
        class="w-full sm:max-w-xl"
      >
        <UInput
          v-model="searchText"
          data-testid="admin-users-search"
          type="search"
          autocomplete="off"
          icon="i-lucide-search"
          :ui="{ base: '[&::-webkit-search-cancel-button]:appearance-none' }"
          :placeholder="t('admin.users.search.placeholder')"
          class="w-full"
          @update:model-value="invalidSearch = false"
        />
      </UFormField>
      <div class="flex gap-2">
        <UButton
          type="submit"
          color="primary"
          icon="i-lucide-search"
          class="min-h-11"
        >
          {{ t('admin.users.actions.search') }}
        </UButton>
        <UButton
          v-if="searchText || hasSearch"
          type="button"
          color="neutral"
          variant="outline"
          class="min-h-11"
          @click="clearSearch"
        >
          {{ t('admin.users.actions.clearSearch') }}
        </UButton>
      </div>
    </form>

    <section
      class="overflow-hidden rounded-xl border border-[var(--color-border)] bg-[var(--color-surface)]"
    >
      <h2 class="sr-only">
        {{ t('admin.users.table.caption') }}
      </h2>

      <div
        v-if="users.pending.value"
        data-testid="admin-users-loading"
        class="flex min-h-32 items-center justify-center gap-3 px-4 py-8 text-sm text-[var(--color-foreground-muted)]"
        role="status"
        aria-live="polite"
      >
        <UIcon name="i-lucide-loader-circle" class="size-5 animate-spin motion-reduce:animate-none" aria-hidden="true" />
        <span>{{ t('admin.users.loading') }}</span>
      </div>

      <div
        v-else-if="users.error.value !== null"
        data-testid="admin-users-error"
        class="flex min-h-40 flex-col items-center justify-center gap-3 px-4 py-8 text-center"
        role="alert"
      >
        <UIcon name="i-lucide-circle-alert" class="size-6 text-[var(--color-error-foreground)]" aria-hidden="true" />
        <p class="max-w-xl text-sm text-[var(--color-foreground)]">
          {{ t('admin.users.error') }}
        </p>
        <UButton
          type="button"
          color="neutral"
          variant="outline"
          class="min-h-11"
          @click="users.refresh"
        >
          {{ t('common.retry') }}
        </UButton>
      </div>

      <div
        v-else-if="accounts.length === 0 && hasSearch"
        data-testid="admin-users-no-results"
        class="flex min-h-40 flex-col items-center justify-center gap-2 px-4 py-8 text-center"
        role="status"
        aria-live="polite"
      >
        <UIcon name="i-lucide-search-x" class="size-6 text-[var(--color-foreground-muted)]" aria-hidden="true" />
        <p class="text-sm font-medium text-[var(--color-foreground)]">
          {{ t('admin.users.noResults.title') }}
        </p>
        <p class="max-w-xl text-sm text-[var(--color-foreground-muted)]">
          {{ t('admin.users.noResults.description') }}
        </p>
      </div>

      <div
        v-else-if="accounts.length === 0"
        data-testid="admin-users-empty"
        class="flex min-h-40 flex-col items-center justify-center gap-2 px-4 py-8 text-center"
        role="status"
        aria-live="polite"
      >
        <UIcon name="i-lucide-users-round" class="size-6 text-[var(--color-foreground-muted)]" aria-hidden="true" />
        <p class="text-sm font-medium text-[var(--color-foreground)]">
          {{ t('admin.users.empty.title') }}
        </p>
        <p class="max-w-xl text-sm text-[var(--color-foreground-muted)]">
          {{ t('admin.users.empty.description') }}
        </p>
      </div>

      <template v-else>
        <div
          class="overflow-x-auto overscroll-x-contain focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-[var(--color-focus)]"
          role="region"
          :aria-label="t('admin.users.table.caption')"
          tabindex="0"
        >
          <table data-testid="admin-users-table" class="w-full min-w-[48rem] border-collapse text-left text-sm">
            <caption class="sr-only">
              {{ t('admin.users.table.caption') }}
            </caption>
            <thead class="border-b border-[var(--color-border)] text-xs font-semibold uppercase tracking-wide text-[var(--color-foreground-muted)]">
              <tr>
                <th scope="col" class="px-4 py-3 sm:px-6">{{ t('admin.users.columns.email') }}</th>
                <th scope="col" class="px-4 py-3 sm:px-6">{{ t('admin.users.columns.role') }}</th>
                <th scope="col" class="px-4 py-3 sm:px-6">{{ t('admin.users.columns.status') }}</th>
                <th scope="col" class="px-4 py-3 sm:px-6">{{ t('admin.users.columns.emailVerification') }}</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-[var(--color-border-subtle)]">
              <tr
                v-for="account in accounts"
                :key="account.user_id"
                class="text-[var(--color-foreground)]"
              >
                <td class="w-2/5 break-all px-4 py-4 font-medium sm:px-6">
                  <NuxtLink
                    :to="{ path: '/admin/users/' + account.user_id, query: returnQuery }"
                    class="rounded-sm underline underline-offset-4 hover:text-[var(--color-foreground-muted)]"
                  >
                    {{ account.email }}
                  </NuxtLink>
                </td>
                <td class="px-4 py-4">{{ roleLabel(account.assigned_role) }}</td>
                <td class="px-4 py-4">{{ statusLabel(account.status) }}</td>
                <td class="px-4 py-4">
                  <span class="inline-flex items-center gap-2">
                    <UIcon
                      :name="account.email_verified ? 'i-lucide-circle-check' : 'i-lucide-circle-minus'"
                      :class="account.email_verified ? 'text-[var(--color-success-foreground)]' : 'text-[var(--color-foreground-muted)]'"
                      aria-hidden="true"
                    />
                    {{ t(account.email_verified ? 'admin.users.verification.verified' : 'admin.users.verification.unverified') }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <footer class="flex flex-col gap-3 border-t border-[var(--color-border)] px-4 py-3 sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <p data-testid="admin-users-pagination" class="text-sm text-[var(--color-foreground-muted)]" aria-live="polite">
            {{ t('admin.users.pagination.summary', { start: rangeStart, end: rangeEnd, total }) }}
          </p>
          <nav :aria-label="t('admin.users.pagination.label')" class="flex items-center gap-2">
            <UButton
              data-testid="admin-users-previous"
              type="button"
              color="neutral"
              variant="outline"
              icon="i-lucide-chevron-left"
              class="min-h-11"
              :disabled="!canGoPrevious || users.pending.value"
              @click="goToPreviousPage"
            >
              {{ t('admin.users.pagination.previous') }}
            </UButton>
            <UButton
              data-testid="admin-users-next"
              type="button"
              color="neutral"
              variant="outline"
              trailing-icon="i-lucide-chevron-right"
              class="min-h-11"
              :disabled="!canGoNext || users.pending.value"
              @click="goToNextPage"
            >
              {{ t('admin.users.pagination.next') }}
            </UButton>
          </nav>
        </footer>
      </template>
    </section>
  </main>
</template>
