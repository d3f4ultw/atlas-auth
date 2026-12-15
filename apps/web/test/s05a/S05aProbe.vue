<script setup lang="ts">
definePageMeta({ middleware: 'admin', layout: 'authenticated' })
const route = useRoute()
const { context } = useAdminContext()
const probeSearch = ref<string>()
const settledSearch = ref<string>()
const search = computed(() => probeSearch.value ?? (typeof route.query.search === 'string' ? route.query.search : undefined))
const query = computed(() => ({
  limit: 10,
  ...(search.value === undefined ? {} : { search: search.value }),
}))
const { data, ready, pending, error, refresh } = useAdminUsers(query)
await ready
async function searchAndObserveSettlement(value: string) {
  probeSearch.value = value
  await refresh()
  settledSearch.value = value
}
const mounted = ref(false)
onMounted(() => { mounted.value = true })
</script>

<template>
  <main v-if="context" id="admin-probe" :data-actor="context.actor_user_id" :data-settled-search="settledSearch">
    <button id="slow-search" type="button" @click="searchAndObserveSettlement('__s05a_slow__')">Slow search</button>
    <button id="empty-search" type="button" @click="searchAndObserveSettlement('__s05a_no_match__')">Search empty result</button>
    <button id="feff-search" type="button" @click="searchAndObserveSettlement('\uFEFF')">Search literal Unicode</button>
    <NuxtLink id="next" to="/admin/probe-second" no-prefetch>Next page</NuxtLink>
    <section
      v-if="data"
      id="admitted"
      :data-mounted="mounted"
      :data-id="context.actor_user_id"
      :data-total="data.total"
      :data-pending="pending"
      :data-error="error"
    >
      {{ data.total }}
    </section>
  </main>
</template>
