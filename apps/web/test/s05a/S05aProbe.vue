<script setup lang="ts">
definePageMeta({ middleware: 'admin', layout: 'authenticated' })
const route = useRoute()
const { context } = useAdminContext()
const query = computed(() => ({
  limit: 10,
  ...(typeof route.query.search === 'string' ? { search: route.query.search } : {}),
}))
const { data, ready, pending, error } = useAdminUsers(query)
await ready
const mounted = ref(false)
onMounted(() => { mounted.value = true })
</script>

<template>
  <main v-if="context" id="admin-probe" :data-actor="context.actor_user_id">
    <NuxtLink id="slow-search" :to="{ path: route.path, query: { search: '__s05a_slow__' } }" no-prefetch>Slow search</NuxtLink>
    <NuxtLink id="empty-search" :to="{ path: route.path, query: { search: '__s05a_no_match__' } }" no-prefetch>Search empty result</NuxtLink>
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
