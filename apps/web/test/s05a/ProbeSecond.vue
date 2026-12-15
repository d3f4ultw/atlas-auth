<script setup lang="ts">
definePageMeta({ middleware: 'admin', layout: 'authenticated' })
const { context } = useAdminContext()
const { data, ready } = useAdminUsers({ limit: 10 })
await ready
const mounted = ref(false)
onMounted(() => { mounted.value = true })
</script>

<template>
  <main v-if="context" id="admin-probe-second" :data-actor="context.actor_user_id">
    <NuxtLink id="back" to="/admin/probe-first" no-prefetch>Back</NuxtLink>
    <section
      v-if="data"
      id="admitted"
      :data-mounted="mounted"
      :data-id="context.actor_user_id"
      :data-total="data.total"
    >
      {{ data.total }}
    </section>
  </main>
</template>
