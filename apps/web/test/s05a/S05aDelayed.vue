<script setup lang="ts">
definePageMeta({ middleware: 'admin', layout: 'authenticated' })
const { context } = useAdminContext()
await new Promise(resolve => setTimeout(resolve, 2_250))
const { data, ready } = useAdminUsers({ limit: 10 })
await ready
const mounted = ref(false)
onMounted(() => { mounted.value = true })
</script>

<template>
  <main v-if="context" id="admin-probe-delayed" :data-actor="context.actor_user_id">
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
