<script setup lang="ts">
definePageMeta({ middleware: 'auth', layout: 'authenticated' })

const { profile, ready } = useProfile()
const mounted = ref(false)

await ready
onMounted(() => { mounted.value = true })
</script>

<template>
  <main id="b06-account-probe" :data-mounted="mounted">
    <NuxtLink id="verify-after-switch" to="/b06-account-probe?verify=1" no-prefetch>Verify account on navigation</NuxtLink>
    <output id="profile-name">{{ profile?.display_name }}</output>
  </main>
</template>
