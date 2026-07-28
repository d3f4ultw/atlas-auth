<script setup lang="ts">
definePageMeta({
  layout: 'authenticated',
  middleware: 'auth',
})

// Internal redirect to the canonical profile/authentication page.
// Preserves the same layout + auth middleware as the original page so
// unauthenticated visitors are bounced to /login before this fires.
await navigateTo('/profile/authentication', { redirectCode: 302 })
</script>

<template>
  <div />
</template>
