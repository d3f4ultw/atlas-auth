<script setup lang="ts">
definePageMeta({
  middleware: ['admin', 'auth'],
  layout: 'authenticated',
  adminSection: 'audit',
})
</script>

<template>
  <main data-a01-route="audit">
    <h1>A01 audit route</h1>
  </main>
</template>
