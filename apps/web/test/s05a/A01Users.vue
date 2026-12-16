<script setup lang="ts">
definePageMeta({
  middleware: ['admin', 'auth'],
  layout: 'authenticated',
  adminSection: 'users',
})
</script>

<template>
  <main data-a01-route="users">
    <h1>A01 users route</h1>
    <NuxtLink data-test="a01-dashboard-link" to="/dashboard">Authenticated dashboard</NuxtLink>
    <UCard data-test="a01-theme-card" class="bg-elevated">
      <div class="flex flex-wrap items-center gap-3">
        <UButton data-test="a01-primary" color="primary">Primary action</UButton>
        <UButton data-test="a01-disabled-primary" color="primary" disabled>Disabled action</UButton>
        <UButton data-test="a01-neutral-outline" color="neutral" variant="outline">Neutral outline</UButton>
        <UInput data-test="a01-neutral-input" aria-label="Theme test input" />
      </div>
    </UCard>
  </main>
</template>
