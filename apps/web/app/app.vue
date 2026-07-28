<script setup lang="ts">
const route = useRoute()
const nuxtApp = useNuxtApp()
const runtimeConfig = useRuntimeConfig()
const { isSigningOut, finishSigningOut } = useLogoutTransition()

useHead({
  titleTemplate: (titleChunk: string | undefined) => {
    return titleChunk
      ? `${titleChunk} · ${runtimeConfig.public.appName}`
      : runtimeConfig.public.appName
  },
})

nuxtApp.hooks.hook('page:finish', () => {
  if (route.path === '/login' && isSigningOut.value) {
    // Nuxt emits this after the destination page's suspense/render cycle.
    finishSigningOut()
  }
})
</script>

<template>
  <Teleport to="body">
    <div
      v-if="isSigningOut"
      class="logout-transition"
      role="status"
      aria-live="assertive"
      :aria-label="$t('profile.navigation.signingOut')"
    >
      <div class="logout-transition-content">
        <UIcon name="i-lucide-loader-circle" class="size-6 animate-spin text-foreground-muted" aria-hidden="true" />
        <span>{{ $t('profile.navigation.signingOut') }}</span>
      </div>
    </div>
  </Teleport>

  <NuxtLayout>
    <NuxtPage />
  </NuxtLayout>
</template>

<style scoped>
.logout-transition {
  position: fixed;
  inset: 0;
  z-index: 100;
  display: grid;
  place-items: center;
  background: var(--color-background);
  cursor: wait;
}

.logout-transition-content {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 1rem;
  color: var(--color-foreground);
  font-size: 0.9375rem;
  font-weight: 600;
}
</style>
