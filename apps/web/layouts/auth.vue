<script setup lang="ts">
const route = useRoute()

const AUTH_ROUTE_TITLES: Record<string, string> = {
  '/login': 'Sign In',
  '/register': 'Create Account',
  '/forgot-password': 'Reset Password',
}

const AUTH_PATH_PREFIX_TITLES: Record<string, string> = {
  '/email-verification': 'Email Verification',
  '/2fa': 'Two-Factor Challenge',
}

const documentTitle = computed(() => {
  for (const [prefix, title] of Object.entries(AUTH_PATH_PREFIX_TITLES)) {
    if (route.path.startsWith(prefix)) return title
  }
  return AUTH_ROUTE_TITLES[route.path]
})

useHead({
  title: documentTitle,
})
</script>

<template>
  <div class="min-h-dvh bg-background text-foreground">
    <main class="flex min-h-dvh w-full items-center justify-center px-5 py-8 sm:px-8">
      <slot />
    </main>
  </div>
</template>
