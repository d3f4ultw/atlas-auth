<script setup lang="ts">
const appName = useRuntimeConfig().public.appName
</script>

<template>
  <div class="app-shell flex flex-col">
    <header class="border-b border-border bg-surface">
      <div class="mx-auto flex max-w-7xl items-center justify-between px-4 py-3">
        <span class="text-lg font-semibold text-foreground">
          {{ appName }}
        </span>

        <nav class="flex items-center gap-2">
          <NuxtLink to="/login" class="btn-ghost">
            Log in
          </NuxtLink>
          <NuxtLink to="/register" class="btn-ghost">
            Sign up
          </NuxtLink>
        </nav>
      </div>
    </header>

    <main class="mx-auto w-full max-w-7xl flex-1 px-4 py-8">
      <slot />
    </main>

    <footer class="border-t border-border bg-surface">
      <div class="mx-auto max-w-7xl px-4 py-4">
        <p class="text-sm text-muted">
          © {{ appName }} — auth foundation preview
        </p>
      </div>
    </footer>
  </div>
</template>
