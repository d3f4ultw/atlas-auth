<script setup lang="ts">
import { appendResponseHeader } from 'h3'
import { nextTick } from 'vue'

interface MeResponse {
  user?: unknown
  authenticated?: boolean
}

const runtimeConfig = useRuntimeConfig()
const route = useRoute()
const { refresh } = useAuth()
const event = useRequestEvent()
const { preferences } = usePreferences()
const { locale, setLocale } = useI18n()
const collapsed = ref(false)
const mobileOpen = ref(false)
const mobileMenuButton = ref<{ $el: HTMLElement } | null>(null)
const mounted = ref(false)

const sidebarCollapseIcon = computed(() => {
  if (!mounted.value) return 'i-lucide-panel-left-close'

  return collapsed.value
    ? 'i-lucide-panel-left-open'
    : 'i-lucide-panel-left-close'
})

onMounted(() => {
  mounted.value = true
})

async function restoreMobileFocus(shouldRestore: boolean): Promise<void> {
  if (!shouldRestore || !import.meta.client) return
  if (window.matchMedia('(min-width: 1024px)').matches) return

  await nextTick()
  if (!mobileOpen.value && mobileMenuButton.value) {
    mobileMenuButton.value?.$el.focus()
  }
}

// Preferences are the authenticated user's source of truth. Apply the saved
// locale as soon as they load so protected pages render in that language after
// a refresh, not only after the selector is changed in Settings.
watch(preferences, (value) => {
  if (!value) return

  const savedLocale = normalizeWebLocale(value.locale)
  if (locale.value !== savedLocale) {
    void setLocale(savedLocale)
  }
}, { immediate: true })

// Stable page title for the top navbar — purely a visual label keyed off
// the current route path. Falls back to the app name when none matches.
const PAGE_TITLES: Record<string, string> = {
  '/dashboard': 'Dashboard',
  '/profile/sessions': 'Profile',
  '/profile/settings': 'Profile',
  '/profile/authentication': 'Profile',
  '/profile/authentication/two-factor': 'Security',
}
const DOCUMENT_TITLES: Record<string, string> = {
  '/dashboard': 'Dashboard',
  '/profile/settings': 'Settings',
  '/profile/sessions': 'Sessions',
  '/profile/password': 'Password',
  '/profile/authentication': 'Authentication',
  '/profile/authentication/two-factor': 'Two-Factor Authentication',
  '/settings': 'Settings',
  '/sessions': 'Sessions',
  '/security': 'Authentication',
}
const documentTitle = computed(() => DOCUMENT_TITLES[route.path])

useHead({
  title: documentTitle,
})

const pageTitle = computed(() => PAGE_TITLES[route.path] ?? runtimeConfig.public.appName)
const isProfileSectionRoute = computed(() => route.path.startsWith('/profile/'))
const { settingsNavigationItems } = useProfileSettingsNavigation()

function openMobileSidebar(): void {
  mobileOpen.value = true
}

const requiresAuth = computed(() => {
  const middleware = route.meta.middleware
  const list = Array.isArray(middleware) ? middleware : [middleware]
  return list.includes('auth')
})

if (requiresAuth.value) {
  const setCookies: string[] = []
  const { data, error } = await useFetch<MeResponse>('/api/bff/auth/me', {
    key: `auth-verify-${route.fullPath}`,
    onResponse({ response }) {
      setCookies.push(...(response.headers.getSetCookie?.() ?? []))
    },
  })

  if (event) {
    for (const cookie of setCookies) {
      appendResponseHeader(event, 'set-cookie', cookie)
    }
  }

  if (!error.value && data.value?.authenticated === false) {
    if (import.meta.client) {
      try {
        await refresh()
      }
      catch {
        // ignore
      }
    }

    await navigateTo('/login')
  }
}
</script>

<template>
  <UDashboardGroup class="app-dashboard">
    <NavSidebar
      v-model:collapsed="collapsed"
      v-model:open="mobileOpen"
      @mobile-after-leave="restoreMobileFocus"
    />

    <UDashboardPanel class="app-panel">
      <template #header>
        <UDashboardNavbar
          :title="pageTitle"
          :ui="{ root: 'border-b border-border bg-background' }"
        >
          <template #toggle>
            <UButton
              v-if="!mobileOpen"
              ref="mobileMenuButton"
              icon="i-lucide-menu"
              color="neutral"
              variant="ghost"
              square
              class="min-h-11 min-w-11 lg:hidden"
              aria-label="Open navigation menu"
              @click="openMobileSidebar"
            />
            <UDashboardSidebarCollapse
              :icon="sidebarCollapseIcon"
              class="hidden lg:flex"
              color="neutral"
              variant="ghost"
              aria-label="Toggle navigation"
            />
          </template>
        </UDashboardNavbar>

        <div
          v-if="isProfileSectionRoute"
          class="profile-settings-nav border-b border-border bg-background"
        >
          <div class="px-4 lg:px-8">
            <UNavigationMenu
              :items="settingsNavigationItems"
              orientation="horizontal"
              highlight
              highlight-color="primary"
              class="w-full overflow-x-auto"
              aria-label="Profile settings"
            />
          </div>
        </div>
      </template>

      <template #body>
        <div class="mx-auto max-w-6xl px-4 py-6 lg:px-8 lg:py-8">
          <slot />
        </div>
      </template>
    </UDashboardPanel>
  </UDashboardGroup>
</template>

<style scoped>
.app-dashboard,
.app-panel {
  min-width: 0;
  background-color: var(--color-background);
}

.profile-settings-nav {
  min-width: 0;
}
</style>
