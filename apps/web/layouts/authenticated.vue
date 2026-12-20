<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, watch } from 'vue'
import { useRoute } from '#imports'
import AdminOperationStatusPanel from '~/components/admin/AdminOperationStatusPanel.vue'
import { isConfirmedSessionLoss } from '~/composables/useAuthSessionLoss'
import { getAdminSection } from '~/utils/admin-sections'

const runtimeConfig = useRuntimeConfig()
const route = useRoute()
const router = useRouter()
const { context: adminContext, admittedRoute, revalidationInterrupted } = useNuxtApp().$admin
const isAdministrative = computed(() => [router.currentRoute.value.meta.middleware].flat().includes('admin'))
const isAdminUserDetail = computed(() => route.path.startsWith('/admin/users/'))
const showPage = computed(() => !isAdministrative.value
  || (!!adminContext.value && admittedRoute.value === router.currentRoute.value.path))
const { refresh } = useAuth()
const colorMode = useColorMode()
const { handleSessionLoss } = useAuthSessionLoss()
const { locale, setLocale, t } = useI18n()
const collapsed = ref(false)
const mobileOpen = ref(false)
const mobileMenuButton = ref<{ $el: HTMLElement } | null>(null)
const desktopMenuButton = ref<{ $el: HTMLElement } | null>(null)
const mounted = ref(false)
let desktopNavigation: MediaQueryList | undefined

function closeDrawerOnDesktop(event: MediaQueryListEvent): void {
  if (event.matches && isAdministrative.value) mobileOpen.value = false
}

const sidebarCollapseIcon = computed(() => {
  if (!mounted.value) return 'i-lucide-panel-left-close'

  return collapsed.value
    ? 'i-lucide-panel-left-open'
    : 'i-lucide-panel-left-close'
})

onMounted(() => {
  mounted.value = true
  desktopNavigation = window.matchMedia('(min-width: 75rem)')
  desktopNavigation.addEventListener('change', closeDrawerOnDesktop)
})

const requiresAuth = computed(() => {
  const middleware = route.meta.middleware
  const list = Array.isArray(middleware) ? middleware : [middleware]
  return list.includes('auth')
})

// Establish one authoritative session result before any authenticated data
// loader can reach the BFF. This keeps the initial SSR order deterministic:
// session validation/refresh -> critical authenticated bootstrap.
const authMe = useAuthMe()

if (requiresAuth.value) {
  await authMe.ready

  if (!authMe.error.value && authMe.data.value?.authenticated === false) {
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

// The management page does not render profile-owned data. Its profile state
// is only observed for confirmed session loss, so fetching it must not delay
// the access-validated 2FA document. Keep the same async-data owner/key and
// start it after hydration for this route; all other authenticated routes
// retain the existing blocking profile bootstrap.
const deferProfileBootstrap = route.path === '/profile/authentication/two-factor'
const profileState = useProfile({
  lazy: deferProfileBootstrap,
  server: !deferProfileBootstrap,
})

if (!deferProfileBootstrap) {
  await profileState.ready
}

const preferencesState = usePreferences()
await preferencesState.ready

const { preferences, error: preferencesError } = preferencesState
const { error: profileError } = profileState

type ThemePreference = 'system' | 'light' | 'dark'

function normalizeThemePreference(value: unknown): ThemePreference | null {
  return value === 'system' || value === 'light' || value === 'dark'
    ? value
    : null
}

// Account preference is the authenticated source of truth once preferences
// have loaded. Until then, preserve the SSR/browser color-mode preference
// instead of replacing it with a different default.
const accountTheme = computed(() => normalizeThemePreference(preferences.value?.theme))
// Explicit account themes style the SSR shell before the color-mode cookie is reconciled
const explicitAdminTheme = computed(() => accountTheme.value === 'dark' || accountTheme.value === 'light'
  ? accountTheme.value
  : '')

function applyAccountTheme(theme: ThemePreference | null): void {
  if (theme && colorMode.preference !== theme) {
    colorMode.preference = theme
  }
}

watch(accountTheme, applyAccountTheme, { immediate: true })

if (import.meta.client) {
  onNuxtReady(() => {
    // Color mode can restore its startup cookie after the layout's hydration watcher
    if (isAdministrative.value) applyAccountTheme(accountTheme.value)
  })
}

async function restoreMobileFocus(shouldRestore: boolean): Promise<void> {
  if (!shouldRestore || !import.meta.client) return

  await nextTick()
  if (mobileOpen.value) return
  if (desktopNavigation?.matches) {
    if (isAdministrative.value) desktopMenuButton.value?.$el.focus()
  } else {
    mobileMenuButton.value?.$el.focus()
  }
}

// Preferences are the authenticated user's source of truth. Apply the saved
// locale as soon as they load so protected pages render in that language after
// a refresh, not only after the selector is changed in Settings.
if (isAdministrative.value && preferences.value) {
  const savedLocale = normalizeWebLocale(preferences.value.locale)
  if (locale.value !== savedLocale) await setLocale(savedLocale)
}

watch(preferences, (value) => {
  if (!value) return

  const savedLocale = normalizeWebLocale(value.locale)
  if (locale.value !== savedLocale) {
    void setLocale(savedLocale)
  }
}, { immediate: true })

watch([preferencesError, profileError], (errors) => {
  const error = errors.find(value => isConfirmedSessionLoss(value))
  if (import.meta.client && error) {
    void handleSessionLoss()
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
  '/profile/password': 'Profile',
  '/profile/password/update': 'Profile',
}
const DOCUMENT_TITLES: Record<string, string> = {
  '/dashboard': 'Dashboard',
  '/profile/settings': 'Settings',
  '/profile/sessions': 'Sessions',
  '/profile/password': 'Password',
  '/profile/password/update': 'Update password',
  '/profile/authentication': 'Authentication',
  '/profile/authentication/two-factor': 'Two-Factor Authentication',
  '/settings': 'Settings',
  '/sessions': 'Sessions',
  '/security': 'Authentication',
}
const administrativeTitle = computed(() => {
  if (!isAdministrative.value) return undefined
  const section = getAdminSection(router.currentRoute.value.meta)
  return t(section ? `admin.navigation.${section}` : 'admin.title')
})

useHead(() => ({
  title: administrativeTitle.value ?? DOCUMENT_TITLES[route.path],
  htmlAttrs: isAdministrative.value ? { lang: normalizeWebLocale(locale.value) } : {},
  bodyAttrs: isAdministrative.value ? { 'data-admin-theme': explicitAdminTheme.value } : {},
}))

const pageTitle = computed(() => administrativeTitle.value ?? PAGE_TITLES[route.path] ?? runtimeConfig.public.appName)
const isProfileSectionRoute = computed(() => route.path.startsWith('/profile/'))

const { settingsNavigationItems } = useProfileSettingsNavigation()

let animationFrameId: number | null = null
let alignmentTimeoutId: number | null = null

const getProfileSettingsNavigation = (): HTMLElement | null => {
  if (!import.meta.client) {
    return null
  }

  if (!window.matchMedia('(max-width: 74.999rem)').matches) {
    return null
  }

  return document.querySelector<HTMLElement>(
    '.mobile-profile-settings-menu',
  )
}

const easeOutQuart = (progress: number): number => {
  return 1 - Math.pow(1 - progress, 4)
}

const cancelProfileSettingsAnimation = (): void => {
  if (animationFrameId !== null) {
    window.cancelAnimationFrame(animationFrameId)
    animationFrameId = null
  }
}

const animateProfileSettingsScroll = (
  navigation: HTMLElement,
  targetScrollLeft: number,
): void => {
  cancelProfileSettingsAnimation()

  const startScrollLeft = navigation.scrollLeft
  const distance = targetScrollLeft - startScrollLeft

  if (Math.abs(distance) < 1) {
    return
  }

  const duration = Math.min(
    620,
    Math.max(320, Math.abs(distance) * 1.35),
  )

  const startTime = performance.now()

  const animate = (currentTime: number): void => {
    if (!navigation.isConnected) {
      return
    }

    const progress = Math.min(
      (currentTime - startTime) / duration,
      1,
    )

    const easedProgress = easeOutQuart(progress)

    navigation.scrollLeft =
      startScrollLeft + distance * easedProgress

    if (progress < 1) {
      animationFrameId = window.requestAnimationFrame(animate)
    } else {
      animationFrameId = null
    }
  }

  animationFrameId = window.requestAnimationFrame(animate)
}

const alignActiveProfileSettingsOption = (
  animate = true,
): void => {
  const navigation = getProfileSettingsNavigation()

  if (!navigation) {
    return
  }

  const activeLink = navigation.querySelector<HTMLElement>(
    'a[aria-current="page"], a[data-active]',
  )

  if (!activeLink) {
    return
  }

  const maxScrollLeft = Math.max(
    0,
    navigation.scrollWidth - navigation.clientWidth,
  )

  const desiredScrollLeft =
    activeLink.offsetLeft -
    (navigation.clientWidth - activeLink.offsetWidth) / 2

  const clampedScrollLeft = Math.min(
    maxScrollLeft,
    Math.max(0, desiredScrollLeft),
  )

  if (animate) {
    animateProfileSettingsScroll(
      navigation,
      clampedScrollLeft,
    )
  } else {
    cancelProfileSettingsAnimation()
    navigation.scrollLeft = clampedScrollLeft
  }
}

const scheduleProfileSettingsAlignment = (
  delay = 80,
  animate = true,
): void => {
  if (!import.meta.client) {
    return
  }

  if (alignmentTimeoutId !== null) {
    window.clearTimeout(alignmentTimeoutId)
  }

  alignmentTimeoutId = window.setTimeout(() => {
    alignmentTimeoutId = null

    window.requestAnimationFrame(() => {
      alignActiveProfileSettingsOption(animate)
    })
  }, delay)
}

const handleProfileSettingsResize = (): void => {
  scheduleProfileSettingsAlignment(100, false)
}

onMounted(async () => {
  await nextTick()
  await nextTick()

  scheduleProfileSettingsAlignment(0, false)

  window.addEventListener(
    'resize',
    handleProfileSettingsResize,
    { passive: true },
  )
})

watch(
  () => route.path,
  async () => {
    await nextTick()
    await nextTick()

    scheduleProfileSettingsAlignment(100, true)
  },
)

onBeforeUnmount(() => {
  cancelProfileSettingsAnimation()
  desktopNavigation?.removeEventListener('change', closeDrawerOnDesktop)

  if (alignmentTimeoutId !== null) {
    window.clearTimeout(alignmentTimeoutId)
    alignmentTimeoutId = null
  }

  window.removeEventListener(
    'resize',
    handleProfileSettingsResize,
  )
})

function openMobileSidebar(): void {
  mobileOpen.value = true
}

</script>

<template>
  <UDashboardGroup class="app-dashboard" :class="{ 'is-administrative': isAdministrative }">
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
              class="min-h-11 min-w-11 desktop:hidden"
              :aria-label="isAdministrative ? t('admin.navigation.open') : 'Open navigation menu'"
              :aria-haspopup="isAdministrative ? 'dialog' : undefined"
              :disabled="!mounted"
              @click="openMobileSidebar"
            />
            <UDashboardSidebarCollapse
              ref="desktopMenuButton"
              :icon="sidebarCollapseIcon"
              class="hidden desktop:flex"
              color="neutral"
              variant="ghost"
              :aria-label="isAdministrative ? t('admin.navigation.toggle') : 'Toggle navigation'"
              :aria-expanded="isAdministrative ? !collapsed : undefined"
              :aria-controls="isAdministrative ? 'main' : undefined"
            />
          </template>
        </UDashboardNavbar>

        <div
          v-if="isProfileSectionRoute"
          class="profile-settings-nav border-b border-border max-desktop:border-b-0 desktop:hidden bg-background"
        >
          <div class="px-4 max-desktop:min-w-0 desktop:px-8">
            <UNavigationMenu
              :items="settingsNavigationItems"
              orientation="horizontal"
              highlight
              highlight-color="primary"
              class="w-full overflow-x-auto"
              :ui="{
                root: 'mobile-profile-settings-menu max-desktop:w-full max-desktop:min-w-0 max-desktop:max-w-full max-desktop:flex-1 max-desktop:basis-0 max-desktop:overflow-x-auto max-desktop:overflow-y-hidden max-desktop:overscroll-x-contain max-desktop:touch-pan-x',
                list: 'mobile-profile-settings-list max-desktop:flex max-desktop:w-max max-desktop:min-w-max max-desktop:items-center max-desktop:justify-start max-desktop:gap-0',
                item: 'mobile-profile-settings-item max-desktop:w-[134px] max-desktop:min-w-[134px] max-desktop:max-w-[134px] max-desktop:flex-[0_0_134px] max-desktop:py-0',
                link: 'mobile-profile-settings-link max-desktop:relative max-desktop:flex max-desktop:!h-[42px] max-desktop:!w-[134px] max-desktop:!min-w-[134px] max-desktop:!max-w-[134px] max-desktop:!flex-[0_0_134px] max-desktop:!flex-row max-desktop:!items-center max-desktop:!justify-center max-desktop:!gap-[6px] max-desktop:!px-0 max-desktop:py-0 max-desktop:whitespace-nowrap',
                linkLeadingIcon: 'mobile-profile-settings-icon max-desktop:size-5 max-desktop:flex-[0_0_20px] max-desktop:m-0 max-desktop:shrink-0',
                linkLabel: 'mobile-profile-settings-label max-desktop:!static max-desktop:!flex-[0_0_auto] max-desktop:!w-auto max-desktop:!min-w-0 max-desktop:!max-w-none max-desktop:!overflow-visible max-desktop:!text-clip max-desktop:!whitespace-nowrap',
              }"
              aria-label="Profile settings"
            />
          </div>
        </div>
      </template>

      <template #body>
        <div class="mx-auto w-full max-w-6xl px-4 py-6 desktop:px-8 desktop:py-8">
          <p
            v-if="isAdminUserDetail && revalidationInterrupted"
            data-testid="admin-user-revalidation-retry-notice"
            role="status"
            aria-live="polite"
            class="mb-6 border border-[var(--color-border)] rounded-md px-5 py-3 text-sm text-[var(--color-warning-foreground)]"
          >
            {{ t('admin.users.detail.revalidationRetry') }}
          </p>
          <ClientOnly v-if="isAdministrative && showPage">
            <AdminOperationStatusPanel />
          </ClientOnly>
          <slot v-if="showPage" />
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

html.dark .nav-sidebar {
  position: relative;
  inset: auto;
  z-index: auto;
  isolation: auto;
  color: var(--color-foreground);
  background-color: var(--color-background);
  background-image: none;
  border: 0;
  border-right: 1px solid var(--color-border-subtle);
  border-radius: 0;
  box-shadow: none;
}

.profile-settings-nav {
  min-width: 0;
}

@media (min-width: 75rem) {
  html.light:not(.dark) .app-dashboard :deep(.nav-sidebar) {
    --atlas-light-dashboard-hover: #dce1e7;
    --atlas-light-profile-hover: #d1d7de;
    --atlas-light-nav-selected: #c5cdd6;
    --atlas-light-nav-text: color-mix(in srgb, var(--color-foreground-muted) 68%, var(--color-background) 32%);
    --atlas-light-nav-text-hover: #25282d;
    --atlas-light-nav-icon: color-mix(in srgb, var(--color-foreground-subtle) 66%, var(--color-background) 34%);
    --atlas-light-nav-accent: var(--color-foreground);
    --atlas-light-nav-focus: color-mix(in srgb, var(--color-link-focus) 25%, transparent);
    --atlas-nav-transition: 150ms cubic-bezier(0.22, 1, 0.36, 1);
    --desktop-highlight-width: 154px;
  }

  html.light:not(.dark) .app-dashboard.is-administrative :deep(.nav-sidebar) {
    --atlas-light-dashboard-hover: var(--color-navigation-hover);
    --atlas-light-profile-hover: var(--color-navigation-hover);
    --atlas-light-nav-selected: var(--color-navigation-hover);
    --atlas-light-nav-text: var(--color-foreground-muted);
    --atlas-light-nav-text-hover: var(--color-foreground);
    --atlas-light-nav-icon: var(--color-foreground-subtle);
    --atlas-light-nav-focus: var(--color-focus);
  }

  /* Shared desktop row geometry. */
  html.light:not(.dark)
    .app-dashboard
    :deep(.nav-sidebar a[href="/dashboard"]),
  html.light:not(.dark)
    .app-dashboard
    :deep(.nav-sidebar button[data-slot="link"][aria-expanded]),
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"]
    ) {
    min-height: 42px !important;
    height: 42px !important;
    padding: 10px 12px !important;
    gap: 6px !important;

    font-size: 14px !important;
    font-weight: 500 !important;
    line-height: 20px !important;

    border: 0 !important;
    box-shadow: none !important;

    transition:
      background-color var(--atlas-nav-transition),
      color var(--atlas-nav-transition),
      box-shadow var(--atlas-nav-transition) !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(.nav-sidebar .iconify) {
    width: 20px !important;
    height: 20px !important;

    transition: color var(--atlas-nav-transition) !important;
  }

  /* Dashboard base state. */
  html.light:not(.dark)
    .app-dashboard
    :deep(.nav-sidebar a[href="/dashboard"]) {
    width: 100% !important;

    color: var(--atlas-light-nav-text) !important;
    background: transparent !important;

    border: 0 !important;
    border-radius: 12px !important;
    box-shadow: none !important;
  }

  /* Dashboard does not use the Nuxt UI background pseudo-elements. */
  html.light:not(.dark)
    .app-dashboard
    :deep(.nav-sidebar a[href="/dashboard"]::before),
  html.light:not(.dark)
    .app-dashboard
    :deep(.nav-sidebar a[href="/dashboard"]::after) {
    content: none !important;
    display: none !important;

    background: transparent !important;
    border: 0 !important;
    box-shadow: none !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        a[href="/dashboard"]
        [data-slot="linkLeadingIcon"]
    ) {
    color: var(--atlas-light-nav-icon) !important;
  }

  /* Inactive Dashboard hover. */
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        a[href="/dashboard"]:not([aria-current="page"]):hover
    ) {
    color: var(--atlas-light-nav-text-hover) !important;
    background-color: var(--atlas-light-dashboard-hover) !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        a[href="/dashboard"]:not([aria-current="page"]):hover
        [data-slot="linkLeadingIcon"]
    ) {
    color: var(--atlas-light-nav-text-hover) !important;
  }

  /* Selected Dashboard uses the same visible selected surface as profile links. */
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        a[href="/dashboard"][aria-current="page"]
    ) {
    color: var(--atlas-light-nav-accent) !important;
    background: var(--atlas-light-nav-selected) !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        a[href="/dashboard"][aria-current="page"]
        [data-slot="linkLeadingIcon"]
    ) {
    color: var(--atlas-light-nav-accent) !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        a[href="/dashboard"][aria-current="page"]:hover
    ) {
    color: var(--atlas-light-nav-accent) !important;
    background-color: var(--atlas-light-dashboard-hover) !important;
  }

  /* Profile disclosure button. */
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        button[data-slot="link"][aria-expanded]
    ) {
    position: relative !important;
    isolation: isolate !important;

    width: 100% !important;

    color: var(--atlas-light-nav-text) !important;
    background: transparent !important;

    border: 0 !important;
    border-radius: 12px !important;
    box-shadow: none !important;

    cursor: pointer !important;
  }

  /* Disable the previous partial-height Profile hover pseudo-element. */
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        button[data-slot="link"][aria-expanded]::before
    ),
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        button[data-slot="link"][aria-expanded]::after
    ),
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        button[data-slot="link"][aria-expanded]:hover::before
    ),
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        button[data-slot="link"][aria-expanded]:hover::after
    ) {
    content: none !important;
    display: none !important;
    position: static !important;
    inset: auto !important;

    background: transparent !important;
    border: 0 !important;
    border-radius: 0 !important;
    outline: 0 !important;
    box-shadow: none !important;
  }

  /* Profile disclosure hover. */
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        button[data-slot="link"][aria-expanded]:hover
    ) {
    color: var(--atlas-light-nav-text-hover) !important;
    background-color: var(--atlas-light-profile-hover) !important;

    border: 0 !important;
    border-radius: 12px !important;
    box-shadow: none !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        button[data-slot="link"][aria-expanded]:hover
        .iconify
    ) {
    color: var(--atlas-light-nav-text-hover) !important;
  }

  /* Profile submenu structure. */
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
    ) {
    width: 154px !important;
    min-width: 154px !important;
    max-width: 154px !important;
    gap: 2px !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
    ) {
    width: 100% !important;
    min-width: 0 !important;
    max-width: none !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"]
    ) {
    position: relative !important;
    isolation: isolate !important;

    display: flex !important;
    flex-flow: row nowrap !important;
    align-items: center !important;

    width: 100% !important;
    min-width: 0 !important;
    max-width: none !important;
    box-sizing: border-box !important;

    color: var(--atlas-light-nav-text) !important;
    background: transparent !important;

    border: 0 !important;
    border-radius: 12px !important;
    box-shadow: none !important;
  }

  /* Disable the original Nuxt UI submenu background. */
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"]::before
    ) {
    content: none !important;
    display: none !important;

    background: transparent !important;
    border: 0 !important;
    box-shadow: none !important;
  }

  /* Permanent secondary-state surface. */
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"]::after
    ) {
    content: "" !important;
    display: block !important;
    position: absolute !important;

    inset: 3px auto 3px 0 !important;
    width: var(--desktop-highlight-width) !important;
    height: auto !important;

    z-index: -1 !important;
    pointer-events: none !important;

    background-color: transparent !important;
    border: 0 !important;
    border-radius: 10px !important;
    outline: 0 !important;
    box-shadow: none !important;

    transition:
      background-color var(--atlas-nav-transition),
      box-shadow var(--atlas-nav-transition) !important;
  }

  /* Secondary icon and label geometry. */
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"]
        [data-slot="childLinkIcon"]
    ) {
    display: inline-flex !important;
    flex: 0 0 20px !important;

    width: 20px !important;
    height: 20px !important;

    align-items: center !important;
    justify-content: center !important;

    color: var(--atlas-light-nav-icon) !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"]
        [data-slot="childLinkLabel"]
    ) {
    display: block !important;
    flex: 1 1 auto !important;

    min-width: 0 !important;
    max-width: none !important;

    overflow: visible !important;
    text-overflow: clip !important;
    white-space: nowrap !important;
  }

  /* Inactive Profile submenu hover. */
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"]:not([aria-current="page"]):hover
    ) {
    color: var(--atlas-light-nav-text-hover) !important;
    background: transparent !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"]:not([aria-current="page"]):hover::after
    ) {
    content: "" !important;
    display: block !important;
    background-color: var(--atlas-light-profile-hover) !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"]:not([aria-current="page"]):hover
        [data-slot="childLinkIcon"]
    ) {
    color: var(--atlas-light-nav-text-hover) !important;
  }

  /* Selected Profile submenu option. */
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"][aria-current="page"]
    ) {
    color: var(--atlas-light-nav-accent) !important;
    background: transparent !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"][aria-current="page"]::after
    ) {
    content: "" !important;
    display: block !important;
    background-color: var(--atlas-light-nav-selected) !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"][aria-current="page"]
        [data-slot="childLinkIcon"]
    ) {
    color: var(--atlas-light-nav-accent) !important;
  }

  /* Selected secondary option while hovered. */
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"][aria-current="page"]:hover
    ) {
    color: var(--atlas-light-nav-text-hover) !important;
  }

  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"][aria-current="page"]:hover
        [data-slot="childLinkIcon"]
    ) {
    color: var(--atlas-light-nav-accent) !important;
  }

  /* Visible keyboard focus. */
  html.light:not(.dark)
    .app-dashboard
    :deep(.nav-sidebar a[href="/dashboard"]:focus-visible),
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        button[data-slot="link"][aria-expanded]:focus-visible
    ),
  html.light:not(.dark)
    .app-dashboard
    :deep(
      .nav-sidebar
        .nav-menu:not(.is-collapsed)
        ul
        ul
        > li
        > a[href^="/profile/"]:focus-visible
    ) {
    outline: 3px solid var(--atlas-light-nav-focus) !important;
    outline-offset: 0 !important;
  }
}

/* Mobile-only profile navigation carousel. The route-derived aria-current
   state from UNavigationMenu remains the source of truth for the indicator;
   desktop keeps Nuxt UI's existing navigation styles unchanged. */
@media (max-width: 74.999rem) {
  :global(.profile-settings-nav) {
    --mobile-profile-tab-width: 134px;
  }

  :global(.profile-settings-nav > div) {
    min-width: 0;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu) {
    box-sizing: border-box;

    width: 100%;
    min-width: 0;
    max-width: 100%;

    padding-inline: 0;
    scroll-padding-inline: 0;

    scroll-behavior: auto;
    overflow-x: auto !important;
    overflow-y: hidden !important;
    touch-action: pan-x;
    -webkit-overflow-scrolling: touch;
    scrollbar-width: none;
    -ms-overflow-style: none;
    overscroll-behavior-x: contain;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu::-webkit-scrollbar) {
    display: none;
    width: 0;
    height: 0;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-list) {
    display: flex;
    width: max-content;
    min-width: max-content;
    align-items: center;
    justify-content: flex-start;
    gap: 0;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-item),
  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link) {
    box-sizing: border-box;
    width: var(--mobile-profile-tab-width);
    min-width: var(--mobile-profile-tab-width);
    max-width: var(--mobile-profile-tab-width);
    flex: 0 0 var(--mobile-profile-tab-width);
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link) {
    overflow: visible;
    isolation: isolate;
    white-space: nowrap;
    transition: color 180ms ease, opacity 180ms ease;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link::after) {
    transition: background-color 220ms ease, opacity 220ms ease;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-icon) {
    flex: 0 0 20px;
    width: 20px;
    height: 20px;
    margin: 0;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-label) {
    position: static;
    display: inline-flex;
    flex: 0 0 auto;
    width: auto;
    min-width: 0;
    max-width: none;
    overflow: visible;
    text-overflow: clip;
    white-space: nowrap;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link::before),
  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link::after) {
    content: none !important;
    display: none !important;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link[aria-current='page']::after),
  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link[data-active]::after) {
    content: '' !important;
    display: block !important;
    position: absolute;
    top: auto;
    right: 0;
    bottom: 0;
    left: 0;
    width: auto;
    height: 1px;
    border-radius: 0;
    background: var(--color-profile-active) !important;
    z-index: 1;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link[aria-current='page']),
  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link[data-active]) {
    color: var(--color-profile-active) !important;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link[aria-current='page'] [data-slot='linkLeadingIcon']),
  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link[data-active] [data-slot='linkLeadingIcon']) {
    color: var(--color-profile-active) !important;
  }
}
</style>
