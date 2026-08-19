<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, watch } from 'vue'
import { useRoute } from '#imports'
import { isConfirmedSessionLoss } from '~/composables/useAuthSessionLoss'

const runtimeConfig = useRuntimeConfig()
const route = useRoute()
const { refresh } = useAuth()
const { preferences, error: preferencesError } = usePreferences()
const { handleSessionLoss } = useAuthSessionLoss()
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

watch(preferencesError, (error) => {
  if (import.meta.client && isConfirmedSessionLoss(error)) {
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

const requiresAuth = computed(() => {
  const middleware = route.meta.middleware
  const list = Array.isArray(middleware) ? middleware : [middleware]
  return list.includes('auth')
})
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

const { settingsNavigationItems } = useProfileSettingsNavigation()

let animationFrameId: number | null = null
let alignmentTimeoutId: number | null = null

const getProfileSettingsNavigation = (): HTMLElement | null => {
  if (!import.meta.client) {
    return null
  }

  if (!window.matchMedia('(max-width: 63.999rem)').matches) {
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
          class="profile-settings-nav border-b border-border max-lg:border-b-0 bg-background"
        >
          <div class="px-4 max-lg:min-w-0 lg:px-8">
            <UNavigationMenu
              :items="settingsNavigationItems"
              orientation="horizontal"
              highlight
              highlight-color="primary"
              class="w-full overflow-x-auto"
              :ui="{
                root: 'mobile-profile-settings-menu max-lg:w-full max-lg:min-w-0 max-lg:max-w-full max-lg:flex-1 max-lg:basis-0 max-lg:overflow-x-auto max-lg:overflow-y-hidden max-lg:overscroll-x-contain max-lg:touch-pan-x',
                list: 'mobile-profile-settings-list max-lg:flex max-lg:w-max max-lg:min-w-max max-lg:items-center max-lg:justify-start max-lg:gap-0',
                item: 'mobile-profile-settings-item max-lg:w-[134px] max-lg:min-w-[134px] max-lg:max-w-[134px] max-lg:flex-[0_0_134px] max-lg:py-0',
                link: 'mobile-profile-settings-link max-lg:relative max-lg:flex max-lg:!h-[42px] max-lg:!w-[134px] max-lg:!min-w-[134px] max-lg:!max-w-[134px] max-lg:!flex-[0_0_134px] max-lg:!flex-row max-lg:!items-center max-lg:!justify-center max-lg:!gap-[6px] max-lg:!px-0 max-lg:py-0 max-lg:whitespace-nowrap',
                linkLeadingIcon: 'mobile-profile-settings-icon max-lg:size-5 max-lg:flex-[0_0_20px] max-lg:m-0 max-lg:shrink-0',
                linkLabel: 'mobile-profile-settings-label max-lg:!static max-lg:!flex-[0_0_auto] max-lg:!w-auto max-lg:!min-w-0 max-lg:!max-w-none max-lg:!overflow-visible max-lg:!text-clip max-lg:!whitespace-nowrap',
              }"
              aria-label="Profile settings"
            />
          </div>
        </div>
      </template>

      <template #body>
        <div class="mx-auto w-full max-w-6xl px-4 py-6 lg:px-8 lg:py-8">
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

/* Mobile-only profile navigation carousel. The route-derived aria-current
   state from UNavigationMenu remains the source of truth for the indicator;
   desktop keeps Nuxt UI's existing navigation styles unchanged. */
@media (max-width: 63.999rem) {
  :global(.profile-settings-nav) {
    --mobile-profile-tab-width: 134px;
  }

  :global(.profile-settings-nav > div) {
    min-width: 0;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu) {
    width: 100%;
    min-width: 0;
    max-width: 100%;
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
    background: #fb7185 !important;
    z-index: 1;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link[aria-current='page']),
  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link[data-active]) {
    color: #fb7185 !important;
  }

  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link[aria-current='page'] [data-slot='linkLeadingIcon']),
  :global(.profile-settings-nav .mobile-profile-settings-menu .mobile-profile-settings-link[data-active] [data-slot='linkLeadingIcon']) {
    color: #fb7185 !important;
  }
}
</style>
