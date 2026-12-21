<script setup lang="ts">
import type { NavigationMenuItem } from '@nuxt/ui'
import { onMounted } from 'vue'
import { clearAuthMe } from '~/composables/useAuthMe'
import { clearTwoFactorStatus } from '~/composables/useSecurity'
import { clearPreferences } from '~/composables/usePreferences'
import { clearProfile } from '~/composables/useProfile'
import { resolveAppLogo } from '~/utils/app-logo'
import type { AdminContext } from '~/utils/admin-read'
import { getAdminNavigation } from '~/utils/admin-sections'

const runtimeConfig = useRuntimeConfig()
const appLogo = resolveAppLogo(runtimeConfig.public.appLogo)
const route = useRoute()
const router = useRouter()
const { t } = useI18n()
const { context: adminContext, admittedRoute, read: readAdmin } = useNuxtApp().$admin

const emit = defineEmits<{
  (event: 'mobile-after-leave', restoreFocus: boolean): void
}>()

const { data: meData, pending: mePending } = useAuthMe()
const { data: session, status: authStatus, signOut } = useAuth()
const lastConfirmedHasPassword = useState<boolean | null>('profile-navigation-has-password', () => null)

watch(() => meData.value?.user?.has_password, (value) => {
  if (typeof value === 'boolean') {
    lastConfirmedHasPassword.value = value
  }
}, { immediate: true })

const hasPassword = computed<boolean | null>(() => {
  if (mePending.value) return lastConfirmedHasPassword.value

  const value = meData.value?.user?.has_password
  return typeof value === 'boolean' ? value : null
})

const collapsed = defineModel<boolean>('collapsed', { default: false })
const open = defineModel<boolean>('open', { default: false })
let restoreFocusAfterClose = true

function onMobileDrawerAfterLeave(): void {
  const restoreFocus = restoreFocusAfterClose
  restoreFocusAfterClose = true
  emit('mobile-after-leave', restoreFocus)
}

const mobileMenu = computed(() => ({
  title: t('dashboardSidebar.title'),
  description: t('dashboardSidebar.description'),
  'onAfter:leave': onMobileDrawerAfterLeave,
}))
const isAdministrative = computed(() => [router.currentRoute.value.meta.middleware].flat().includes('admin'))
const isSidebarReady = ref(false)
const isLoggingOut = ref(false)
const ordinaryActor = computed(() => {
  const actor = meData.value?.user?.id
  if (!isSidebarReady.value || isAdministrative.value || isLoggingOut.value
    || authStatus.value !== 'authenticated' || actor !== session.value?.user?.id) return
  return actor
})
const ordinaryNavigationContext = shallowRef<AdminContext | null>(null)
let ordinaryContextController: AbortController | undefined
const mobileToggle = computed(() => isAdministrative.value
  ? { color: 'neutral' as const, 'aria-label': t('admin.navigation.close') }
  : true)

function closeMobileDrawer(): void {
  if (!import.meta.client || window.matchMedia('(min-width: 75rem)').matches) return

  open.value = false
}

const navigationContext = computed(() => {
  if (isAdministrative.value) {
    return admittedRoute.value === router.currentRoute.value.path ? adminContext.value : null
  }
  const context = ordinaryNavigationContext.value
  return context?.actor_user_id === ordinaryActor.value ? context : null
})

function getLinks(state: 'collapsed' | 'expanded') {
  const context = navigationContext.value
  const administrativeLinks = context ? getAdminNavigation(router.getRoutes(), context) : []

  const links = [
    {
      label: t('profile.navigation.dashboard'),
      to: '/dashboard',
      icon: 'i-lucide-layout-dashboard',
      exact: true,
      onSelect: closeMobileDrawer,
    },
    {
      label: t('profile.navigation.profile'),
      icon: 'i-lucide-user-round',
      ...(state === 'collapsed'
        ? {
            to: '/profile/settings',
            active: route.path.startsWith('/profile'),
            onSelect: closeMobileDrawer,
          }
        : {
            type: 'trigger' as const,
          }),
      defaultOpen: route.path.startsWith('/profile'),
      children: state === 'expanded'
        ? [
            {
              label: t('profile.navigation.settings'),
              to: '/profile/settings',
              icon: 'i-lucide-settings',
              exact: true,
              onSelect: closeMobileDrawer,
            },
            {
              label: t('profile.navigation.authentication'),
              to: '/profile/authentication',
              icon: 'i-lucide-shield-user',
              active: route.path === '/profile/authentication' || route.path === '/profile/authentication/two-factor',
              exact: true,
              onSelect: closeMobileDrawer,
            },
            {
              label: t('profile.navigation.sessions'),
              to: '/profile/sessions',
              icon: 'i-lucide-monitor-smartphone',
              exact: true,
              onSelect: closeMobileDrawer,
            },
            ...(hasPassword.value === true
              ? [{
                  label: t('profile.navigation.password'),
                  to: '/profile/password',
                  icon: 'i-lucide-key-round',
                  active: route.path === '/profile/password' || route.path.startsWith('/profile/password/'),
                  exact: true,
                  onSelect: closeMobileDrawer,
                }]
              : []),
          ]
        : [],
    },
    ...administrativeLinks.map(({ section, to, icon }) => ({
      label: t(`admin.navigation.${section}`),
      to,
      icon,
      exact: true,
      onSelect: closeMobileDrawer,
    })),
  ] satisfies NavigationMenuItem[]

  // Nuxt UI hides link labels in the collapsed rail
  return state === 'collapsed' && (isAdministrative.value || administrativeLinks.length > 0)
    ? links.map(item => ({ ...item, 'aria-label': item.label }))
    : links
}

// ─── Logout ─────────────────────────────────────────────
// Logout is a single transaction with one navigation owner:
//   1. BFF revoke (`useWebAuth().logout()`) terminates the upstream
//      AuthServer refresh token. Pre-mapped BFF errors abort before
//      any client-side cleanup so the user keeps the dashboard state.
//   2. `useAuth().signOut({ redirect: false })` asks Sidebase to
//      terminate the Auth.js session and clear the cookie. The
//      wrapper internally calls `getSession()` (no double-fetch from
//      here) and does NOT navigate, so the sidebar owns the redirect.
//   3. Local profile / current-user cache and the shared
//      `profile-navigation-has-password` state are invalidated so the
//      next mount of any authenticated view re-fetches fresh data.
//   4. `navigateTo('/login', { replace: true })` replaces the current
//      route in history so the user does not return to the dashboard
//      via the browser back button.
//
// `isLoggingOut` guards against duplicate clicks and surfaces a
// blocking completion state. `startSigningOut()` / `finishSigningOut()`
// continue to coordinate the overlay managed by `app.vue`. If Auth.js
// `signOut` throws after BFF success, local profile state is still
// cleared and the single replace-navigation fallback runs while the
// existing translated `logoutFailed` signal is retained — the user is
// never left on an authenticated dashboard.
const { logout } = useWebAuth()
const { startSigningOut, finishSigningOut } = useLogoutTransition()
const logoutError = ref<string | null>(null)

onMounted(() => {
  isSidebarReady.value = true
  window.addEventListener('focus', refreshOrdinaryNavigationContext)
  document.addEventListener('visibilitychange', refreshOrdinaryNavigationContext)
})

onBeforeUnmount(() => {
  window.removeEventListener('focus', refreshOrdinaryNavigationContext)
  document.removeEventListener('visibilitychange', refreshOrdinaryNavigationContext)
  invalidateOrdinaryNavigationContext()
})

function invalidateOrdinaryNavigationContext(): void {
  ordinaryContextController?.abort()
  ordinaryContextController = undefined
  ordinaryNavigationContext.value = null
}

function refreshOrdinaryNavigationContext(): void {
  const actor = ordinaryActor.value
  if (!actor) {
    invalidateOrdinaryNavigationContext()
    return
  }
  if (document.visibilityState !== 'visible') {
    invalidateOrdinaryNavigationContext()
    return
  }
  if (ordinaryContextController) return

  const controller = new AbortController()
  ordinaryContextController = controller
  void readAdmin('context', '', {}, controller.signal).then((context) => {
    if (controller.signal.aborted || ordinaryActor.value !== actor) return
    ordinaryNavigationContext.value = context.actor_user_id === actor
      && context.capabilities.includes('access_administrative_panel') ? context : null
  }).catch(() => {
    if (!controller.signal.aborted && ordinaryActor.value === actor) ordinaryNavigationContext.value = null
  }).finally(() => {
    if (ordinaryContextController === controller) ordinaryContextController = undefined
  })
}

// Discover menu capabilities after hydration, independently of route admission
watch([ordinaryActor, () => session.value?.adminSessionContinuity], () => {
  invalidateOrdinaryNavigationContext()
  refreshOrdinaryNavigationContext()
})

async function onLogout() {
  if (isLoggingOut.value) return

  if (open.value) {
    restoreFocusAfterClose = false
  }
  open.value = false
  logoutError.value = null
  isLoggingOut.value = true
  startSigningOut()
  let isNavigatingToLogin = false

  try {
    // BFF revoke first. Pre-mapped BFF errors propagate and abort before
    // any client-side cleanup so the user keeps their existing dashboard
    // state instead of seeing a misleading "logged out" screen.
    try {
      await logout()
    } catch (err) {
      logoutError.value = t('profile.navigation.logoutFailed')
      console.error('logout: BFF logout failed', err)
      return
    }

    // Auth.js session + cookie termination via Sidebase. With
    // `redirect: false` the wrapper refreshes the local session via
    // `getSession()` and does not navigate; the sidebar owns the
    // redirect so it can guarantee exactly one replace-navigation.
    let signOutFailed = false
    try {
      await signOut({ redirect: false })
    } catch (err) {
      // Auth.js cleanup failed after BFF success: do not leave the user
      // on an authenticated dashboard. Record the failure and fall
      // through to the common cleanup+navigate tail below, which still
      // runs exactly once and still converts any thrown navigation into
      // the existing translated failure signal.
      logoutError.value = t('profile.navigation.logoutFailed')
      console.error('logout: Auth.js signOut failed after BFF success', err)
      signOutFailed = true
    }

    // Common tail: cache-only invalidation + shared-state reset +
    // replace-navigation. Used by both the happy path and the
    // signOut-failure fallback above. Any unexpected error from
    // `clearProfile()`, the `useState` reset, or `navigateTo()` is
    // converted to the existing translated `logoutFailed` signal and
    // `isNavigatingToLogin` is reset so the outer `finally` runs
    // `finishSigningOut()` — the transition overlay must not be
    // stranded. No second `navigateTo` is attempted: a retry could
    // race with the just-completed cleanup and would not give the
    // user any new information.
    try {
      clearAuthMe()
      clearTwoFactorStatus()
      clearPreferences()
      clearProfile()
      useState<boolean | null>('profile-navigation-has-password').value = null
      isNavigatingToLogin = true
      await navigateTo('/login', { replace: true })
    } catch (err) {
      logoutError.value = t('profile.navigation.logoutFailed')
      console.error(
        signOutFailed
          ? 'logout: cleanup or navigation failed after Auth.js signOut failure'
          : 'logout: cleanup or navigation failed',
        err,
      )
      isNavigatingToLogin = false
    }
  }
  finally {
    if (!isNavigatingToLogin) {
      finishSigningOut()
    }
    isLoggingOut.value = false
  }
}
</script>

<template>
  <UDashboardSidebar
    id="main"
    v-model:collapsed="collapsed"
    v-model:open="open"
    :menu="mobileMenu"
    :toggle="mobileToggle"
    collapsible
    :collapsed-size="4.5"
    :default-size="14"
    :min-size="12"
    :max-size="16"
    :ui="{
      root: 'max-desktop:!hidden desktop:!flex',
      overlay: 'mobile-nav-overlay bg-background max-desktop:!block desktop:!hidden',
      content: [
        'mobile-nav-drawer w-[calc(100vw-6rem)] max-w-64',
        'max-desktop:!block desktop:!hidden',
        '!bg-[var(--color-navigation-surface)] !ring-0 !shadow-none !border-e !border-e-[var(--color-navigation-border)]',
        '[&>div]:!bg-[var(--color-navigation-surface)]',
        '[&>[data-slot=header]]:!bg-[var(--color-navigation-surface)] [&>[data-slot=header]]:!border-b [&>[data-slot=header]]:!border-b-[var(--color-navigation-border)]',
        '[&>[data-slot=body]]:!bg-[var(--color-navigation-surface)]',
        '[&>[data-slot=footer]]:!bg-[var(--color-navigation-surface)] [&>[data-slot=footer]]:!border-t [&>[data-slot=footer]]:!border-t-[var(--color-navigation-border)]',
        '[&_.nav-menu_ul_ul]:!border-s-[var(--color-navigation-border)]',
        '[&_.border-default]:!border-[var(--color-navigation-border)] [&_.divide-default>*]:!border-[var(--color-navigation-border)]',
      ].join(' '),
      toggle: 'mobile-nav-close',
    }"
    class="nav-sidebar bg-background"
  >
    <!-- ─── Brand header (static, non-interactive) ──────── -->
    <template #header="{ collapsed: sidebarCollapsed }">
      <div
        class="nav-brand"
        :class="{ 'is-collapsed': sidebarCollapsed }"
        role="img"
        :aria-label="runtimeConfig.public.appName"
      >
        <span
          class="nav-brand-mark"
        >
          <NuxtImg v-if="appLogo" :src="appLogo" alt="" class="nav-brand-logo" aria-hidden="true" />
        </span>
        <span v-if="!sidebarCollapsed" class="nav-brand-text">
          <span class="nav-brand-name">{{ runtimeConfig.public.appName }}</span>
          <span v-if="runtimeConfig.public.appTagline" class="nav-brand-tag">{{ runtimeConfig.public.appTagline }}</span>
        </span>
      </div>
    </template>

    <!-- ─── Navigation ─────────────────────────────────── -->
    <template #default="{ collapsed: sidebarCollapsed }">
      <div class="nav-menu" :class="{ 'is-collapsed': sidebarCollapsed }">
        <UNavigationMenu
          :key="sidebarCollapsed ? 'collapsed' : 'expanded'"
          :collapsed="sidebarCollapsed"
          orientation="vertical"
          :items="getLinks(sidebarCollapsed ? 'collapsed' : 'expanded')"
          highlight-color="primary"
          :ui="{
            childList: 'w-fit min-w-max max-w-none',
            childItem: 'w-fit min-w-max max-w-none',
            childLink: '!w-fit !min-w-max !max-w-none !shrink-0 !px-4',
            childLinkLabel: 'w-max min-w-max !max-w-none !overflow-visible !text-clip !shrink-0 whitespace-nowrap',
          }"
          :aria-label="$t('dashboardSidebar.title')"
        />
      </div>
    </template>

    <!-- ─── Footer (logout only — no profile/user card) ─ -->
    <template #footer="{ collapsed: sidebarCollapsed }">
      <div
        class="nav-footer"
        :class="{ 'is-collapsed': sidebarCollapsed }"
      >
        <p v-if="logoutError && !sidebarCollapsed" class="nav-logout-error" role="alert">
          {{ logoutError }}
        </p>
        <UButton
          type="button"
          color="neutral"
          variant="ghost"
          icon="i-lucide-log-out"
          :label="sidebarCollapsed ? undefined : (isLoggingOut ? $t('profile.navigation.signingOut') : $t('profile.navigation.logout'))"
          :square="sidebarCollapsed"
          :aria-label="$t('profile.navigation.logout')"
          :loading="isLoggingOut"
          :disabled="!isSidebarReady || isLoggingOut"
          block
          class="nav-footer-button"
          :class="{ 'is-expanded': !sidebarCollapsed }"
          @click="onLogout"
        />
      </div>
    </template>
  </UDashboardSidebar>
</template>

<style scoped>
/* Surface-level tone + hairline border that doesn't fight Nuxt UI's own. */
:global(.nav-sidebar) {
  border-right: 1px solid var(--color-border-subtle);
  background-color: var(--color-background);
}

:global(.nav-sidebar[data-collapsed='false']) {
  --width: 15.5rem !important;
  width: 15.5rem !important;
  min-width: 15.5rem !important;
  max-width: 15.5rem !important;
}

/* Collapsed rail width anchor: override the percentage-based inline
   width so the rail stays fixed regardless of viewport. */
:global(.nav-sidebar[data-collapsed='true']) {
  --width: 4.5rem !important;
  width: 4.5rem !important;
  min-width: 4.5rem !important;
  max-width: 4.5rem !important;
}

/* Remove the body's horizontal padding in collapsed mode so the rail
   can actually fit a centered 40px icon button. */
:global(.nav-sidebar[data-collapsed='true'] [data-slot="body"]) {
  padding-inline: 0;
}

/* Keep the close action equivalent to the 44px mobile navigation trigger. */
:global(.mobile-nav-close) {
  flex-shrink: 0;
  min-width: 2.75rem;
  min-height: 2.75rem;
  justify-content: center;
}

/* Preserve a 64px usable header row while adding safe-area space only to
   the portaled mobile drawer. */
:global(.mobile-nav-drawer > [data-slot='header']) {
  box-sizing: border-box;
  height: calc(var(--ui-header-height) + env(safe-area-inset-top, 0px));
  padding-top: env(safe-area-inset-top, 0px);
  padding-inline-start: max(1rem, env(safe-area-inset-left, 0px));
}
:global(.mobile-nav-drawer > [data-slot='body']) {
  padding-inline-start: max(1rem, env(safe-area-inset-left, 0px));
}
:global(.mobile-nav-drawer > [data-slot='footer']) {
  padding-inline-start: max(1rem, env(safe-area-inset-left, 0px));
  padding-bottom: max(0.5rem, env(safe-area-inset-bottom, 0px));
}

@media (min-width: 40rem) and (max-width: 74.999rem) {
  :global(.mobile-nav-drawer > [data-slot='header']),
  :global(.mobile-nav-drawer > [data-slot='body']),
  :global(.mobile-nav-drawer > [data-slot='footer']) {
    padding-inline-start: max(1.5rem, env(safe-area-inset-left, 0px));
  }
}

/* ─── Brand header ───────────────────────────────── */
.nav-brand {
  display: flex;
  align-items: center;
  gap: 0.75rem;
  padding: 1.125rem 1rem;
  color: var(--color-foreground);
}

/* Mobile header geometry: remove the brand's vertical padding so its 36px
   mark fits inside the usable 64px row, and let long branding truncate
   before it can crowd the close action. */
:global(.mobile-nav-drawer .nav-brand) {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  padding: 0 0 0 0.5rem;
}
:global(.mobile-nav-drawer .nav-brand-text) {
  flex: 1;
}
.nav-brand.is-collapsed {
  justify-content: center;
  padding: 1rem 0;
}
.nav-brand-mark {
  flex-shrink: 0;
  width: 2.25rem;
  height: 2.25rem;
  border-radius: 0.625rem;
  background: linear-gradient(135deg, var(--color-accent), var(--color-accent-active));
  display: grid;
  place-items: center;
  box-shadow: 0 2px 8px -2px rgb(225 29 72 / 0.40);
}
.nav-brand-logo {
  width: 1.125rem;
  height: 1.125rem;
  /* The configured logo is dark by default — invert it onto the themed mark. */
  filter: brightness(0) invert(1);
}
.nav-brand-text {
  display: flex;
  flex-direction: column;
  line-height: 1.15;
  min-width: 0;
}
.nav-brand-name {
  font-size: 1rem;
  font-weight: 700;
  letter-spacing: -0.015em;
  color: var(--color-foreground);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.nav-brand-tag {
  font-size: 0.6875rem;
  font-weight: 500;
  color: var(--color-foreground-subtle);
  letter-spacing: 0.06em;
  text-transform: uppercase;
  margin-top: 0.125rem;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

/* ─── Navigation menu ────────────────────────────── */
.nav-menu {
  flex: 1;
  min-height: 0;
  padding: 0.5rem 0.75rem;
  display: flex;
  flex-direction: column;
  overflow-y: auto;
}
/* The Nuxt UI slideover body remains the sole mobile scroll owner. */
:global(.mobile-nav-drawer .nav-menu) {
  flex: none;
  min-height: auto;
  overflow-y: visible;
}
:global(.nav-sidebar[data-collapsed='true']) .nav-menu {
  padding: 0.5rem 0;
}
.nav-menu :deep(ul) {
  display: flex;
  flex-direction: column;
  gap: 0.375rem;
  flex: 1;
  justify-content: flex-start;
}
.nav-menu :deep(li) {
  min-width: 0;
}
.nav-menu:not(.is-collapsed) :deep(ul ul) {
  gap: 0.125rem;
}
.nav-menu.is-collapsed :deep(li) {
  width: 100%;
  display: flex;
  justify-content: center;
}
.nav-menu :deep(a),
.nav-menu :deep(button) {
  display: flex;
  align-items: center;
  width: 100%;
  min-height: 2.625rem;
  border-radius: 0.75rem;
  padding-block: 0.625rem;
  padding-inline: 0.75rem;
  transition: background-color 150ms var(--ease-out-soft),
              color 150ms var(--ease-out-soft),
              box-shadow 150ms var(--ease-out-soft);
}
/* Shared 2.5rem square button for collapsed nav and logout. */
.nav-menu.is-collapsed :deep(a),
.nav-menu.is-collapsed :deep(button),
.nav-footer.is-collapsed .nav-footer-button {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 2.5rem;
  height: 2.5rem;
  padding: 0;
  border-radius: 0.75rem;
}
/* The anchor owns its own visual state so Nuxt UI's inner background
   never bleeds into a long rectangle. */
.nav-menu :deep(a)::before,
.nav-menu :deep(button)::before,
.nav-menu.is-collapsed :deep(button)::before,
.nav-menu.is-collapsed :deep(a)::before {
  display: none;
}
.nav-menu :deep(svg) {
  width: 1.25rem;
  height: 1.25rem;
  display: block;
  flex-shrink: 0;
}
.nav-menu.is-collapsed :deep(svg) {
  margin: 0;
}
.nav-menu :deep(a:hover),
.nav-menu :deep(button:hover),
.nav-menu.is-collapsed :deep(a:hover),
.nav-menu.is-collapsed :deep(button:hover) {
  background-color: color-mix(in oklch, var(--color-surface-hover) 76%, transparent);
}
.nav-menu :deep(a:focus-visible),
.nav-menu :deep(button:focus-visible),
.nav-menu.is-collapsed :deep(a:focus-visible),
.nav-menu.is-collapsed :deep(button:focus-visible) {
  outline: none;
  box-shadow: 0 0 0 var(--ring-width) var(--color-background),
              0 0 0 calc(var(--ring-width) + var(--ring-offset)) var(--color-accent);
}
:global(html.dark .nav-sidebar .nav-menu:not(.is-collapsed) a.is-active),
:global(html.dark .nav-sidebar .nav-menu:not(.is-collapsed) a[aria-current="page"]) {
  color: var(--color-foreground);
  background-color: var(--color-surface-hover);
  box-shadow: inset 0 0 0 1px var(--color-border-subtle);
}
:global(.nav-sidebar .nav-menu a[aria-current="page"] [data-slot="linkLeadingIcon"]),
:global(.mobile-nav-drawer .nav-menu a[aria-current="page"] [data-slot="linkLeadingIcon"]) {
  /* Nuxt UI gives the leading icon its own primary color. Let active links
     own both the label and icon color instead. */
  color: inherit;
}
.nav-menu:not(.is-collapsed) :deep(ul ul a:hover) {
  position: relative;
  isolation: isolate;
  background-color: transparent;
  background-image: none;
  box-shadow: none;
}
:global(html.dark .nav-sidebar .nav-menu:not(.is-collapsed) ul ul a:hover::after) {
  content: '';
  position: absolute;
  inset: 0.1875rem 0.5rem;
  z-index: -1;
  border-radius: 0.625rem;
  background-color: var(--color-surface-hover);
}
:global(html.dark .nav-sidebar .nav-menu:not(.is-collapsed) ul ul a[aria-current="page"]) {
  position: relative;
  isolation: isolate;
  background-color: transparent;
  background-image: none;
  box-shadow: none;
}
:global(html.dark .nav-sidebar .nav-menu:not(.is-collapsed) ul ul a[aria-current="page"]::after) {
  content: '';
  position: absolute;
  inset: 0.1875rem 0.5rem;
  z-index: -1;
  border-radius: 0.625rem;
  background-color: var(--color-surface-hover);
}

/* Desktop child navigation uses one fixed option width. These overrides are
   scoped to the in-layout sidebar; the mobile slideover is portaled outside
   this root and keeps its own fluid rules below. */
@media (min-width: 75rem) {
  :global(.nav-sidebar .nav-menu:not(.is-collapsed) ul ul) {
    width: 154px !important;
    min-width: 154px !important;
    max-width: 154px !important;
  }
  :global(.nav-sidebar .nav-menu:not(.is-collapsed) ul ul > li) {
    width: 100% !important;
    min-width: 0 !important;
    max-width: none !important;
  }
  :global(.nav-sidebar .nav-menu:not(.is-collapsed) ul ul > li > a) {
    display: flex !important;
    flex-flow: row nowrap !important;
    align-items: center !important;
    gap: 6px !important;
    width: 100% !important;
    min-width: 0 !important;
    max-width: none !important;
    box-sizing: border-box !important;
  }
  :global(.nav-sidebar .nav-menu:not(.is-collapsed) ul ul > li > a [data-slot='childLinkIcon']) {
    display: inline-flex !important;
    flex: 0 0 20px !important;
    width: 20px !important;
    align-items: center !important;
    justify-content: center !important;
  }
  :global(.nav-sidebar .nav-menu:not(.is-collapsed) ul ul > li > a [data-slot='childLinkLabel']) {
    display: block !important;
    flex: 1 1 auto !important;
    min-width: 0 !important;
    max-width: none !important;
    overflow: visible !important;
    text-overflow: clip !important;
    white-space: nowrap !important;
  }
  :global(.nav-sidebar .nav-menu:not(.is-collapsed) ul ul > li > a::before) {
    display: none !important;
    background: transparent !important;
  }
  :global(html.dark .nav-sidebar .nav-menu:not(.is-collapsed) ul ul > li > a:hover::after) {
    content: '' !important;
    display: block !important;
    position: absolute !important;
    top: 3px !important;
    bottom: 3px !important;
    left: 0 !important;
    right: auto !important;
    width: var(--desktop-highlight-width, 154px) !important;
    height: auto !important;
    border-radius: 10px !important;
    background: var(--color-navigation-hover) !important;
    z-index: -1 !important;
    transform: none !important;
  }
  :global(html.dark .nav-sidebar .nav-menu:not(.is-collapsed) ul ul > li > a[aria-current='page']::after) {
    content: '' !important;
    display: block !important;
    position: absolute !important;
    top: 3px !important;
    bottom: 3px !important;
    left: 0 !important;
    right: auto !important;
    width: var(--desktop-highlight-width, 154px) !important;
    height: auto !important;
    border-radius: 10px !important;
    background: var(--color-navigation-hover) !important;
    z-index: -1 !important;
    transform: none !important;
  }
  :global(.nav-sidebar .nav-menu:not(.is-collapsed) ul ul > li > a:hover) {
    color: var(--color-navigation-hover-foreground) !important;
  }
}

:global(.nav-sidebar) {
  --desktop-highlight-width: 154px;
}

/* Mobile child links are portaled outside the sidebar root. Keep the
   Nuxt UI child list fluid, while every option uses the same 42px row and
   remains a single horizontal flex line. */
:global(:root) {
  --mobile-highlight-width: 160px;
}
:global(.mobile-nav-drawer .nav-menu ul ul) {
  display: flex !important;
  flex-direction: column !important;
  width: 100% !important;
  min-width: 0 !important;
  max-width: none !important;
  flex: none !important;
  align-self: stretch !important;
}
:global(.mobile-nav-drawer .nav-menu ul ul > li),
:global(.mobile-nav-drawer .nav-menu ul ul > li > a) {
  width: 100% !important;
  min-width: 0 !important;
  max-width: none !important;
}
:global(.mobile-nav-drawer .nav-menu ul ul > li > a),
:global(.mobile-nav-drawer .nav-menu ul ul > li > a:hover),
:global(.mobile-nav-drawer .nav-menu ul ul > li > a[aria-current='page']) {
  display: flex !important;
  flex-flow: row nowrap !important;
  align-items: center !important;
  gap: 6px !important;
  width: 100% !important;
  height: 42px !important;
  min-height: 42px !important;
  max-height: 42px !important;
  box-sizing: border-box !important;
  line-height: 20px !important;
  overflow: visible !important;
  padding-block: 0 !important;
  padding-inline: 1rem !important;
  isolation: isolate !important;
}
:global(.mobile-nav-drawer .nav-menu ul ul > li > a [data-slot='childLinkIcon']) {
  display: inline-flex !important;
  flex: 0 0 20px !important;
  width: 20px !important;
  height: 20px !important;
  align-items: center !important;
  justify-content: center !important;
  line-height: 20px !important;
}
:global(.mobile-nav-drawer .nav-menu ul ul > li > a [data-slot='childLinkLabel']) {
  display: block !important;
  flex: 1 1 auto !important;
  min-width: 0 !important;
  max-width: none !important;
  overflow: visible !important;
  white-space: nowrap !important;
  line-height: 20px !important;
}
:global(.mobile-nav-drawer .nav-menu ul ul > li > a:hover),
:global(.mobile-nav-drawer .nav-menu ul ul > li > a[aria-current='page']) {
  background-color: transparent !important;
  box-shadow: none !important;
}
:global(.mobile-nav-drawer .nav-menu ul ul > li > a:hover) {
  color: var(--color-navigation-hover-foreground) !important;
}
:global(.mobile-nav-drawer .nav-menu ul ul > li > a:hover::before),
:global(.mobile-nav-drawer .nav-menu ul ul > li > a[aria-current='page']::before) {
  background: transparent !important;
  display: none !important;
}
:global(.mobile-nav-drawer .nav-menu ul ul > li > a:hover::after),
:global(.mobile-nav-drawer .nav-menu ul ul > li > a[aria-current='page']::after) {
  content: '' !important;
  display: block !important;
  position: absolute !important;
  width: var(--mobile-highlight-width) !important;
  height: auto !important;
  left: 0 !important;
  right: auto !important;
  z-index: -1 !important;
  border-radius: 10px !important;
  background: var(--color-navigation-hover) !important;
}
:global(.mobile-nav-drawer .nav-menu ul ul > li > a[aria-current='page']::after) {
  top: 3px !important;
  bottom: 3px !important;
}
:global(.mobile-nav-drawer .nav-menu ul ul > li > a:hover::after) {
  top: 2px !important;
  bottom: 2px !important;
}
  :global(html.dark .nav-sidebar .nav-menu.is-collapsed a.is-active),
  :global(html.dark .nav-sidebar .nav-menu.is-collapsed a[aria-current="page"]) {
  color: var(--color-foreground);
  background-color: var(--color-surface-hover);
  box-shadow: inset 0 0 0 1px var(--color-border-subtle);
}

/* ─── Footer (logout only) ─────────────────────────── */
.nav-footer {
  width: 100%;
  padding: 1rem 0.75rem 1.125rem;
  border-top: 1px solid var(--color-border-subtle);
}
.nav-logout-error {
  margin: 0 0 0.75rem;
  color: var(--ui-error);
  font-size: 0.75rem;
  line-height: 1.35;
}
.nav-footer.is-collapsed {
  width: auto;
  padding: 0.75rem 0;
}
.nav-footer-button.is-expanded {
  justify-content: flex-start;
  min-height: 3rem;
  padding-block: 0.75rem;
  padding-inline: 0.875rem;
  border-radius: 0.75rem;
  font-weight: 600;
  font-size: 0.9375rem;
  color: var(--color-foreground-muted);
  background-color: transparent;
  border: 1px solid transparent;
  transition: background-color 150ms var(--ease-out-soft),
              border-color 150ms var(--ease-out-soft),
              color 150ms var(--ease-out-soft);
}
.nav-footer-button.is-expanded:hover,
.nav-footer-button.is-expanded:focus-visible {
  color: var(--ui-error);
  background-color: color-mix(in oklch, var(--ui-error) 10%, transparent);
  border-color: color-mix(in oklch, var(--ui-error) 18%, transparent);
}
.nav-footer-button.is-expanded:active {
  color: var(--ui-error);
  background-color: color-mix(in oklch, var(--ui-error) 16%, transparent);
}
.nav-footer.is-collapsed .nav-footer-button {
  margin-inline: auto;
  color: var(--color-foreground-muted);
  background-color: transparent;
}
.nav-footer.is-collapsed .nav-footer-button:hover,
.nav-footer.is-collapsed .nav-footer-button:focus-visible {
  color: var(--ui-error);
  background-color: color-mix(in oklch, var(--ui-error) 10%, transparent);
}
.nav-footer-button.is-expanded :deep(svg) {
  width: 1.25rem;
  height: 1.25rem;
}
.nav-footer.is-collapsed .nav-footer-button :deep(svg) {
  width: 1.125rem;
  height: 1.125rem;
}
</style>
