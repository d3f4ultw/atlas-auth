import type { NavigationMenuItem } from '@nuxt/ui'

export function useProfileSettingsNavigation() {
  const route = useRoute()
  const { t } = useI18n()

  interface AuthMeResponse {
    user?: {
      has_password?: boolean
    }
  }

  const { data: meData, pending: mePending } = useFetch<AuthMeResponse>('/api/bff/auth/me', {
    key: 'profile-navigation-auth-me',
  })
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

  const settingsNavigationItems = computed<NavigationMenuItem[]>(() => [
    {
      label: t('profile.navigation.settings'),
      icon: 'i-lucide-settings',
      to: '/profile/settings',
      active: route.path === '/profile/settings',
    },
    {
      label: t('profile.navigation.authentication'),
      icon: 'i-lucide-shield-user',
      to: '/profile/authentication',
      active: route.path === '/profile/authentication' || route.path === '/profile/authentication/two-factor',
    },
    {
      label: t('profile.navigation.sessions'),
      icon: 'i-lucide-monitor-smartphone',
      to: '/profile/sessions',
      active: route.path === '/profile/sessions',
    },
    ...(hasPassword.value === true
      ? [{
          label: t('profile.navigation.password'),
          icon: 'i-lucide-key-round',
          to: '/profile/password',
          active: route.path === '/profile/password',
        }]
      : []),
  ])

  return {
    settingsNavigationItems,
  }
}
