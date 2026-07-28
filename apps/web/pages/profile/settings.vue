<script setup lang="ts">
definePageMeta({
  layout: 'authenticated',
  middleware: 'auth',
})

const { toast, toastClass } = useScopedToast('settings')
const compactSettingsCardUi = {
  body: 'px-6 py-4 sm:px-7 sm:py-4',
}

const BFF_ERROR_MESSAGE_KEYS: Record<string, string> = {
  UNAUTHORIZED: 'settings.errors.unauthorized',
  SESSION_EXPIRED: 'settings.errors.sessionExpired',
  SESSION_REVOKED: 'settings.errors.sessionRevoked',
  VALIDATION_ERROR: 'settings.errors.validation',
  UPSTREAM_AUTH_ERROR: 'settings.errors.serviceUnavailable',
  WEB_DB_ERROR: 'settings.errors.serviceUnavailable',
  NETWORK_ERROR: 'settings.errors.network',
  SERVER_ERROR: 'settings.errors.generic',
}

function getBffErrorMessage(err: unknown, fallback: string): string {
  if (err && typeof err === 'object') {
    const e = err as { statusMessage?: string, statusCode?: number, data?: { error?: string }, message?: string }
    const code = e.statusMessage || e.data?.error || e.message
    if (code && typeof code === 'string' && BFF_ERROR_MESSAGE_KEYS[code]) {
      return t(BFF_ERROR_MESSAGE_KEYS[code])
    }
  }
  return fallback
}

// Use Sidebase Auth state for identity fields (id, email, name).
// The layout's SSR /me call already populates useAuth() on first
// mount; subsequent navigations are refreshed by the auth-refresh
// plugin. No duplicate /me fetch needed here — eliminating the race
// that caused #1 in the 15-minute logout analysis.
const { data: authData, status: authStatus } = useAuth()

const user = computed(() => {
  const u = authData.value?.user as { id?: string; email?: string; name?: string } | undefined
  if (!u?.id) return undefined
  return { id: u.id, email: u.email ?? '', name: u.name ?? '' }
})

const fetchStatus = computed(() => authStatus.value)
const hasError = computed(() => false) // useAuth() has no error state; layout handles auth failures
const isHydrated = ref(false)
onMounted(() => {
  isHydrated.value = true
})

interface AuthMeUser {
  readonly email?: string
  readonly has_password?: boolean
  readonly email_verified_at?: string | null
}

interface AuthMeResponse {
  readonly user?: AuthMeUser
}

const {
  data: authMeData,
  pending: authMePending,
} = useFetch<AuthMeResponse>('/api/bff/auth/me')

type EmailVerificationState = 'loading' | 'verified' | 'unverified'

const emailVerificationState = computed<EmailVerificationState>(() => {
  if (authMePending.value) return 'loading'

  const emailVerifiedAt = authMeData.value?.user?.email_verified_at
  if (emailVerifiedAt === null) return 'unverified'
  if (typeof emailVerifiedAt === 'string') return 'verified'

  return 'loading'
})

const displayedEmail = computed(() => authMeData.value?.user?.email ?? user.value?.email ?? '')
const isGoogleManagedAccount = computed(() =>
  !authMePending.value && authMeData.value?.user?.has_password === false,
)

// App Profile
const {
  profile,
  pending: profilePending,
  error: profileError,
  refresh: refreshProfile,
  updateProfile,
} = useProfile()

const localProfile = ref({
  display_name: '',
})

const isSavingProfile = ref(false)
const profileSaveError = ref<string | null>(null)

watchEffect(() => {
  if (profile.value) {
    localProfile.value.display_name = profile.value.display_name ?? ''
  }
})

async function saveProfile() {
  isSavingProfile.value = true
  profileSaveError.value = null

  const submittedName = localProfile.value.display_name

  try {
    const result = await updateProfile({
      display_name: submittedName || null,
    })
    // Use the PATCH response as the immediate source of truth for local
    // state so the card and modal never show a stale cached value.
    const updatedDisplayName = result.profile.display_name ?? ''
    localProfile.value.display_name = updatedDisplayName
    await refreshProfile()
    // Re-apply the response value after the refresh in case the 30s cache
    // briefly served stale data and the watchEffect wrote it back.
    localProfile.value.display_name = updatedDisplayName
    toast.add({
      title: t('settings.displayName.toasts.updated'),
      icon: 'i-lucide-check-circle-2',
      color: 'success',
      class: toastClass,
    })
  }
  catch (err) {
    profileSaveError.value = getBffErrorMessage(err, t('settings.displayName.errors.saveDescription'))
    toast.add({
      title: t('settings.displayName.errors.updateTitle'),
      description: profileSaveError.value,
      icon: 'i-lucide-circle-alert',
      color: 'error',
      class: toastClass,
    })
  }
  finally {
    isSavingProfile.value = false
  }
}

// Display name modal
const isDisplayNameModalOpen = ref(false)
const modalDisplayName = ref('')

function openDisplayNameModal() {
  modalDisplayName.value = localProfile.value.display_name ?? ''
  profileSaveError.value = null
  isDisplayNameModalOpen.value = true
}

function closeDisplayNameModal() {
  isDisplayNameModalOpen.value = false
}

async function saveDisplayNameFromModal() {
  localProfile.value.display_name = modalDisplayName.value
  await saveProfile()
  if (!profileSaveError.value) {
    isDisplayNameModalOpen.value = false
  }
}

// Preferences
const {
  preferences,
  pending: preferencesPending,
  error: preferencesError,
  refresh: refreshPreferences,
  updatePreferences,
} = usePreferences()

const colorMode = useColorMode()
const { setLocale, t } = useI18n()

const localPreferences = ref<{ theme: string; locale: SupportedWebLocale; timezone: string }>({
  theme: colorMode.preference,
  locale: DEFAULT_WEB_LOCALE,
  timezone: '',
})

interface LocaleOption {
  readonly label: string
  readonly value: SupportedWebLocale
}

const localeOptions = computed<LocaleOption[]>(() => [
  { label: t('settings.language.english'), value: 'en' },
  { label: t('settings.language.spanish'), value: 'es' },
])

type ThemePreference = 'system' | 'light' | 'dark'

interface ThemeOption {
  readonly label: string
  readonly value: ThemePreference
  readonly icon: string
}

const systemThemeOption = computed<ThemeOption>(() => ({
  label: t('settings.appearance.system'),
  value: 'system',
  icon: 'i-lucide-monitor',
}))

const themeOptions = computed<ThemeOption[]>(() => [
  systemThemeOption.value,
  { label: t('settings.appearance.light'), value: 'light', icon: 'i-lucide-sun' },
  { label: t('settings.appearance.dark'), value: 'dark', icon: 'i-lucide-moon' },
])

const selectedThemeOption = computed<ThemeOption>({
  get() {
    return themeOptions.value.find(option => option.value === colorMode.preference) ?? systemThemeOption.value
  },
  set(option) {
    colorMode.preference = option.value
  },
})

interface TimezoneOption {
  readonly label: string
  readonly value: string
}

const timezoneOptions = computed<TimezoneOption[]>(() => [
  { label: t('settings.timezone.auto'), value: 'auto' },
  { label: t('settings.timezone.mexicoCity'), value: 'America/Mexico_City' },
  { label: 'Monterrey', value: 'America/Monterrey' },
  { label: 'Tijuana', value: 'America/Tijuana' },
  { label: 'Cancún', value: 'America/Cancun' },
  { label: 'Mazatlán', value: 'America/Mazatlan' },
  { label: 'Chihuahua', value: 'America/Chihuahua' },
  { label: 'UTC', value: 'UTC' },
  { label: 'Bogotá', value: 'America/Bogota' },
  { label: 'Lima', value: 'America/Lima' },
  { label: 'Buenos Aires', value: 'America/Argentina/Buenos_Aires' },
  { label: 'Santiago', value: 'America/Santiago' },
  { label: 'Madrid', value: 'Europe/Madrid' },
  { label: t('settings.timezone.newYork'), value: 'America/New_York' },
  { label: 'Los Ángeles', value: 'America/Los_Angeles' },
])

const knownTimezoneValues = new Set([
  'auto',
  'America/Mexico_City',
  'America/Monterrey',
  'America/Tijuana',
  'America/Cancun',
  'America/Mazatlan',
  'America/Chihuahua',
  'UTC',
  'America/Bogota',
  'America/Lima',
  'America/Argentina/Buenos_Aires',
  'America/Santiago',
  'Europe/Madrid',
  'America/New_York',
  'America/Los_Angeles',
])
const isSyncingThemeFromPreferences = ref(false)

function normalizeTimezoneValue(value: string | null | undefined): string {
  if (value && knownTimezoneValues.has(value)) {
    return value
  }
  return 'auto'
}

watch(preferences, async (value) => {
  if (!value) return

  isSyncingThemeFromPreferences.value = true
  localPreferences.value.locale = normalizeWebLocale(value.locale)
  localPreferences.value.timezone = normalizeTimezoneValue(value.timezone)
  localPreferences.value.theme = value.theme
  colorMode.preference = value.theme
  await nextTick()
  isSyncingThemeFromPreferences.value = false
}, { immediate: true })

watch(() => colorMode.preference, (newTheme) => {
  localPreferences.value.theme = newTheme
})

const isSavingTheme = ref(false)
const themeSaveError = ref<string | null>(null)
const isSavingLocale = ref(false)
const localeSaveError = ref<string | null>(null)
const isSavingTimezone = ref(false)
const timezoneSaveError = ref<string | null>(null)
const hasLoadedPreferences = computed(() => Boolean(preferences.value))

function clearThemeToasts() {
  for (const existingToast of toast.toasts.value) {
    if (typeof existingToast.class === 'string' && existingToast.class.includes('theme-toast')) {
      toast.remove(existingToast.id)
    }
  }
}

function clearTimezoneToasts() {
  for (const existingToast of toast.toasts.value) {
    if (typeof existingToast.class === 'string' && existingToast.class.includes('timezone-toast')) {
      toast.remove(existingToast.id)
    }
  }
}

function clearLocaleToasts() {
  for (const existingToast of toast.toasts.value) {
    if (typeof existingToast.class === 'string' && existingToast.class.includes('locale-toast')) {
      toast.remove(existingToast.id)
    }
  }
}

async function saveLocale(locale: string) {
  const normalizedLocale = normalizeWebLocale(locale)
  if (isSavingLocale.value) return

  isSavingLocale.value = true
  localeSaveError.value = null

  try {
    await updatePreferences({ locale: normalizedLocale })
    await refreshPreferences()
    await setLocale(normalizedLocale)
    localPreferences.value.locale = normalizeWebLocale(preferences.value?.locale ?? normalizedLocale)
    clearLocaleToasts()
    toast.add({
      title: t('settings.language.toasts.updated'),
      icon: 'i-lucide-check-circle-2',
      color: 'success',
      class: `${toastClass} locale-toast`,
    })
  }
  catch (err) {
    localeSaveError.value = getBffErrorMessage(err, t('settings.language.errors.saveDescription'))
    clearLocaleToasts()
    toast.add({
      title: t('settings.language.errors.updateTitle'),
      description: localeSaveError.value,
      icon: 'i-lucide-circle-alert',
      color: 'error',
      class: `${toastClass} locale-toast`,
    })
  }
  finally {
    isSavingLocale.value = false
  }
}

function handleLocaleSelection(value: unknown): void {
  if (typeof value === 'string') {
    void saveLocale(value)
  }
}

async function saveTheme(theme: string) {
  if (isSavingTheme.value) return

  isSavingTheme.value = true
  themeSaveError.value = null

  const submittedTheme = theme

  try {
    await updatePreferences({ theme: submittedTheme })
    await refreshPreferences()
    localPreferences.value.theme = preferences.value?.theme ?? submittedTheme
    clearThemeToasts()
    toast.add({
      title: t('settings.appearance.toasts.updated'),
      icon: 'i-lucide-check-circle-2',
      color: 'success',
      class: `${toastClass} theme-toast`,
    })
  }
  catch (err) {
    themeSaveError.value = getBffErrorMessage(err, t('settings.appearance.errors.saveDescription'))
    clearThemeToasts()
    toast.add({
      title: t('settings.appearance.errors.updateTitle'),
      description: themeSaveError.value,
      icon: 'i-lucide-circle-alert',
      color: 'error',
      class: `${toastClass} theme-toast`,
    })
  }
  finally {
    isSavingTheme.value = false
  }
}

watch(() => colorMode.preference, async (newTheme, oldTheme) => {
  if (!hasLoadedPreferences.value) return
  if (isSyncingThemeFromPreferences.value) return
  if (!newTheme || newTheme === oldTheme) return
  if (newTheme === preferences.value?.theme) return

  await saveTheme(newTheme)
})

async function saveTimezone() {
  isSavingTimezone.value = true
  timezoneSaveError.value = null

  // Snapshot the submitted value so we can re-apply it after the refresh —
  // the in-memory preferences cache can still serve the pre-PATCH value for
  // one tick, which would otherwise make the input visually revert.
  const submittedTimezone = localPreferences.value.timezone

  try {
    await updatePreferences({ timezone: submittedTimezone })
    await refreshPreferences()
    localPreferences.value.timezone = preferences.value?.timezone ?? submittedTimezone
    clearTimezoneToasts()
    toast.add({
      title: t('settings.timezone.toasts.updated'),
      icon: 'i-lucide-check-circle-2',
      color: 'success',
      class: `${toastClass} timezone-toast`,
    })
  }
  catch (err) {
    timezoneSaveError.value = getBffErrorMessage(err, t('settings.timezone.errors.saveDescription'))
    clearTimezoneToasts()
    toast.add({
      title: t('settings.timezone.errors.updateTitle'),
      description: timezoneSaveError.value,
      icon: 'i-lucide-circle-alert',
      color: 'error',
      class: `${toastClass} timezone-toast`,
    })
  }
  finally {
    isSavingTimezone.value = false
  }
}

</script>

<template>
  <UToaster :expand="false">
    <div class="mx-auto max-w-5xl space-y-4">
      <div v-if="fetchStatus === 'loading'" class="space-y-4">
        <UCard :ui="compactSettingsCardUi" class="!bg-surface !max-w-5xl !mx-auto">
          <div class="grid gap-3 py-1 sm:grid-cols-[11rem_minmax(0,1fr)] sm:items-center sm:gap-4">
            <div class="flex items-center gap-2">
              <h2 class="text-sm font-medium text-default">
                Email
              </h2>
              <UBadge color="success" variant="subtle" label="Verified" />
            </div>
            <USkeleton class="h-10 w-full rounded-lg" />
          </div>
        </UCard>

        <UCard :ui="compactSettingsCardUi" class="!bg-surface !max-w-5xl !mx-auto">
          <div class="grid gap-3 py-1 sm:grid-cols-[11rem_minmax(0,1fr)_8rem] sm:items-center sm:gap-4">
            <h2 class="text-sm font-medium text-default">
              {{ $t('settings.displayName.label') }}
            </h2>
            <USkeleton class="h-10 w-full rounded-lg" />
            <USkeleton class="h-8 w-full rounded-md sm:w-[8rem]" />
          </div>
        </UCard>

        <UCard
          v-for="label in ['Language', 'Appearance', 'Timezone']"
          :key="label"
          :ui="compactSettingsCardUi"
          class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto"
        >
          <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between sm:gap-5 py-1">
            <div class="min-w-0 flex-1">
              <h2 class="text-sm font-medium text-default">
                {{ label }}
              </h2>
            </div>
            <div class="flex w-full items-center sm:w-auto">
              <USkeleton class="h-10 w-full rounded-lg sm:w-[10rem]" />
            </div>
          </div>
        </UCard>
      </div>

      <UAlert
        v-else-if="hasError"
        role="alert"
        color="error"
        :title="$t('settings.errors.profileLoadTitle')"
        :description="$t('settings.errors.profileLoadDescription')"
        class="w-full"
      />

      <template v-else-if="user">
        <!-- Email / Identity card -->
        <UCard :ui="compactSettingsCardUi" class="!bg-surface !max-w-5xl !mx-auto">
          <div
            :class="isGoogleManagedAccount
              ? 'grid gap-3 py-1 sm:grid-cols-[11rem_minmax(0,1fr)_8rem] sm:items-center sm:gap-4'
              : 'grid gap-3 py-1 sm:grid-cols-[11rem_minmax(0,1fr)] sm:items-center sm:gap-4'"
          >
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <h2 class="text-sm font-medium text-default">
                  Email
                </h2>
                <USkeleton
                  v-if="!isHydrated"
                  class="h-5 w-16 rounded-full"
                />
                <template v-else>
                  <USkeleton
                    v-if="emailVerificationState === 'loading'"
                    class="h-5 w-16 rounded-full"
                  />
                  <UBadge
                    v-else-if="emailVerificationState === 'verified'"
                    color="success"
                    variant="subtle"
                    label="Verified"
                  />
                  <UBadge
                    v-else
                    color="neutral"
                    variant="subtle"
                    label="Not verified"
                  />
                </template>
              </div>
            </div>
            <div class="min-w-0">
              <UInput
                :model-value="displayedEmail"
                disabled
                readonly
                :aria-label="$t('auth.fields.email')"
                class="w-full"
              />
            </div>
            <UButton
              v-if="isGoogleManagedAccount"
              class="btn-dark-secondary google-managed-email-button !h-8 !min-h-8 !rounded-md w-full shrink-0 whitespace-nowrap !px-2.5 sm:w-[8rem]"
              aria-disabled="true"
              size="xs"
              tabindex="-1"
            >
              <img
                src="/google-g.svg"
                alt=""
                aria-hidden="true"
                class="size-4 shrink-0"
              >
              Google Account
            </UButton>
          </div>
        </UCard>

        <!-- Display name card -->
        <UCard :ui="compactSettingsCardUi" class="!bg-surface !max-w-5xl !mx-auto">
          <div
            v-if="!isHydrated"
            class="grid gap-3 py-1 sm:grid-cols-[11rem_minmax(0,1fr)_8rem] sm:items-center sm:gap-4"
          >
            <h2 class="text-sm font-medium text-default">
              Display name
            </h2>
            <USkeleton class="h-10 w-full rounded-lg" />
            <USkeleton class="h-8 w-full rounded-md sm:w-[8rem]" />
          </div>

          <template v-else>
            <div v-if="profilePending" class="grid gap-3 py-1 sm:grid-cols-[11rem_minmax(0,1fr)_8rem] sm:items-center sm:gap-4">
              <h2 class="text-sm font-medium text-default">
                Display name
              </h2>
              <USkeleton class="h-10 w-full rounded-lg" />
              <USkeleton class="h-8 w-full rounded-md sm:w-[8rem]" />
            </div>

            <UAlert
              v-else-if="profileError"
              role="alert"
              color="error"
              variant="soft"
              :title="$t('settings.displayName.errors.loadTitle')"
              :description="$t('settings.displayName.errors.loadDescription')"
            />

            <div v-else>
              <div class="grid gap-3 py-1 sm:grid-cols-[11rem_minmax(0,1fr)_8rem] sm:items-center sm:gap-4">
                <div class="min-w-0">
                  <h2 class="text-sm font-medium text-default">
                    {{ $t('settings.displayName.label') }}
                  </h2>
                </div>
                <div class="min-w-0">
                  <UInput
                    id="app-profile-display-name"
                    :model-value="localProfile.display_name"
                    :placeholder="$t('settings.displayName.placeholder')"
                    disabled
                    readonly
                    class="w-full"
                  />
                </div>
                <UButton
                  class="btn-dark-secondary !h-8 !min-h-8 !rounded-md w-full shrink-0 whitespace-nowrap !px-2.5 text-[0.75rem]! sm:w-[8rem]"
                  size="xs"
                  @click="openDisplayNameModal"
                >
                  {{ $t('settings.displayName.actions.update') }}
                </UButton>
              </div>
            </div>
          </template>
        </UCard>

        <!-- Display name update modal -->
        <UModal
          v-model:open="isDisplayNameModalOpen"
          :title="$t('settings.displayName.modal.title')"

  :ui="{
    overlay: 'bg-black/75',
    content: 'bg-surface',
    footer: 'justify-end',
  }"
>
          <template #body>
            <div class="space-y-4">
              <UAlert
                v-if="profileSaveError"
                role="alert"
                color="error"
                variant="soft"
                :title="$t('settings.displayName.errors.saveTitle')"
                :description="profileSaveError || ''"
              />
              <UFormField :label="$t('settings.displayName.label')" required>
                <UInput
                  v-model="modalDisplayName"
                  :placeholder="$t('settings.displayName.placeholder')"
                  :disabled="isSavingProfile"
                  class="w-full"
                  @keydown.enter="saveDisplayNameFromModal"
                />
              </UFormField>
            </div>
          </template>

          <template #footer>
            <UButton
              class="btn-dark-secondary"
              :disabled="isSavingProfile"
              @click="closeDisplayNameModal"
            >
              {{ $t('settings.displayName.actions.cancel') }}
            </UButton>
            <UButton
              class="btn-cream"
              :loading="isSavingProfile"
              :disabled="isSavingProfile"
              @click="saveDisplayNameFromModal"
            >
              {{ $t('settings.displayName.actions.save') }}
            </UButton>
          </template>
        </UModal>

        <!-- Preferences group -->
        <template v-if="!isHydrated">
          <div class="space-y-4">
            <UCard
              v-for="label in ['Language', 'Appearance', 'Timezone']"
              :key="label"
              :ui="compactSettingsCardUi"
              class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto"
            >
              <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between sm:gap-5 py-1">
                <div class="min-w-0 flex-1">
                  <h2 class="text-sm font-medium text-default">
                    {{ label }}
                  </h2>
                </div>
                <div class="flex w-full items-center sm:w-auto">
                  <USkeleton class="h-10 w-full rounded-lg sm:w-[10rem]" />
                </div>
              </div>
            </UCard>
          </div>
        </template>

        <template v-else>
          <div v-if="preferencesPending && !hasLoadedPreferences" class="space-y-4">
            <UCard
              v-for="label in ['Language', 'Appearance', 'Timezone']"
              :key="label"
              :ui="compactSettingsCardUi"
              class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto"
            >
              <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between sm:gap-5 py-1">
                <div class="min-w-0 flex-1">
                  <h2 class="text-sm font-medium text-default">
                    {{ label }}
                  </h2>
                </div>
                <div class="flex w-full items-center sm:w-auto">
                  <USkeleton class="h-10 w-full rounded-lg sm:w-[10rem]" />
                </div>
              </div>
            </UCard>
          </div>

          <UAlert
            v-else-if="preferencesError"
            role="alert"
            color="error"
            variant="soft"
            :title="$t('settings.errors.preferencesLoadTitle')"
            :description="$t('settings.errors.preferencesLoadDescription')"
          />

          <template v-else>
          <!-- Language card -->
          <UCard :ui="compactSettingsCardUi" class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto">
            <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between sm:gap-5 py-1">
              <div class="min-w-0 flex-1">
                <h2 class="text-sm font-medium text-default">
                  {{ $t('settings.language.label') }}
                </h2>
              </div>
              <div class="flex w-full items-center sm:w-auto">
                <USkeleton
                  v-if="isSavingLocale"
                  class="h-10 w-full rounded-lg sm:w-[10rem]"
                />
                <USelect
                  v-else
                  id="preferences-locale"
                  v-model="localPreferences.locale"
                  :items="localeOptions"
                  :placeholder="$t('settings.language.placeholder')"
                  :disabled="isSavingLocale"
                  class="w-full sm:w-[10rem]"
                  @update:model-value="handleLocaleSelection"
                />
              </div>
            </div>
            <UAlert
              v-if="localeSaveError"
              role="alert"
              class="mt-3"
              color="error"
              variant="soft"
              :title="$t('settings.preferences.saveFailed')"
              :description="localeSaveError || ''"
            />
          </UCard>

          <!-- Appearance / Theme card -->
          <UCard :ui="compactSettingsCardUi" class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto">
            <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between sm:gap-5 py-1">
              <div class="min-w-0 flex-1">
                <h2 class="text-sm font-medium text-default">
                  {{ $t('settings.appearance.label') }}
                </h2>
              </div>
              <div class="flex w-full items-center sm:w-auto">
                <USkeleton
                  v-if="isSavingTheme"
                  class="h-10 w-full rounded-lg sm:w-[10rem]"
                />
                <USelectMenu
                  v-else
                  v-model="selectedThemeOption"
                  :items="themeOptions"
                  :icon="selectedThemeOption.icon"
                  class="w-full sm:w-[10rem]"
                />
              </div>
            </div>
            <UAlert
              v-if="themeSaveError"
              role="alert"
              class="mt-3"
              color="error"
              variant="soft"
              :title="$t('settings.preferences.saveFailed')"
              :description="themeSaveError || ''"
            />
          </UCard>

          <!-- Timezone card -->
          <UCard :ui="compactSettingsCardUi" class="!bg-surface !w-full sm:!w-[55rem] !max-w-full !mx-auto">
            <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between sm:gap-5 py-1">
              <div class="min-w-0 flex-1">
                <h2 class="text-sm font-medium text-default">
                  {{ $t('settings.timezone.label') }}
                </h2>
              </div>
              <div class="flex w-full items-center sm:w-auto">
                <USkeleton
                  v-if="isSavingTimezone"
                  class="h-10 w-full rounded-lg sm:w-[10rem]"
                />
                <USelect
                  v-else
                  id="preferences-timezone"
                  v-model="localPreferences.timezone"
                  :items="timezoneOptions"
                  :placeholder="$t('settings.timezone.placeholder')"
                  :disabled="isSavingTimezone"
                  class="w-full sm:w-[10rem]"
                  @update:model-value="saveTimezone"
                />
              </div>
            </div>
            <UAlert
              v-if="timezoneSaveError"
              role="alert"
              class="mt-3"
              color="error"
              variant="soft"
              :title="$t('settings.preferences.saveFailed')"
              :description="timezoneSaveError || ''"
            />
          </UCard>

        </template>
        </template>
      </template>

      <UAlert
        v-else
        role="alert"
        color="error"
        :title="$t('settings.errors.profileUnavailableTitle')"
        :description="$t('settings.errors.profileUnavailableDescription')"
        class="w-full"
      />
  </div>
  </UToaster>
</template>

<style scoped>
:deep(.timezone-toast) {
  pointer-events: none;
}

:deep(.timezone-toast button) {
  pointer-events: auto;
}
</style>
