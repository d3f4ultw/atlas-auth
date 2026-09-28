<script setup lang="ts">
import { formatSessionIp } from '~/utils/formatSessionIp'
import { parseSessionUserAgent } from '~/utils/parseSessionUserAgent'
import { formatRelativeTime } from '~/utils/formatRelativeTime'
import { formatDateTime } from '~/utils/formatDateTime'
import { resolveTimezone } from '~/utils/timezone'

definePageMeta({
  layout: 'authenticated',
  middleware: 'auth',
})

const { preferences } = usePreferences()
const { t, locale } = useI18n()
const { handleSessionLoss } = useAuthSessionLoss()
const nuxtApp = useNuxtApp()

interface SessionRenderSnapshot {
  readonly now: string
  readonly timezone: string
}

// Keep SSR and the first client render on the same time/timezone snapshot.
// CSR-only entries intentionally bypass this payload-backed value and start
// from the browser's current clock and timezone instead.
const renderSnapshot = useState<SessionRenderSnapshot>('profile-sessions-render-snapshot', () => ({
  now: new Date().toISOString(),
  timezone: resolveTimezone(preferences.value?.timezone),
}))

if (import.meta.server) {
  // The preferences request resolves during SSR after setup. Retain the same
  // render time but update the serialized timezone before HTML is produced.
  watch(preferences, (value) => {
    renderSnapshot.value = {
      ...renderSnapshot.value,
      timezone: resolveTimezone(value?.timezone),
    }
  }, { flush: 'sync' })
}

const isCsrOnlyEntry = import.meta.client && !nuxtApp.isHydrating
const hasMounted = ref(isCsrOnlyEntry)

// Keep expiry filtering reactive while this CSR page remains open.
const now = ref(isCsrOnlyEntry ? new Date() : new Date(renderSnapshot.value.now))
let nowInterval: ReturnType<typeof setInterval> | null = null
onMounted(() => {
  // Hydration is complete, so displayed time may switch to the actual browser
  // clock and timezone without affecting the hydrated DOM.
  hasMounted.value = true
  now.value = new Date()
  nowInterval = setInterval(() => {
    now.value = new Date()
  }, 30_000)
})
onBeforeUnmount(() => {
  if (nowInterval !== null) {
    clearInterval(nowInterval)
    nowInterval = null
  }
})

const sessionsState = useSessions(now)
if (import.meta.server) await sessionsState.ready

const {
  activeSessions,
  pending,
  error,
  hasLoaded: hasSessionData,
  refresh,
  revokeSession,
  logoutOthers,
} = sessionsState

// A completed initial request may have either data or an error. Keep that
// distinct from an in-progress first request so background refreshes retain
// the already rendered cards.
const hasLoaded = computed(() => hasSessionData.value || error.value != null)
const hasInitialLoadError = computed(() => error.value != null && !hasSessionData.value)
const displayTimezone = computed(() =>
  hasMounted.value
    ? resolveTimezone(preferences.value?.timezone)
    : renderSnapshot.value.timezone,
)

const revokingSessionId = ref<string | null>(null)
const revokeError = ref<string | null>(null)
const logoutOthersError = ref<string | null>(null)
const refreshError = ref<string | null>(null)
const mutation = ref<'revoke' | 'logout-others' | null>(null)
const isRetrying = ref(false)
const isManualRefreshing = ref(false)

const BFF_ERROR_MESSAGE_KEYS: Record<string, string> = {
  UNAUTHORIZED: 'profile.sessions.errors.unauthorized',
  SESSION_EXPIRED: 'profile.sessions.errors.sessionExpired',
  SESSION_REVOKED: 'profile.sessions.errors.sessionRevoked',
  VALIDATION_ERROR: 'profile.sessions.errors.validation',
  UPSTREAM_AUTH_ERROR: 'profile.sessions.errors.upstream',
  WEB_DB_ERROR: 'profile.sessions.errors.unavailable',
  NETWORK_ERROR: 'profile.sessions.errors.network',
  SERVER_ERROR: 'profile.sessions.errors.generic',
}

function getBffErrorMessage(err: unknown, fallbackKey: string): string {
  if (err && typeof err === 'object') {
    const e = err as { statusMessage?: string, data?: { error?: string, statusMessage?: string }, message?: string }
    const code = e.statusMessage || e.data?.error || e.message
    if (code && typeof code === 'string' && BFF_ERROR_MESSAGE_KEYS[code]) {
      return t(BFF_ERROR_MESSAGE_KEYS[code])
    }
  }
  return t(fallbackKey)
}

function getBffErrorCode(err: unknown): string | undefined {
  if (err && typeof err === 'object') {
    const e = err as { statusMessage?: string, data?: { error?: string, statusMessage?: string }, message?: string }
    const code = e.statusMessage || e.data?.statusMessage || e.data?.error || e.message
    return typeof code === 'string' ? code : undefined
  }
  return undefined
}

function isConfirmedSessionLoss(err: unknown): boolean {
  return getBffErrorCode(err) === 'SESSION_REVOKED'
}

async function handleConfirmedSessionLoss(err: unknown): Promise<boolean> {
  if (!isConfirmedSessionLoss(err)) return false
  await handleSessionLoss()
  return true
}

const hasOtherSessions = computed(() => activeSessions.value.some(session => !session.is_current))
const isMutating = computed(() => mutation.value !== null)
const isActionsBusy = computed(() => isMutating.value || isManualRefreshing.value)

// Cache the UA parser result per raw UA string. The same UA often shows up
// on multiple sessions (e.g. several Chrome tabs) so the cache keeps the
// per-tick recomputation cheap.
const uaCache = new Map<string, ReturnType<typeof parseSessionUserAgent>>()
function getParsedUa(ua: string | null | undefined) {
  if (ua == null) return parseSessionUserAgent(ua)
  const cached = uaCache.get(ua)
  if (cached) return cached
  const parsed = parseSessionUserAgent(ua)
  uaCache.set(ua, parsed)
  return parsed
}

const DEVICE_ICON: Record<'desktop' | 'mobile' | 'tablet' | 'unknown', string> = {
  desktop: 'i-lucide-monitor',
  mobile: 'i-lucide-smartphone',
  tablet: 'i-lucide-tablet',
  unknown: 'i-lucide-help-circle',
}

interface SessionMeta {
  session: typeof activeSessions.value[number]
  parsedUa: ReturnType<typeof parseSessionUserAgent>
  deviceIcon: string
  ipDisplay: string
  ipTitle: string | undefined
  loginAt: string
  lastSeen: string
  expiresAt: string
}

const sessionMeta = computed<SessionMeta[]>(() => {
  const timezone = displayTimezone.value
  return activeSessions.value.map((session) => {
    const parsedUa = getParsedUa(session.user_agent)
    const ipDisplay = formatSessionIp(session.ip_address)
    return {
      session,
      parsedUa,
      deviceIcon: DEVICE_ICON[parsedUa.deviceType],
      ipDisplay,
      ipTitle: session.ip_address,
      loginAt: formatDateTime(session.created_at, {
        timezone,
        locale: locale.value === 'es' ? 'es-ES' : 'en-US',
      }),
      lastSeen: formatRelativeTime(session.last_seen_at, now.value),
      expiresAt: formatDateTime(session.expires_at, {
        timezone,
        locale: locale.value === 'es' ? 'es-ES' : 'en-US',
      }),
    }
  })
})

async function handleRevoke(id: string) {
  if (isActionsBusy.value) return
  mutation.value = 'revoke'
  revokingSessionId.value = id
  revokeError.value = null
  try {
    const result = await revokeSession(id)
    if (result.revoked === true) {
      await refreshSessionsList()
    }
  }
  catch (err) {
    if (await handleConfirmedSessionLoss(err)) return
    revokeError.value = getBffErrorMessage(err, 'profile.sessions.errors.revoke')
  }
  finally {
    mutation.value = null
    revokingSessionId.value = null
  }
}

async function handleLogoutOthers() {
  if (isActionsBusy.value) return
  mutation.value = 'logout-others'
  logoutOthersError.value = null
  try {
    await logoutOthers()
    await refreshSessionsList()
  }
  catch (err) {
    if (await handleConfirmedSessionLoss(err)) return
    logoutOthersError.value = getBffErrorMessage(err, 'profile.sessions.errors.logoutOthers')
  }
  finally {
    mutation.value = null
  }
}

async function refreshSessionsList(): Promise<boolean> {
  try {
    await refresh()
    if (error.value) throw error.value
    refreshError.value = null
    return true
  }
  catch (err) {
    if (await handleConfirmedSessionLoss(err)) return false
    refreshError.value = getBffErrorMessage(err, 'profile.sessions.errors.refresh')
    return false
  }
}

async function retryInitialLoad() {
  isRetrying.value = true
  try {
    try {
      await refresh()
      if (error.value) throw error.value
    }
    catch (err) {
      await handleConfirmedSessionLoss(err)
    }
  }
  finally {
    isRetrying.value = false
  }
}

async function retrySessionRefresh() {
  if (isActionsBusy.value || pending.value) return
  await refreshSessionsList()
}

async function handleManualRefresh() {
  if (isActionsBusy.value || pending.value) return

  isManualRefreshing.value = true
  try {
    await refreshSessionsList()
  }
  finally {
    isManualRefreshing.value = false
  }
}

watch(error, (value) => {
  if (import.meta.client && value && !hasSessionData.value) {
    void handleConfirmedSessionLoss(value)
  }
}, { immediate: true })

const skeletonSessionCount = computed(() => Math.max(activeSessions.value.length, 1))

</script>

<template>
  <div class="mx-auto max-w-none space-y-4">
    <div class="flex w-full min-w-0 flex-wrap items-center justify-end gap-4 sm:!w-[48rem] !max-w-full !mx-auto">
      <UButton
        color="neutral"
        variant="outline"
        icon="i-lucide-refresh-cw"
        size="sm"
        square
        aria-label="Refresh sessions"
        :loading="isManualRefreshing"
        :disabled="isActionsBusy || pending"
        @click="handleManualRefresh"
      />
      <UButton
        color="error"
        variant="outline"
        icon="i-lucide-log-out"
        size="sm"
        :loading="mutation === 'logout-others'"
        :disabled="!hasOtherSessions || isActionsBusy || pending"
        @click="handleLogoutOthers"
      >
        {{ $t('profile.sessions.logoutOthers') }}
      </UButton>
    </div>

    <UAlert
      v-if="revokeError"
      color="error"
      variant="soft"
      :title="$t('profile.sessions.revokeFailed')"
      :description="revokeError || ''"
    />

    <UAlert
      v-if="logoutOthersError"
      color="error"
      variant="soft"
      :title="$t('profile.sessions.logoutOthersFailed')"
      :description="logoutOthersError"
    />

    <UAlert
      v-if="refreshError && hasLoaded"
      color="error"
      variant="soft"
      :title="$t('profile.sessions.refreshFailed')"
      :description="refreshError"
    >
      <template #actions>
        <UButton
          size="xs"
          variant="outline"
          :loading="pending"
          :disabled="isActionsBusy || pending"
          @click="retrySessionRefresh"
        >
          {{ $t('profile.sessions.retry') }}
        </UButton>
      </template>
    </UAlert>

    <ProfileSessionListSkeleton v-if="pending && !hasLoaded" :count="skeletonSessionCount" />

    <UAlert
      v-else-if="hasInitialLoadError"
      color="error"
      :title="$t('profile.sessions.loadError.title')"
      :description="$t('profile.sessions.loadError.description')"
    >
      <template #actions>
        <UButton size="xs" variant="outline" :loading="isRetrying" @click="retryInitialLoad">
          {{ $t('profile.sessions.retry') }}
        </UButton>
      </template>
    </UAlert>

    <div v-else-if="sessionMeta.length > 0" class="space-y-3">
      <ProfileSessionCard
        v-for="meta in sessionMeta"
        :key="meta.session.id"
        :meta="meta"
        :revoking="revokingSessionId === meta.session.id"
        :actions-disabled="isActionsBusy || pending"
        @revoke="handleRevoke"
      />
    </div>

    <p v-else class="text-sm text-muted">
      {{ $t('profile.sessions.empty') }}
    </p>
  </div>
</template>
