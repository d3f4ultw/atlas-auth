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

// Keep expiry filtering reactive while this CSR page remains open.
const now = ref(new Date())
let nowInterval: ReturnType<typeof setInterval> | null = null
onMounted(() => {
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

const { activeSessions, pending, error, hasLoaded, refresh, revokeSession, logoutOthers } = useSessions(now)

const revokingSessionId = ref<string | null>(null)
const revokeError = ref<string | null>(null)
const logoutOthersError = ref<string | null>(null)
const refreshError = ref<string | null>(null)
const mutation = ref<'revoke' | 'logout-others' | null>(null)
const isRetrying = ref(false)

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

// Resolve the timezone preference at render time (inside the computed below)
// so the absolute date rows pick up preference changes without a page reload.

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
  // Re-resolved on every recompute so a timezone preference change flips
  // the absolute date rows without remounting the page.
  const timezone = resolveTimezone(preferences.value?.timezone)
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
  if (isMutating.value) return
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
  if (isMutating.value) return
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
  await refreshSessionsList()
}

watch(error, (value) => {
  if (import.meta.client && value && !hasLoaded.value) {
    void handleConfirmedSessionLoss(value)
  }
}, { immediate: true })

const skeletonSessionCount = computed(() => Math.max(activeSessions.value.length, 1))

</script>

<template>
  <div class="mx-auto max-w-none space-y-4">
    <div class="flex items-center justify-end gap-4">
      <UButton
        color="error"
        variant="outline"
        icon="i-lucide-log-out"
        size="sm"
        :loading="mutation === 'logout-others'"
        :disabled="!hasOtherSessions || isMutating"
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
        <UButton size="xs" variant="outline" :loading="pending" @click="retrySessionRefresh">
          {{ $t('profile.sessions.retry') }}
        </UButton>
      </template>
    </UAlert>

    <ProfileSessionListSkeleton v-if="pending" :count="skeletonSessionCount" />

    <UAlert
      v-else-if="error && !hasLoaded"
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
        :actions-disabled="isMutating"
        @revoke="handleRevoke"
      />
    </div>

    <p v-else class="text-sm text-muted">
      {{ $t('profile.sessions.empty') }}
    </p>
  </div>
</template>
