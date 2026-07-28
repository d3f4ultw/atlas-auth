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

const { activeSessions, pending, error, revokeSession, logoutOthers } = useSessions()
const { preferences } = usePreferences()
const { t } = useI18n()

const revokingSessionId = ref<string | null>(null)
const revokeError = ref<string | null>(null)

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
    const e = err as { statusMessage?: string, statusCode?: number, data?: { error?: string }, message?: string }
    const code = e.statusMessage || e.data?.error || e.message
    if (code && typeof code === 'string' && BFF_ERROR_MESSAGE_KEYS[code]) {
      return t(BFF_ERROR_MESSAGE_KEYS[code])
    }
  }
  return t(fallbackKey)
}

const hasOtherSessions = computed(() => activeSessions.value.some(session => !session.is_current))

// Relative "Last seen" timestamps need to stay roughly current without a
// full page reload, so a single `now` ref is updated on a 30s interval.
// `sessionMeta` depends on `now`, so the "Last seen" rows re-render
// automatically while the user keeps the page open.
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
      loginAt: formatDateTime(session.created_at, { timezone }),
      lastSeen: formatRelativeTime(session.last_seen_at, now.value),
      expiresAt: formatDateTime(session.expires_at, { timezone }),
    }
  })
})

async function handleRevoke(id: string) {
  revokingSessionId.value = id
  revokeError.value = null
  try {
    await revokeSession(id)
  }
  catch (err) {
    revokeError.value = getBffErrorMessage(err, 'profile.sessions.errors.revoke')
  }
  finally {
    revokingSessionId.value = null
  }
}

async function handleLogoutOthers() {
  await logoutOthers()
}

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
        :disabled="!hasOtherSessions"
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

    <ProfileSessionListSkeleton v-if="pending" :count="skeletonSessionCount" />

    <UAlert
      v-else-if="error"
      color="error"
      :title="$t('profile.sessions.loadError.title')"
      :description="$t('profile.sessions.loadError.description')"
    />

    <div v-else-if="sessionMeta.length > 0" class="space-y-3">
      <ProfileSessionCard
        v-for="meta in sessionMeta"
        :key="meta.session.id"
        :meta="meta"
        :revoking="revokingSessionId === meta.session.id"
        @revoke="handleRevoke"
      />
    </div>

    <p v-else class="text-sm text-muted">
      {{ $t('profile.sessions.empty') }}
    </p>
  </div>
</template>
