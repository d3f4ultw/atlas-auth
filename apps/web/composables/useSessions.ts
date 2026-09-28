import { appendResponseHeader } from 'h3'
import type { Ref } from 'vue'
import { visibleAsyncError } from '~/utils/async-state'

export interface SessionListItem {
  id: string
  user_agent?: string
  ip_address?: string
  last_seen_at?: string
  expires_at: string
  revoked_at?: string
  created_at: string
  is_current: boolean
}

export interface SessionsResponse {
  sessions: SessionListItem[]
}

export interface RevokeSessionResponse {
  revoked: boolean
}

export interface LogoutOthersResponse {
  revoked_count: number
}

export function useSessions(now: Readonly<Ref<Date>>) {
  const event = useRequestEvent()
  const sessionsAsyncData = useFetch<SessionsResponse>('/api/bff/sessions', {
    key: 'profile-sessions',
    onResponse({ response }) {
      if (!event) return
      for (const cookie of response.headers.getSetCookie?.() ?? []) {
        appendResponseHeader(event, 'set-cookie', cookie)
      }
    },
  })
  const { data, refresh, pending, error: rawError } = sessionsAsyncData

  async function revokeSession(id: string): Promise<RevokeSessionResponse> {
    const result = await $fetch<RevokeSessionResponse>(`/api/bff/sessions/${id}`, {
      method: 'DELETE',
    })

    if (result.revoked === true && data.value) {
      data.value = {
        sessions: data.value.sessions.filter(session => session.id !== id),
      }
    }

    return result
  }

  async function logoutOthers(): Promise<LogoutOthersResponse> {
    const result = await $fetch<LogoutOthersResponse>('/api/bff/sessions/logout-others', {
      method: 'POST',
    })

    if (data.value) {
      data.value = {
        sessions: data.value.sessions.filter(session => session.is_current),
      }
    }

    return result
  }

  const sessions = computed(() => data.value?.sessions ?? [])
  const hasLoaded = computed(() => data.value !== undefined)

  const activeSessions = computed(() => {
    const active = sessions.value.filter((session) => {
      if (session.revoked_at != null) return false
      const expiresMs = Date.parse(session.expires_at)
      if (Number.isNaN(expiresMs)) return false
      return expiresMs > now.value.getTime()
    })

    // Keep the current session pinned first. Preserve AuthServer's ordering
    // for all other active sessions so newer sessions remain below it.
    return active.toSorted((left, right) => Number(right.is_current) - Number(left.is_current))
  })

  return {
    sessions,
    activeSessions,
    hasLoaded,
    pending,
    error: computed(() => visibleAsyncError(data.value, rawError.value)),
    refresh,
    ready: sessionsAsyncData.then(() => undefined),
    revokeSession,
    logoutOthers,
  }
}
