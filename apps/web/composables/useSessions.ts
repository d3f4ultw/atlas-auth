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

export function useSessions() {
  const { data, refresh, pending, error } = useFetch<SessionsResponse>('/api/bff/sessions')

  async function fetchSessions() {
    return refresh()
  }

  async function revokeSession(id: string) {
    await $fetch(`/api/bff/sessions/${id}`, {
      method: 'DELETE',
    })
    await refresh()
  }

  async function logoutOthers() {
    await $fetch('/api/bff/sessions/logout-others', {
      method: 'POST',
    })
    await refresh()
  }

  const sessions = computed(() => data.value?.sessions ?? [])

  const activeSessions = computed(() =>
    sessions.value.filter((session) => {
      if (session.revoked_at != null) return false
      const expiresMs = Date.parse(session.expires_at)
      if (Number.isNaN(expiresMs)) return false
      return expiresMs > Date.now()
    }),
  )

  return {
    sessions,
    activeSessions,
    pending,
    error,
    refresh,
    fetchSessions,
    revokeSession,
    logoutOthers,
  }
}