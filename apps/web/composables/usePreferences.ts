export interface UserPreferences {
  id: string
  theme: string
  locale: string
  timezone: string
  email_notifications: boolean
  created_at: string
  updated_at: string
}

export interface PreferencesUpdatePayload {
  theme?: string
  locale?: string
  timezone?: string
  email_notifications?: boolean
}

// Client-only, in-memory 30s stale-window cache.
// See useProfile.ts for rationale — server-side stays uncached to avoid
// cross-request leakage between users.
const PREFERENCES_CACHE_KEY = 'preferences'
const PREFERENCES_CACHE_TTL_MS = 30_000
const preferencesCache = new Map<string, { ts: number; data: { preferences: UserPreferences } }>()

export function usePreferences() {
  const { data, pending, error, refresh } = useFetch<{ preferences: UserPreferences }>('/api/bff/preferences', {
    key: PREFERENCES_CACHE_KEY,
    getCachedData(key) {
      if (!import.meta.client) return undefined
      const entry = preferencesCache.get(key)
      if (!entry) return undefined
      if (Date.now() - entry.ts > PREFERENCES_CACHE_TTL_MS) {
        preferencesCache.delete(key)
        return undefined
      }
      // Defensive: drop on shape drift instead of handing back garbage.
      if (!entry.data || typeof entry.data !== 'object' || !('preferences' in entry.data)) {
        preferencesCache.delete(key)
        return undefined
      }
      return entry.data
    },
    transform(input) {
      if (input && typeof input === 'object' && 'preferences' in input) {
        preferencesCache.set(PREFERENCES_CACHE_KEY, { ts: Date.now(), data: input })
      }
      return input
    },
  })

  const preferences = computed(() => data.value?.preferences)

  async function updatePreferences(payload: PreferencesUpdatePayload) {
    const result = await $fetch<{ preferences: UserPreferences }>('/api/bff/preferences', {
      method: 'PATCH',
      body: payload,
    })
    // Invalidate the client-side cache so a subsequent refresh() fetches the
    // updated value instead of returning the stale pre-PATCH entry.
    preferencesCache.delete(PREFERENCES_CACHE_KEY)
    return result
  }

  return { preferences, pending, error, refresh, updatePreferences }
}
