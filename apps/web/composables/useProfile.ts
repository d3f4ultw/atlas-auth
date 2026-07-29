export interface AppProfile {
  id: string
  display_name: string | null
  bio: string | null
  avatar_url: string | null
  onboarding_completed: boolean
  created_at: string
  updated_at: string
}

export interface ProfileUpdatePayload {
  display_name?: string | null
  bio?: string | null
  onboarding_completed?: boolean
}

// Client-only, in-memory 30s stale-window cache.
// `useFetch`'s `key` already dedupes across components within one app instance;
// this layer survives reactive reset paths (e.g., `clearNuxtData`) and lets us
// gate re-fetches with a real time window. Server-side is intentionally skipped
// to avoid cross-request leakage between users.
const PROFILE_CACHE_KEY = 'profile'
const PROFILE_CACHE_TTL_MS = 30_000
const profileCache = new Map<string, { ts: number; data: { profile: AppProfile } }>()

/**
 * Cache-only invalidator for the profile async-data store.
 *
 * Drops every entry in the module-level `profileCache` Map and clears the
 * `profile` Nuxt async-data entry that `useFetch` keys under the same key.
 * Does NOT instantiate a `useFetch` — safe to call from non-component
 * contexts (e.g. the logout transaction, where `useProfile()` would
 * otherwise spawn a fresh `/api/bff/profile` request just to throw it away).
 *
 * Used by the logout flow so the next component that calls `useProfile()`
 * re-fetches from `/api/bff/profile` rather than handing back the previous
 * user's cached body.
 */
export function clearProfile(): void {
  profileCache.clear()
  clearNuxtData(PROFILE_CACHE_KEY)
}

export function useProfile() {
  const { data, pending, error, refresh } = useFetch<{ profile: AppProfile }>('/api/bff/profile', {
    key: PROFILE_CACHE_KEY,
    getCachedData(key) {
      if (!import.meta.client) return undefined
      const entry = profileCache.get(key)
      if (!entry) return undefined
      if (Date.now() - entry.ts > PROFILE_CACHE_TTL_MS) {
        profileCache.delete(key)
        return undefined
      }
      // Defensive: drop on shape drift instead of handing back garbage.
      if (!entry.data || typeof entry.data !== 'object' || !('profile' in entry.data)) {
        profileCache.delete(key)
        return undefined
      }
      return entry.data
    },
    transform(input) {
      if (input && typeof input === 'object' && 'profile' in input) {
        profileCache.set(PROFILE_CACHE_KEY, { ts: Date.now(), data: input })
      }
      return input
    },
  })

  const profile = computed(() => data.value?.profile)

  async function updateProfile(payload: ProfileUpdatePayload) {
    return $fetch<{ profile: AppProfile }>('/api/bff/profile', {
      method: 'PATCH',
      body: payload,
    })
  }

  return { profile, pending, error, refresh, updateProfile, clear: clearProfile }
}
