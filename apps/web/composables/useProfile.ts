import { appendResponseHeader } from 'h3'
import type { NuxtApp } from '#app'
import { visibleAsyncError } from '~/utils/async-state'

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

export interface UseProfileOptions {
  readonly lazy?: boolean
  readonly server?: boolean
}

// Client-only, in-memory cache for the current Nuxt app instance.
// `useFetch`'s `key` already dedupes across components within one app instance;
// this layer survives reactive reset paths (e.g., `clearNuxtData`) and is
// explicitly cleared on logout/session loss. Server-side is intentionally
// skipped to avoid cross-request leakage between users.
const PROFILE_CACHE_KEY = 'profile'
const profileCache = new Map<string, { data: { profile: AppProfile } }>()
let profileGeneration = 0

function isProfileResponse(value: unknown): value is { profile: AppProfile } {
  return Boolean(value && typeof value === 'object' && 'profile' in value)
}

function cacheProfile(key: string, data: { profile: AppProfile }): void {
  if (!import.meta.client) return
  profileCache.set(key, { data })
}

function getProfileCachedData(key: string, nuxtApp: NuxtApp): { profile: AppProfile } | undefined {
  if (!import.meta.client) return undefined

  if (nuxtApp.isHydrating) {
    const payloadData = nuxtApp.payload.data[key]
    if (isProfileResponse(payloadData)) {
      cacheProfile(key, payloadData)
      return payloadData
    }
  }

  const entry = profileCache.get(key)
  if (!entry) return undefined
  // Defensive: drop on shape drift instead of handing back garbage.
  if (!isProfileResponse(entry.data)) {
    profileCache.delete(key)
    return undefined
  }
  return entry.data
}

function transformProfile(input: { profile: AppProfile }) {
  if (isProfileResponse(input)) {
    cacheProfile(PROFILE_CACHE_KEY, input)
  }
  return input
}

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
  if (import.meta.client) profileGeneration++
  profileCache.clear()
  clearNuxtData(PROFILE_CACHE_KEY)
}

export function useProfile(options: UseProfileOptions = {}) {
  const event = useRequestEvent()
  const profileAsyncData = useFetch<{ profile: AppProfile }>('/api/bff/profile', {
    key: PROFILE_CACHE_KEY,
    lazy: options.lazy ?? false,
    server: options.server ?? true,
    getCachedData: getProfileCachedData,
    transform: transformProfile,
    onResponse({ response }) {
      if (!event) return
      for (const cookie of response.headers.getSetCookie?.() ?? []) {
        appendResponseHeader(event, 'set-cookie', cookie)
      }
    },
  })
  const { data, pending, error: rawError, refresh } = profileAsyncData

  const profile = computed(() => data.value?.profile)

  async function updateProfile(payload: ProfileUpdatePayload) {
    const requestGeneration = profileGeneration
    const result = await $fetch<{ profile: AppProfile }>('/api/bff/profile', {
      method: 'PATCH',
      body: payload,
    })

    if (requestGeneration === profileGeneration) {
      data.value = result
      cacheProfile(PROFILE_CACHE_KEY, result)
    }
    return result
  }

  return {
    profile,
    pending,
    error: computed(() => visibleAsyncError(data.value, rawError.value)),
    refresh,
    ready: profileAsyncData.then(() => undefined),
    updateProfile,
    clear: clearProfile,
  }
}
