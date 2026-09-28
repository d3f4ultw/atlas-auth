import { appendResponseHeader } from 'h3'
import { visibleAsyncError } from '~/utils/async-state'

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

// Client-only, in-memory cache for the current Nuxt app instance.
// See useProfile.ts for rationale — server-side stays uncached to avoid
// cross-request leakage between users. Explicit clear behavior is used on
// logout and confirmed session loss.
const PREFERENCES_CACHE_KEY = 'preferences'
const preferencesCache = new Map<string, { data: { preferences: UserPreferences } }>()

function isPreferencesResponse(value: unknown): value is { preferences: UserPreferences } {
  return Boolean(value && typeof value === 'object' && 'preferences' in value)
}

function cachePreferences(key: string, data: { preferences: UserPreferences }): void {
  if (!import.meta.client) return
  preferencesCache.set(key, { data })
}

export function clearPreferences(): void {
  preferencesCache.clear()
  clearNuxtData(PREFERENCES_CACHE_KEY)
}

export function usePreferences() {
  const event = useRequestEvent()
  const preferencesAsyncData = useFetch<{ preferences: UserPreferences }>('/api/bff/preferences', {
    key: PREFERENCES_CACHE_KEY,
    getCachedData(key, nuxtApp) {
      if (!import.meta.client) return undefined

      if (nuxtApp.isHydrating) {
        const payloadData = nuxtApp.payload.data[key]
        if (isPreferencesResponse(payloadData)) {
          cachePreferences(key, payloadData)
          return payloadData
        }
      }

      const entry = preferencesCache.get(key)
      if (!entry) return undefined
      // Defensive: drop on shape drift instead of handing back garbage.
      if (!isPreferencesResponse(entry.data)) {
        preferencesCache.delete(key)
        return undefined
      }
      return entry.data
    },
    transform(input) {
      if (isPreferencesResponse(input)) {
        cachePreferences(PREFERENCES_CACHE_KEY, input)
      }
      return input
    },
    onResponse({ response }) {
      if (!event) return
      for (const cookie of response.headers.getSetCookie?.() ?? []) {
        appendResponseHeader(event, 'set-cookie', cookie)
      }
    },
  })
  const { data, pending, error: rawError, refresh } = preferencesAsyncData

  const preferences = computed(() => data.value?.preferences)

  async function updatePreferences(payload: PreferencesUpdatePayload) {
    const result = await $fetch<{ preferences: UserPreferences }>('/api/bff/preferences', {
      method: 'PATCH',
      body: payload,
    })

    data.value = result
    cachePreferences(PREFERENCES_CACHE_KEY, result)
    return result
  }

  return {
    preferences,
    pending,
    error: computed(() => visibleAsyncError(data.value, rawError.value)),
    refresh,
    ready: preferencesAsyncData.then(() => undefined),
    updatePreferences,
    clear: clearPreferences,
  }
}
