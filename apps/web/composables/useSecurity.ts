import { appendResponseHeader } from 'h3'
import { visibleAsyncError } from '~/utils/async-state'

export interface TwoFactorStatus {
  enabled: boolean
  totp_enrolled_at?: string
  recovery_codes_count: number
}

export const TWO_FACTOR_STATUS_KEY = 'security-two-factor-status'

// Client-only memory cache for the current Nuxt app instance. This survives
// route-component teardown while remaining isolated from SSR requests and
// other users. It intentionally has no TTL: session transitions and security
// mutations explicitly clear it through clearTwoFactorStatus().
const twoFactorStatusCache = new Map<string, { data: TwoFactorStatus }>()

function isTwoFactorStatus(value: unknown): value is TwoFactorStatus {
  if (typeof value !== 'object' || value === null) return false

  const record = value as Record<string, unknown>
  const recoveryCodesCount = record.recovery_codes_count

  return typeof record.enabled === 'boolean'
    && (record.totp_enrolled_at === undefined || typeof record.totp_enrolled_at === 'string')
    && typeof recoveryCodesCount === 'number'
    && Number.isFinite(recoveryCodesCount)
    && Number.isInteger(recoveryCodesCount)
    && recoveryCodesCount >= 0
}

function cacheTwoFactorStatus(key: string, data: TwoFactorStatus): void {
  if (!import.meta.client) return
  twoFactorStatusCache.set(key, { data })
}

interface UseSecurityOptions {
  readonly immediate?: boolean
}

export function useSecurity(options: UseSecurityOptions = {}) {
  const { immediate = true } = options
  const event = useRequestEvent()
  const securityAsyncData = useFetch<TwoFactorStatus>('/api/bff/security/2fa-status', {
    key: TWO_FACTOR_STATUS_KEY,
    immediate,
    getCachedData(key, nuxtApp) {
      if (!import.meta.client) return undefined

      if (nuxtApp.isHydrating) {
        const payloadData = nuxtApp.payload.data[key]
        if (isTwoFactorStatus(payloadData)) {
          cacheTwoFactorStatus(key, payloadData)
          return payloadData
        }
      }

      const entry = twoFactorStatusCache.get(key)
      if (!entry) return undefined
      if (!isTwoFactorStatus(entry.data)) {
        twoFactorStatusCache.delete(key)
        return undefined
      }

      return entry.data
    },
    transform(input) {
      if (isTwoFactorStatus(input)) {
        cacheTwoFactorStatus(TWO_FACTOR_STATUS_KEY, input)
      }
      return input
    },
    onResponse({ response }) {
      if (!event) return
      for (const cookie of response.headers.getSetCookie?.() ?? []) {
        appendResponseHeader(event, 'set-cookie', cookie)
      }
    },
    onResponseError({ response }) {
      if (response?.status === 401) {
        clearTwoFactorStatus()
      }
    },
  })
  const {
    data,
    refresh: refreshAsyncData,
    pending,
    error: rawError,
  } = securityAsyncData

  async function forceRefreshStatus() {
    clearTwoFactorStatus()
    return refreshAsyncData()
  }

  return {
    status: data,
    pending,
    error: computed(() => visibleAsyncError(data.value, rawError.value)),
    refresh: forceRefreshStatus,
    fetch2faStatus: forceRefreshStatus,
    ready: securityAsyncData.then(() => undefined),
    clear: clearTwoFactorStatus,
  }
}

export function clearTwoFactorStatus(): void {
  twoFactorStatusCache.clear()
  clearNuxtData(TWO_FACTOR_STATUS_KEY)
}
