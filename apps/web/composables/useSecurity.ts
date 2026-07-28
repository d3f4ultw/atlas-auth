export interface TwoFactorStatus {
  enabled: boolean
  totp_enrolled_at?: string
  recovery_codes_count: number
}

interface UseSecurityOptions {
  readonly immediate?: boolean
}

export function useSecurity(options: UseSecurityOptions = {}) {
  const { immediate = true } = options
  const { data, refresh, pending, error } = useFetch<TwoFactorStatus>('/api/bff/security/2fa-status', {
    key: 'security-two-factor-status',
    immediate,
  })

  async function fetch2faStatus() {
    return refresh()
  }

  return {
    status: data,
    pending,
    error,
    refresh,
    fetch2faStatus,
  }
}
