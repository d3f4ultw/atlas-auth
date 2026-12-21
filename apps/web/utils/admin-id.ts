export function isAdminUuid(value: unknown): value is string {
  return typeof value === 'string' && value !== '00000000-0000-0000-0000-000000000000'
    && /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(value)
}
