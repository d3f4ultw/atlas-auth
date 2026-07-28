/**
 * Formats an ISO timestamp as a short relative-time string in English.
 *
 * Pure, side-effect free, no I/O, no logging, no external dependencies.
 *
 * Buckets (relative to `now`, defaulting to `new Date()`):
 *   - null / undefined / empty / unparseable  -> 'Never'
 *   - delta < 0 (future)                       -> 'just now'
 *   - delta < 60 s                            -> 'just now'
 *   - delta < 60 min                          -> 'N minute(s) ago'
 *   - delta < 24 h                            -> 'N hour(s) ago'
 *   - delta < 48 h                            -> 'yesterday'
 *   - delta < 30 d                            -> 'N day(s) ago'
 *   - delta < 60 d                            -> 'N week(s) ago'
 *   - delta < 365 d                           -> 'N month(s) ago'
 *   - else                                    -> 'N year(s) ago'
 *
 * The `now` parameter is exposed for testability so callers do not have
 * to mock `Date`.
 */
export function formatRelativeTime(
  iso: string | null | undefined,
  now: Date = new Date(),
): string {
  if (iso == null) return 'Never'
  const trimmed = iso.trim()
  if (trimmed === '') return 'Never'

  const parsed = Date.parse(trimmed)
  if (Number.isNaN(parsed)) return 'Never'

  const deltaMs = now.getTime() - parsed
  // Future timestamps (clock skew, bad client) collapse to 'just now'
  // rather than reporting a negative duration.
  if (deltaMs < 0) return 'just now'

  const seconds = Math.floor(deltaMs / 1000)
  if (seconds < 60) return 'just now'

  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes} minute${minutes === 1 ? '' : 's'} ago`

  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} hour${hours === 1 ? '' : 's'} ago`

  const days = Math.floor(hours / 24)
  if (days < 2) return 'yesterday'
  if (days < 30) return `${days} day${days === 1 ? '' : 's'} ago`

  const weeks = Math.floor(days / 7)
  if (days < 60) return `${weeks} week${weeks === 1 ? '' : 's'} ago`

  const months = Math.floor(days / 30)
  if (days < 365) return `${months} month${months === 1 ? '' : 's'} ago`

  const years = Math.floor(days / 365)
  return `${years} year${years === 1 ? '' : 's'} ago`
}
