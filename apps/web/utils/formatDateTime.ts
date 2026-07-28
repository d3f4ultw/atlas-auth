/**
 * Formats an ISO 8601 timestamp as a localized date+time string.
 *
 * Pure, side-effect free, no I/O, no logging, no external dependencies.
 *
 * - `hour12: false` is forced so the output uses 24-hour time
 *   (the rest of the app renders ISO timestamps this way, and it
 *   avoids hydration surprises between locales that do/don't flip
 *   the AM/PM suffix).
 * - Defaults to `en-US` locale with `dateStyle: 'medium'` and
 *   `timeStyle: 'short'`, matching the layout of the session and
 *   security pages.
 * - Defaults to the browser / WebView timezone when `options.timezone`
 *   is omitted. Callers that want a user-specific timezone should
 *   pass `resolveTimezone(preferences.timezone)` themselves so that
 *   the choice updates reactively when preferences change.
 * - Returns `'—'` for null / undefined / empty / unparseable input so
 *   the caller does not have to guard against missing data.
 *
 * Server-rendered output may differ from the client when no explicit
 * timezone is supplied, because each side sees its own system
 * timezone. The session and security pages therefore call
 * `resolveTimezone(preferences.timezone)` and pass the result in.
 */
export interface FormatDateTimeOptions {
  timezone?: string
  locale?: string
  dateStyle?: Intl.DateTimeFormatOptions['dateStyle']
  timeStyle?: Intl.DateTimeFormatOptions['timeStyle']
}

const DEFAULT_LOCALE = 'en-US'
const DEFAULT_DATE_STYLE: Intl.DateTimeFormatOptions['dateStyle'] = 'medium'
const DEFAULT_TIME_STYLE: Intl.DateTimeFormatOptions['timeStyle'] = 'short'
const EMPTY_PLACEHOLDER = '—'

export function formatDateTime(
  value: string | null | undefined,
  options?: FormatDateTimeOptions,
): string {
  if (value == null) return EMPTY_PLACEHOLDER

  const trimmed = value.trim()
  if (trimmed === '') return EMPTY_PLACEHOLDER

  const ms = Date.parse(trimmed)
  if (Number.isNaN(ms)) return EMPTY_PLACEHOLDER

  const locale = options?.locale ?? DEFAULT_LOCALE
  const dateStyle = options?.dateStyle ?? DEFAULT_DATE_STYLE
  const timeStyle = options?.timeStyle ?? DEFAULT_TIME_STYLE

  const formatOptions: Intl.DateTimeFormatOptions = {
    dateStyle,
    timeStyle,
    hour12: false,
  }

  if (options?.timezone) {
    formatOptions.timeZone = options.timezone
  }

  return new Intl.DateTimeFormat(locale, formatOptions).format(new Date(ms))
}
