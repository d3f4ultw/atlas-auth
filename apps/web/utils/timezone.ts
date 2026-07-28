/**
 * IANA timezone helpers.
 *
 * Pure, side-effect free, no I/O, no logging, no external dependencies.
 *
 * The whole file is built on top of the platform `Intl` API, which is
 * available in every modern browser, Node.js (since v13), and Tauri's
 * Chromium WebView — so the same code runs on client, server, and
 * desktop without changes.
 */

/**
 * Returns the browser / WebView / Node process timezone, e.g.
 * `'America/New_York'`. Falls back to `'UTC'` if the runtime cannot
 * resolve a timezone (rare, but possible in stripped-down embedding
 * environments).
 */
function detectBrowserTimezone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone
  }
  catch {
    return 'UTC'
  }
}

/**
 * Returns `true` if `timezone` is a string that the platform `Intl`
 * implementation accepts as an IANA timezone identifier.
 *
 * Validation strategy: ask `Intl.DateTimeFormat` to format with the
 * candidate timezone. Any invalid identifier throws a `RangeError`,
 * which we translate to `false`. This catches typos like
 * `'America/NewYork'`, `'Atlantis/Atlantis'`, or empty strings without
 * us having to ship our own timezone database.
 */
export function isValidIanaTimezone(timezone: string): boolean {
  if (typeof timezone !== 'string' || timezone.trim() === '') return false
  try {
    // Throws RangeError for invalid IANA names across all major engines.
    new Intl.DateTimeFormat(undefined, { timeZone: timezone })
    return true
  }
  catch {
    return false
  }
}

/**
 * Resolves a user-saved timezone preference to a concrete IANA string
 * the `Intl.DateTimeFormat` API can consume.
 *
 * Fallback chain:
 *   1. `'auto'` (and any other explicit placeholder) → browser / WebView TZ
 *   2. Valid IANA string the user actually saved  → use it
 *   3. Anything else (stale, corrupted, malformed) → browser / WebView TZ
 *   4. Last resort                              → `'UTC'`
 *
 * The function is pure and must remain so: callers may invoke it on
 * every render to react to preference changes.
 */
export function resolveTimezone(userTimezone?: string | null): string {
  if (userTimezone === 'auto') {
    return detectBrowserTimezone()
  }

  if (typeof userTimezone === 'string' && isValidIanaTimezone(userTimezone)) {
    return userTimezone
  }

  const browser = detectBrowserTimezone()
  if (browser && isValidIanaTimezone(browser)) {
    return browser
  }

  return 'UTC'
}
