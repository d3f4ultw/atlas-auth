/**
 * Parses a session `user_agent` string into OS, browser, and device type.
 *
 * Pure, side-effect free, no I/O, no logging, no external dependencies.
 *
 * Behavior:
 *   - null / undefined / empty / whitespace-only UA
 *       -> { os: 'Unknown OS', browser: 'Unknown browser', deviceType: 'unknown' }
 *   - Browser detection runs before OS so Chromium-based browsers with the
 *     same `AppleWebKit/...` skeleton (Edge, Opera, Brave, Samsung) report
 *     the correct name; OS is matched after the browser name is resolved.
 *   - Browser version is the leading numeric segment after the browser
 *     token (`Chrome/120.0.0.0` -> `120`). When no version is present, the
 *     name is returned without a version.
 *   - OS version is the leading numeric segment after the OS token
 *     (`Mac OS X 10_15_7` -> `10`, `Android 13` -> `13`).
 *   - deviceType prefers the most specific signal: `iPad` -> `tablet`,
 *     `iPhone` / `iPod` -> `mobile`, `Android` + `Mobile` -> `mobile`,
 *     `Android` alone -> `tablet`. Otherwise `desktop`.
 */
export interface ParsedUserAgent {
  os: string
  browser: string
  deviceType: 'desktop' | 'mobile' | 'tablet' | 'unknown'
}

const UNKNOWN: ParsedUserAgent = {
  os: 'Unknown OS',
  browser: 'Unknown browser',
  deviceType: 'unknown',
}

export function parseSessionUserAgent(
  ua: string | null | undefined,
): ParsedUserAgent {
  if (ua == null) return { ...UNKNOWN }
  const trimmed = ua.trim()
  if (trimmed === '') return { ...UNKNOWN }

  const browser = detectBrowser(trimmed)
  const os = detectOs(trimmed)
  const deviceType = detectDeviceType(trimmed)
  return { os, browser, deviceType }
}

// ─────────────────────────────────────────────────────────────
// Browser detection
// ─────────────────────────────────────────────────────────────

function detectBrowser(ua: string): string {
  // Order matters: Chromium-derivatives that share the AppleWebKit + Chrome
  // skeleton must be matched before the generic Chrome / Safari fallback.
  if (/\bEdg(?:e|A|iOS)?\//.test(ua)) {
    return withVersion(ua, /Edg(?:e|A|iOS)?\/(\d+)/, 'Edge')
  }
  if (/\bVivaldi\//.test(ua)) {
    return withVersion(ua, /Vivaldi\/(\d+)/, 'Vivaldi')
  }
  if (/\bYaBrowser\//.test(ua)) {
    return withVersion(ua, /YaBrowser\/(\d+)/, 'Yandex Browser')
  }
  if (/\bOPR\/|\bOpera\b/.test(ua)) {
    return withVersion(ua, /OPR\/(\d+)/, 'Opera')
  }
  if (/\bDdg\//.test(ua)) {
    return withVersion(ua, /Ddg\/(\d+)/, 'DuckDuckGo Privacy Browser')
  }
  if (/\bSamsungBrowser\//.test(ua)) {
    return withVersion(ua, /SamsungBrowser\/(\d+)/, 'Samsung Internet')
  }
  if (/\bBrave\//.test(ua)) {
    return withVersion(ua, /Brave\/(\d+)/, 'Brave')
  }
  // Firefox must be matched before Chrome because the iOS Firefox token
  // (`FxiOS/`) shares the `Safari/` family with WebKit browsers.
  if (/\bFirefox\/|\bFxiOS\//.test(ua)) {
    return withVersion(ua, /Firefox\/(\d+)|FxiOS\/(\d+)/, 'Firefox')
  }
  if (/\bHeadlessChrome\//.test(ua)) {
    return withVersion(ua, /HeadlessChrome\/(\d+)/, 'Chrome')
  }
  // Standalone Chromium (not Chrome — no `Chrome/` token).
  if (/\bChromium\//.test(ua)) {
    return withVersion(ua, /Chromium\/(\d+)/, 'Chromium')
  }
  if (/\bChrome\/|\bCriOS\//.test(ua)) {
    return withVersion(ua, /Chrome\/(\d+)|CriOS\/(\d+)/, 'Chrome')
  }
  if (/\bEdgiOS\//.test(ua)) {
    return withVersion(ua, /EdgiOS\/(\d+)/, 'Edge')
  }
  if (/\bOPiOS\//.test(ua)) {
    return withVersion(ua, /OPiOS\/(\d+)/, 'Opera')
  }
  // Safari is the AppleWebKit-only family; it should never carry a Chrome
  // / Edg / OPR token.
  if (/AppleWebKit\/.*Safari\//.test(ua) && !/\bChrome\b|\bChromium\b|\bCriOS\b/.test(ua)) {
    return withVersion(ua, /Version\/(\d+)/, 'Safari')
  }
  if (/\bMSIE\b|\bTrident\//.test(ua)) {
    return withVersion(ua, /MSIE (\d+)|rv:(\d+)/, 'Internet Explorer')
  }
  if (/\bUCBrowser\//.test(ua)) {
    return withVersion(ua, /UCBrowser\/(\d+)/, 'UCBrowser')
  }
  return 'Unknown browser'
}

function withVersion(ua: string, re: RegExp, name: string): string {
  const m = ua.match(re)
  if (!m) return name
  const version = m[1] || m[2]
  return version ? `${name} ${version}` : name
}

// ─────────────────────────────────────────────────────────────
// OS detection
// ─────────────────────────────────────────────────────────────

const WINDOWS_NT_MAP: Record<string, string> = {
  '10.0': 'Windows 10',
  '6.3': 'Windows 8.1',
  '6.2': 'Windows 8',
  '6.1': 'Windows 7',
  '6.0': 'Windows Vista',
  '5.1': 'Windows XP',
  '5.2': 'Windows XP',
}

function detectOs(ua: string): string {
  // iOS / iPadOS
  if (/\biPhone\b|\biPod\b/.test(ua)) {
    return withOsVersion(ua, /OS (\d+)[_.]\d+/, 'iOS')
  }
  if (/\biPad\b/.test(ua)) {
    return withOsVersion(ua, /OS (\d+)[_.]\d+/, 'iPadOS')
  }
  // HarmonyOS (must precede Android — some HarmonyOS UAs also mention Android)
  if (/\bHarmonyOS\b/.test(ua)) {
    return withOsVersion(ua, /HarmonyOS (\d+)/, 'HarmonyOS')
  }
  // Android (must precede generic Linux)
  if (/\bAndroid\b/.test(ua)) {
    return withOsVersion(ua, /Android (\d+)/, 'Android')
  }
  // Windows
  const ntMatch = ua.match(/Windows NT (\d+\.\d+)/)
  if (ntMatch) {
    const ntVersion = ntMatch[1] ?? ''
    return WINDOWS_NT_MAP[ntVersion] || `Windows (NT ${ntVersion})`
  }
  if (/\bWindows\b/.test(ua)) return 'Windows'
  // macOS
  if (/\bMac OS X\b|\bMacintosh\b/.test(ua)) {
    return withOsVersion(ua, /Mac OS X (\d+)[_.]\d+/, 'macOS')
  }
  // Chrome OS
  if (/\bCrOS\b/.test(ua)) {
    return withOsVersion(ua, /CrOS [^ ]+ (\d+)/, 'Chrome OS')
  }
  // Linux (after Android / Chrome OS)
  if (/\bLinux\b/.test(ua)) return 'Linux'
  // BSD variants (after Linux — no cross-contamination with Linux UAs)
  if (/\bFreeBSD\b/.test(ua)) return 'FreeBSD'
  if (/\bOpenBSD\b/.test(ua)) return 'OpenBSD'
  if (/\bNetBSD\b/.test(ua)) return 'NetBSD'
  return 'Unknown OS'
}

function withOsVersion(ua: string, re: RegExp, name: string): string {
  const m = ua.match(re)
  if (!m || !m[1]) return name
  return `${name} ${m[1]}`
}

// ─────────────────────────────────────────────────────────────
// Device type detection
// ─────────────────────────────────────────────────────────────

function detectDeviceType(ua: string): ParsedUserAgent['deviceType'] {
  if (/\biPad\b/.test(ua)) return 'tablet'
  if (/\biPhone\b|\biPod\b|\bMobile\b/.test(ua)) return 'mobile'
  if (/\bAndroid\b/.test(ua)) return 'tablet'
  return 'desktop'
}
