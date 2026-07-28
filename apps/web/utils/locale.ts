export type SupportedWebLocale = 'en' | 'es'

export const SUPPORTED_WEB_LOCALES: readonly SupportedWebLocale[] = ['en', 'es']

export const DEFAULT_WEB_LOCALE: SupportedWebLocale = 'en'

export function normalizeWebLocale(value: unknown): SupportedWebLocale {
  if (value === 'en' || value === 'es') {
    return value
  }

  return DEFAULT_WEB_LOCALE
}

export function isSupportedWebLocale(value: unknown): value is SupportedWebLocale {
  return value === 'en' || value === 'es'
}
