export type ThemeMode = 'light' | 'dark' | 'system'
export type ResolvedTheme = 'light' | 'dark'

export const DEFAULT_THEME: ThemeMode = 'light'

export function normalizeThemePreference(value: unknown): ThemeMode {
  if (value === 'dark' || value === 'system' || value === 'light') {
    return value
  }

  return DEFAULT_THEME
}

/**
 * Resolve the active class without replacing the user's stored preference.
 * For `system`, `resolvedValue` is the value already resolved by color-mode;
 * SSR falls back to Light because the operating-system preference is browser-only.
 */
export function resolveTheme(
  preference: ThemeMode | string | null | undefined,
  resolvedValue: ThemeMode | string | null | undefined = DEFAULT_THEME,
): ResolvedTheme {
  if (preference === 'dark') {
    return 'dark'
  }

  if (preference === 'system') {
    return resolvedValue === 'dark' ? 'dark' : 'light'
  }

  return 'light'
}
