const MAX_APP_LOGO_LENGTH = 2048
const URI_SCHEME_PATTERN = /^[A-Za-z][A-Za-z0-9+.-]*:/

function containsControlCharacters(value: string): boolean {
  for (const character of value) {
    const code = character.charCodeAt(0)
    if (code <= 0x1f || code === 0x7f) return true
  }

  return false
}

/**
 * Resolves the public application-logo configuration to a safe same-origin
 * asset path. Invalid cosmetic configuration disables the image rather than
 * falling back to a product-specific asset or producing an external URL.
 */
export function resolveAppLogo(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_APP_LOGO_LENGTH) {
    return ''
  }

  if (value.trim().length === 0 || /\s/.test(value)) {
    return ''
  }

  if (!value.startsWith('/') || value.startsWith('//') || URI_SCHEME_PATTERN.test(value)) {
    return ''
  }

  if (value.includes('\\') || value.includes('#') || containsControlCharacters(value)) {
    return ''
  }

  let decodedValue: string
  try {
    decodedValue = decodeURIComponent(value)
  }
  catch {
    return ''
  }

  if (containsControlCharacters(decodedValue) || /\s/.test(decodedValue) || decodedValue.includes('\\')) {
    return ''
  }

  const rawPathPart = value.split('?', 1)[0] ?? ''
  let decodedPathPart: string
  try {
    decodedPathPart = decodeURIComponent(rawPathPart)
  }
  catch {
    return ''
  }

  if (
    !decodedPathPart
    || decodedPathPart.startsWith('//')
    || decodedPathPart.split('/').some(segment => segment === '..')
  ) {
    return ''
  }

  try {
    const parsed = new URL(value, 'https://application.invalid')
    if (parsed.origin !== 'https://application.invalid' || parsed.protocol !== 'https:') {
      return ''
    }
  }
  catch {
    return ''
  }

  return value
}
