// Rust str::trim uses Unicode White_Space, which excludes U+FEFF
const rustWhitespace = /^\p{White_Space}+|\p{White_Space}+$/gu

export function normalizeAdminSearch(value: string): string {
  return value.replace(rustWhitespace, '')
}
