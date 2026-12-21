// Rust str::trim uses Unicode White_Space, which excludes U+FEFF
const rustWhitespace = /^\p{White_Space}$/u

export function normalizeAdminSearch(value: string): string {
  let start = 0
  let end = value.length

  while (start < end && rustWhitespace.test(value[start]!)) start++
  while (end > start && rustWhitespace.test(value[end - 1]!)) end--

  return value.slice(start, end)
}
