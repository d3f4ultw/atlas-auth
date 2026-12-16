export function createError(input) {
  return Object.assign(new Error(String(input.statusMessage)), input)
}
