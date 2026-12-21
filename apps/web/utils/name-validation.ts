export const NAME_PART_MAX_CODE_POINTS = 100

/** Shared registration/edit contract; Rust remains authoritative. */
export function normalizeRequiredNamePart(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  return trimmed && Array.from(trimmed).length <= NAME_PART_MAX_CODE_POINTS
    ? trimmed
    : undefined
}
