/**
 * A completed async-data refetch may leave a superseded error ref populated
 * briefly while current data is already usable. UI consumers should only
 * expose the error while the resource has no current value.
 */
export function visibleAsyncError<T>(
  data: T | null | undefined,
  error: unknown,
): unknown {
  return data == null ? error : undefined
}
