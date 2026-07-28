import { randomUUID } from 'node:crypto'

export function genCorrelationId(): string {
  return randomUUID()
}

export function emitTiming(
  correlationId: string,
  span: string,
  startTime: number,
  extra?: Record<string, unknown>,
): void {
  const durationMs = Math.round((performance.now() - startTime) * 100) / 100
  console.log(JSON.stringify({
    event: span,
    correlationId,
    durationMs,
    timestamp: new Date().toISOString(),
    ...extra,
  }))
}
