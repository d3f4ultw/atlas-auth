import { open } from 'node:fs/promises'

export const FAVICON_MAX_BYTES = 256 * 1024
export const FAVICON_FETCH_TIMEOUT_MS = 3_000

const ACCEPTED_REMOTE_MIME_TYPES = new Set([
  'image/x-icon',
  'image/vnd.microsoft.icon',
  'image/png',
  'image/gif',
  'image/jpeg',
  'image/webp',
])

type FaviconFailureStatus = 404 | 503

export type FaviconConfig = {
  readonly faviconFile?: unknown
  readonly faviconUrl?: unknown
}

export type FaviconResult =
  | {
      readonly statusCode: 200
      readonly body: Buffer
      readonly contentType: string
    }
  | {
      readonly statusCode: FaviconFailureStatus
      readonly reason:
        | 'not-configured'
        | 'local-unavailable'
        | 'local-invalid'
        | 'local-oversized'
        | 'remote-invalid'
        | 'remote-timeout'
        | 'remote-redirect'
        | 'remote-status'
        | 'remote-mime'
        | 'remote-oversized'
        | 'remote-invalid-body'
    }

export type FaviconFetch = (
  input: URL,
  init?: RequestInit,
) => Promise<Response>

export type FaviconLoadOptions = {
  readonly fetchImpl?: FaviconFetch
  readonly timeoutMs?: number
}

function configuredValue(value: unknown): string {
  return typeof value === 'string' ? value.trim() : ''
}

function failure(reason: Exclude<FaviconResult, { statusCode: 200 }>['reason']): FaviconResult {
  return {
    statusCode: reason === 'not-configured' ? 404 : 503,
    reason,
  }
}

function localContentType(body: Uint8Array): string | null {
  if (body.length >= 4 && body[0] === 0 && body[1] === 0 && body[2] === 1 && body[3] === 0) {
    return 'image/x-icon'
  }

  if (
    body.length >= 8
    && body[0] === 0x89
    && body[1] === 0x50
    && body[2] === 0x4e
    && body[3] === 0x47
    && body[4] === 0x0d
    && body[5] === 0x0a
    && body[6] === 0x1a
    && body[7] === 0x0a
  ) {
    return 'image/png'
  }

  if (
    body.length >= 6
    && String.fromCharCode(body[0]!, body[1]!, body[2]!, body[3]!, body[4]!, body[5]!)
      .match(/^GIF(?:87a|89a)$/)
  ) {
    return 'image/gif'
  }

  if (body.length >= 3 && body[0] === 0xff && body[1] === 0xd8 && body[2] === 0xff) {
    return 'image/jpeg'
  }

  if (
    body.length >= 12
    && String.fromCharCode(body[0]!, body[1]!, body[2]!, body[3]!) === 'RIFF'
    && String.fromCharCode(body[8]!, body[9]!, body[10]!, body[11]!) === 'WEBP'
  ) {
    return 'image/webp'
  }

  return null
}

async function readLocalFile(filePath: string): Promise<Buffer | FaviconResult> {
  let fileHandle: Awaited<ReturnType<typeof open>> | undefined

  try {
    fileHandle = await open(filePath, 'r')
    const stats = await fileHandle.stat()

    if (stats.size === 0) return failure('local-invalid')
    if (stats.size > FAVICON_MAX_BYTES) return failure('local-oversized')

    const body = Buffer.alloc(stats.size)
    let offset = 0

    while (offset < body.length) {
      const { bytesRead } = await fileHandle.read(body, offset, body.length - offset, offset)
      if (bytesRead === 0) return failure('local-unavailable')
      offset += bytesRead
    }

    return body
  }
  catch {
    return failure('local-unavailable')
  }
  finally {
    await fileHandle?.close().catch(() => undefined)
  }
}

async function readRemoteBody(response: Response): Promise<Buffer | FaviconResult> {
  if (response.headers.has('content-length')) {
    const contentLength = Number(response.headers.get('content-length'))
    if (!Number.isFinite(contentLength) || contentLength < 0 || contentLength > FAVICON_MAX_BYTES) {
      return failure('remote-oversized')
    }
  }

  if (!response.body) return failure('remote-invalid-body')

  const reader = response.body.getReader()
  const chunks: Buffer[] = []
  let totalBytes = 0

  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break

      totalBytes += value.byteLength
      if (totalBytes > FAVICON_MAX_BYTES) {
        await reader.cancel()
        return failure('remote-oversized')
      }

      chunks.push(Buffer.from(value))
    }
  }
  catch {
    return failure('remote-invalid-body')
  }

  if (totalBytes === 0) return failure('remote-invalid-body')
  return Buffer.concat(chunks, totalBytes)
}

async function loadRemoteFavicon(
  urlValue: string,
  options: FaviconLoadOptions,
): Promise<FaviconResult> {
  let url: URL

  try {
    url = new URL(urlValue)
  }
  catch {
    return failure('remote-invalid')
  }

  if (url.protocol !== 'https:') return failure('remote-invalid')

  const fetchImpl = options.fetchImpl ?? fetch
  const controller = new AbortController()
  const timeout = setTimeout(
    () => controller.abort(),
    options.timeoutMs ?? FAVICON_FETCH_TIMEOUT_MS,
  )

  let response: Response
  try {
    response = await fetchImpl(url, {
      redirect: 'manual',
      signal: controller.signal,
    })
  }
  catch {
    return failure(controller.signal.aborted ? 'remote-timeout' : 'remote-status')
  }
  finally {
    clearTimeout(timeout)
  }

  if (response.status >= 300 && response.status < 400) return failure('remote-redirect')
  if (!response.ok) return failure('remote-status')

  const contentType = response.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase()
  if (!contentType || !ACCEPTED_REMOTE_MIME_TYPES.has(contentType)) {
    return failure('remote-mime')
  }

  const body = await readRemoteBody(response)
  if (!Buffer.isBuffer(body)) return body

  return {
    statusCode: 200,
    body,
    contentType,
  }
}

export async function loadFavicon(
  config: FaviconConfig,
  options: FaviconLoadOptions = {},
): Promise<FaviconResult> {
  const filePath = configuredValue(config.faviconFile)
  if (filePath) {
    const body = await readLocalFile(filePath)
    if (!Buffer.isBuffer(body)) return body

    const contentType = localContentType(body)
    if (!contentType) return failure('local-invalid')

    return {
      statusCode: 200,
      body,
      contentType,
    }
  }

  const url = configuredValue(config.faviconUrl)
  if (!url) return failure('not-configured')

  return loadRemoteFavicon(url, options)
}
