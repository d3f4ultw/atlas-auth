import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { test } from 'node:test'
import {
  FAVICON_FETCH_TIMEOUT_MS,
  FAVICON_MAX_BYTES,
  loadFavicon,
} from '../../server/utils/favicon'

const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
const ICO = Buffer.from([0x00, 0x00, 0x01, 0x00])

async function withTempDirectory(run: (directory: string) => Promise<void>): Promise<void> {
  const directory = await mkdtemp(join(tmpdir(), 'atlas-favicon-'))
  try {
    await run(directory)
  }
  finally {
    await rm(directory, { recursive: true, force: true })
  }
}

function response(body: BodyInit | null, status: number, contentType?: string): Response {
  const headers = contentType ? { 'content-type': contentType } : undefined
  return new Response(body, { status, headers })
}

test('returns 404 when neither favicon source is configured', async () => {
  const result = await loadFavicon({ faviconFile: '', faviconUrl: '' })

  assert.deepEqual(result, { statusCode: 404, reason: 'not-configured' })
})

test('loads valid local ICO, PNG, GIF, JPEG, and WebP content by signature', async () => {
  const samples: Array<[string, Buffer, string]> = [
    ['favicon.ico', ICO, 'image/x-icon'],
    ['favicon.png', PNG, 'image/png'],
    ['favicon.gif', Buffer.from('GIF89a'), 'image/gif'],
    ['favicon.jpg', Buffer.from([0xff, 0xd8, 0xff]), 'image/jpeg'],
    ['favicon.webp', Buffer.from('RIFFxxxxWEBP'), 'image/webp'],
  ]

  for (const [filename, body, contentType] of samples) {
    await withTempDirectory(async (directory) => {
      const filePath = join(directory, filename)
      await writeFile(filePath, body)

      const result = await loadFavicon({ faviconFile: filePath })

      assert.equal(result.statusCode, 200)
      if (result.statusCode === 200) {
        assert.equal(result.contentType, contentType)
        assert.deepEqual(result.body, body)
      }
    })
  }
})

test('uses the local file first and does not fall back when the file is broken', async () => {
  await withTempDirectory(async (directory) => {
    const filePath = join(directory, 'favicon.ico')
    await writeFile(filePath, 'not an image')
    let remoteCalls = 0

    const result = await loadFavicon(
      { faviconFile: filePath, faviconUrl: 'https://example.test/favicon.png' },
      {
        fetchImpl: async () => {
          remoteCalls++
          return response(PNG, 200, 'image/png')
        },
      },
    )

    assert.deepEqual(result, { statusCode: 503, reason: 'local-invalid' })
    assert.equal(remoteCalls, 0)
  })
})

test('loads a remote HTTPS favicon with its accepted image MIME type', async () => {
  let requestedUrl: URL | undefined
  let requestedRedirect: RequestRedirect | undefined

  const result = await loadFavicon(
    { faviconUrl: 'https://example.test/favicon.png' },
    {
      fetchImpl: async (url, init) => {
        requestedUrl = url
        requestedRedirect = init?.redirect
        return response(PNG, 200, 'image/png; charset=binary')
      },
    },
  )

  assert.equal(result.statusCode, 200)
  assert.equal(requestedUrl?.protocol, 'https:')
  assert.equal(requestedRedirect, 'manual')
  if (result.statusCode === 200) {
    assert.equal(result.contentType, 'image/png')
    assert.deepEqual(result.body, PNG)
  }
})

test('rejects non-HTTPS remote URLs before making a request', async () => {
  let remoteCalls = 0

  const result = await loadFavicon(
    { faviconUrl: 'http://example.test/favicon.png' },
    {
      fetchImpl: async () => {
        remoteCalls++
        return response(PNG, 200, 'image/png')
      },
    },
  )

  assert.deepEqual(result, { statusCode: 503, reason: 'remote-invalid' })
  assert.equal(remoteCalls, 0)
})

test('rejects remote redirects and invalid MIME types', async () => {
  const redirect = await loadFavicon(
    { faviconUrl: 'https://example.test/redirect' },
    { fetchImpl: async () => response(null, 302) },
  )
  assert.deepEqual(redirect, { statusCode: 503, reason: 'remote-redirect' })

  const invalidMime = await loadFavicon(
    { faviconUrl: 'https://example.test/favicon' },
    { fetchImpl: async () => response('<html>not an image</html>', 200, 'text/html') },
  )
  assert.deepEqual(invalidMime, { statusCode: 503, reason: 'remote-mime' })
})

test('rejects oversized local and remote content', async () => {
  await withTempDirectory(async (directory) => {
    const filePath = join(directory, 'favicon.ico')
    await writeFile(filePath, Buffer.alloc(FAVICON_MAX_BYTES + 1, 0))

    const local = await loadFavicon({ faviconFile: filePath })
    assert.deepEqual(local, { statusCode: 503, reason: 'local-oversized' })
  })

  const remote = await loadFavicon(
    { faviconUrl: 'https://example.test/large.png' },
    {
      fetchImpl: async () => new Response(null, {
        status: 200,
        headers: {
          'content-type': 'image/png',
          'content-length': String(FAVICON_MAX_BYTES + 1),
        },
      }),
    },
  )
  assert.deepEqual(remote, { statusCode: 503, reason: 'remote-oversized' })
})

test('returns 503 for unavailable configured sources without exposing source values', async () => {
  const missingFile = '/private/branding/favicon.ico'
  const local = await loadFavicon({ faviconFile: missingFile })
  assert.deepEqual(local, { statusCode: 503, reason: 'local-unavailable' })
  assert.equal(JSON.stringify(local).includes(missingFile), false)

  const remoteUrl = 'https://private.example.test/favicon.png'
  const remote = await loadFavicon({ faviconUrl: remoteUrl }, {
    fetchImpl: async () => {
      throw new Error('upstream unavailable')
    },
  })
  assert.deepEqual(remote, { statusCode: 503, reason: 'remote-status' })
  assert.equal(JSON.stringify(remote).includes(remoteUrl), false)
})

test('enforces the bounded remote timeout', async () => {
  let aborted = false

  const result = await loadFavicon(
    { faviconUrl: 'https://example.test/slow.png' },
    {
      timeoutMs: 10,
      fetchImpl: async (_url, init) => new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          aborted = true
          reject(new Error('aborted'))
        }, { once: true })
      }),
    },
  )

  assert.deepEqual(result, { statusCode: 503, reason: 'remote-timeout' })
  assert.equal(aborted, true)
  assert.equal(FAVICON_FETCH_TIMEOUT_MS, 3_000)
})

test('defines one global static favicon link in Nuxt configuration', async () => {
  const source = await readFile(new URL('../../nuxt.config.ts', import.meta.url), 'utf8')

  assert.match(source, /app:\s*\{[\s\S]*?head:\s*\{[\s\S]*?link:\s*\[[\s\S]*?rel:\s*['"]icon['"][\s\S]*?href:\s*['"]\/favicon\.ico['"]/)
  assert.equal((source.match(/href:\s*['"]\/favicon\.ico['"]/g) ?? []).length, 1)
})
