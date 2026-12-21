import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { mock, test } from 'node:test'

const transportUrl = new URL('../server/utils/authserver-transport.ts', import.meta.url).href
const authserverUrl = new URL('../server/utils/authserver.ts', import.meta.url).href

test('AuthServer transport stays on its configured origin and never replays redirected mutations', async (t) => {
  const previousAppEnv = process.env.APP_ENV
  const previousNuxtAppEnv = process.env.NUXT_APP_ENV
  const previousBaseUrl = process.env.NUXT_AUTH_SERVER_BASE_URL
  const previousLegacyBaseUrl = process.env.NUXT_AUTHSERVER_BASE_URL
  process.env.APP_ENV = 'development'

  let upstreamRequests = 0
  let redirectedRequests = 0
  let configuredBaseUrl: string
  const target = createServer((_request, response) => {
    redirectedRequests += 1
    response.end('unexpected redirect follow')
  }).listen(0, '127.0.0.1')
  const upstream = createServer((request, response) => {
    upstreamRequests += 1
    request.resume()
    if (request.url === '/slow') {
      setTimeout(() => {
        if (!response.destroyed) response.end()
      }, 100)
      return
    }
    if (request.url === '/close') {
      request.on('end', () => response.destroy())
      return
    }
    response.writeHead(307, { Location: `http://127.0.0.1:${(target.address() as { port: number }).port}/capture` })
    response.end()
  }).listen(0, '127.0.0.1')

  t.after(async () => {
    await Promise.all([
      new Promise<void>((resolve, reject) => upstream.close(error => error ? reject(error) : resolve())),
      new Promise<void>((resolve, reject) => target.close(error => error ? reject(error) : resolve())),
    ])
    if (previousAppEnv === undefined) delete process.env.APP_ENV
    else process.env.APP_ENV = previousAppEnv
    if (previousNuxtAppEnv === undefined) delete process.env.NUXT_APP_ENV
    else process.env.NUXT_APP_ENV = previousNuxtAppEnv
    if (previousBaseUrl === undefined) delete process.env.NUXT_AUTH_SERVER_BASE_URL
    else process.env.NUXT_AUTH_SERVER_BASE_URL = previousBaseUrl
    if (previousLegacyBaseUrl === undefined) delete process.env.NUXT_AUTHSERVER_BASE_URL
    else process.env.NUXT_AUTHSERVER_BASE_URL = previousLegacyBaseUrl
  })

  await Promise.all([once(target, 'listening'), once(upstream, 'listening')])
  const address = upstream.address()
  assert.ok(address && typeof address !== 'string')
  const baseUrl = `http://127.0.0.1:${address.port}`
  configuredBaseUrl = baseUrl
  process.env.NUXT_AUTH_SERVER_BASE_URL = baseUrl

  mock.module(authserverUrl, {
    namedExports: { getAuthServerBaseUrl: () => configuredBaseUrl },
  });
  (globalThis as typeof globalThis & { useRuntimeConfig: () => unknown }).useRuntimeConfig = () => ({
    appEnv: 'development',
    authServerBaseUrl: baseUrl,
    authServerCaFile: '',
  }) as never

  const { fetchAuthServer, closeAuthServerTransport } = await import(transportUrl)
  try {
    const response = await fetchAuthServer(`${baseUrl}/mutate`, {
      method: 'POST',
      body: 'synthetic mutation body',
      redirect: 'follow',
    })
    assert.equal(response.status, 307)
    assert.equal(upstreamRequests, 1)
    assert.equal(redirectedRequests, 0)
    await assert.rejects(fetchAuthServer(`${baseUrl}/reject-redirect`, { redirect: 'error' }))
    assert.equal(upstreamRequests, 2)
    assert.equal(redirectedRequests, 0)
    await assert.rejects(fetchAuthServer('http://127.0.0.1:9/private'))
    await assert.rejects(fetchAuthServer(`${baseUrl}/close`, { method: 'POST', body: 'uncertain mutation' }))
    assert.equal(upstreamRequests, 3)
    await assert.rejects(fetchAuthServer(`${baseUrl}/slow`, { signal: AbortSignal.timeout(25) }))
    assert.equal(upstreamRequests, 4)

    await closeAuthServerTransport()
    process.env.APP_ENV = 'production'
    configuredBaseUrl = baseUrl
    ;(globalThis as typeof globalThis & { useRuntimeConfig: () => unknown }).useRuntimeConfig = () => ({
      appEnv: 'production',
      authServerBaseUrl: configuredBaseUrl,
      authServerCaFile: '',
    }) as never
    await assert.rejects(fetchAuthServer(`${baseUrl}/must-not-dispatch`))
    assert.equal(upstreamRequests, 4)

    process.env.NUXT_APP_ENV = 'staging'
    process.env.NUXT_AUTH_SERVER_BASE_URL = 'https://api:3000'
    process.env.NUXT_AUTHSERVER_BASE_URL = 'http://127.0.0.1:3000'
    configuredBaseUrl = 'http://127.0.0.1:3000'
    await assert.rejects(fetchAuthServer(`${configuredBaseUrl}/must-not-dispatch`))
    assert.equal(upstreamRequests, 4)

    delete process.env.NUXT_AUTH_SERVER_BASE_URL
    process.env.NUXT_AUTHSERVER_BASE_URL = 'https://api:3000'
    configuredBaseUrl = 'https://api:3000'
    await assert.rejects(fetchAuthServer(`${configuredBaseUrl}/must-not-dispatch`))
    assert.equal(upstreamRequests, 4)
  } finally {
    await closeAuthServerTransport()
  }
})
