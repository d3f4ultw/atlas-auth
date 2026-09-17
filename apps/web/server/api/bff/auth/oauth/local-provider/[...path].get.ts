import {
  createError,
  getRouterParam,
  getRequestURL,
  setResponseHeader,
  setResponseStatus,
} from 'h3'

function providerBaseUrl(): URL {
  const config = useRuntimeConfig()
  if (!['development', 'test'].includes(String(config.appEnv).toLowerCase())) {
    throw createError({ statusCode: 404, statusMessage: 'Not Found' })
  }
  const raw = String(config.localOAuthProviderBaseUrl || '')
  let parsed: URL
  try {
    parsed = new URL(raw)
  } catch {
    throw createError({ statusCode: 404, statusMessage: 'Not Found' })
  }
  if (parsed.protocol !== 'http:' || !['local-oauth-provider', 'localhost', 'host.containers.internal'].includes(parsed.hostname)) {
    throw createError({ statusCode: 404, statusMessage: 'Not Found' })
  }
  return parsed
}

export default defineEventHandler(async (event) => {
  const base = providerBaseUrl()
  const path = getRouterParam(event, 'path')
  if (path !== 'health' && path !== 'oauth/authorize') {
    throw createError({ statusCode: 404, statusMessage: 'Not Found' })
  }

  const target = new URL('/' + path, base)
  target.search = getRequestURL(event).search
  const upstream = await fetch(target, {
    headers: { Accept: 'application/json' },
    redirect: 'manual',
    signal: AbortSignal.timeout(10_000),
  })

  setResponseStatus(event, upstream.status)
  for (const header of ['cache-control', 'content-type', 'location']) {
    const value = upstream.headers.get(header)
    if (value) setResponseHeader(event, header, value)
  }
  if (upstream.status >= 300 && upstream.status < 400) return ''
  return await upstream.text()
})
