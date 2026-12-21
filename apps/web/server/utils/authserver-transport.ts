import { readFileSync } from 'node:fs'
import { checkServerIdentity, type PeerCertificate } from 'node:tls'
import { Agent, fetch as undiciFetch } from 'undici'
import { getAuthServerBaseUrl } from './authserver'

const productionOrigin = 'https://api:3000'
const allowedStagingHttpOrigin = 'http://timing-api:3000'
const maxCaBundleBytes = 256 * 1024

let dispatcher: Agent | undefined
let dispatcherKey: string | undefined

function configurationError(): never {
  throw new Error('AuthServer transport configuration is invalid')
}

function resolveTransportConfig() {
  const runtimeConfig = useRuntimeConfig()
  const baseUrl = getAuthServerBaseUrl()
  let url: URL

  try {
    url = new URL(baseUrl)
  } catch {
    return configurationError()
  }

  if (
    url.username || url.password || url.pathname !== '/' || url.search || url.hash
    || !url.hostname || !url.port
  ) {
    return configurationError()
  }

  const productionSelected = process.env.APP_ENV === 'production'
    || process.env.NUXT_APP_ENV === 'production'
    || runtimeConfig.appEnv === 'production'
  const appEnv = String(runtimeConfig.appEnv || process.env.APP_ENV || process.env.NUXT_APP_ENV || '')
  const caFile = String(runtimeConfig.authServerCaFile || '')

  if (
    productionSelected
    && (
      baseUrl !== productionOrigin
      || process.env.NUXT_AUTH_SERVER_BASE_URL !== productionOrigin
      || Boolean(process.env.NUXT_AUTHSERVER_BASE_URL)
      || [process.env.APP_ENV, process.env.NUXT_APP_ENV]
        .some(selector => selector !== undefined && selector !== 'production')
    )
  ) return configurationError()
  if (productionSelected && !caFile) return configurationError()

  if (url.protocol === 'http:') {
    const developmentHttp = appEnv === 'development'
    const isolatedTimingHttp = appEnv === 'staging' && baseUrl === allowedStagingHttpOrigin
    if (productionSelected || (!developmentHttp && !isolatedTimingHttp)) return configurationError()
  } else if (url.protocol !== 'https:') {
    return configurationError()
  }

  if (url.protocol === 'https:' && !caFile) return configurationError()
  return { url, caFile, productionSelected }
}

function createScopedDispatcher(url: URL, caFile: string): Agent {
  let caBundle: Buffer
  try {
    caBundle = readFileSync(caFile)
  } catch {
    return configurationError()
  }
  if (
    caBundle.byteLength === 0 || caBundle.byteLength > maxCaBundleBytes
    || !/^\s*-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----\s*$/u.test(caBundle.toString('utf8'))
  ) {
    return configurationError()
  }

  const hostname = url.hostname
  return new Agent({
    connections: 16,
    connect: {
      ca: caBundle,
      rejectUnauthorized: true,
      checkServerIdentity: (host, certificate) => {
        const peerCertificate = certificate as PeerCertificate
        const dnsNames = (peerCertificate.subjectaltname ?? '')
          .split(',')
          .map(name => name.trim())
          .filter(name => name.startsWith('DNS:'))
        if (!dnsNames.includes(`DNS:${hostname}`)) {
          return new Error('AuthServer certificate DNS SAN mismatch')
        }
        return checkServerIdentity(host, { ...peerCertificate, subject: {} })
      },
    },
  })
}

function getDispatcher(url: URL, caFile: string): Agent {
  const key = `${url.origin}\0${caFile}`
  if (dispatcher && dispatcherKey !== key) return configurationError()
  if (!dispatcher) {
    dispatcher = url.protocol === 'https:'
      ? createScopedDispatcher(url, caFile)
      : new Agent({ connections: 16 })
    dispatcherKey = key
  }
  return dispatcher
}

export async function fetchAuthServer(input: string | URL, init: RequestInit = {}): Promise<Response> {
  const { url: configuredUrl, caFile } = resolveTransportConfig()
  let requestUrl: URL
  try {
    requestUrl = new URL(input)
  } catch {
    return configurationError()
  }
  if (
    requestUrl.origin !== configuredUrl.origin
    || requestUrl.username || requestUrl.password || requestUrl.hash
  ) return configurationError()

  const { dispatcher: callerDispatcher, ...requestInit } = init as RequestInit & { dispatcher?: unknown }
  if (callerDispatcher !== undefined) return configurationError()

  const activeDispatcher = getDispatcher(configuredUrl, caFile)
  return await undiciFetch(requestUrl, {
    ...requestInit,
    redirect: requestInit.redirect === 'error' ? 'error' : 'manual',
    dispatcher: activeDispatcher,
  } as unknown as Parameters<typeof undiciFetch>[1]) as unknown as Response
}

export async function closeAuthServerTransport(): Promise<void> {
  const activeDispatcher = dispatcher
  dispatcher = undefined
  dispatcherKey = undefined
  if (activeDispatcher) await activeDispatcher.close()
}
