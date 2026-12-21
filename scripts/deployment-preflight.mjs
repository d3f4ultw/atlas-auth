import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const APPROVED_TURNSTILE_VERIFY_URL =
  'https://challenges.cloudflare.com/turnstile/v0/siteverify'

/**
 * Parse the rendered Compose document without adding a YAML dependency to the
 * deployment host. Docker Compose emits JSON when requested; podman-compose
 * commonly emits canonical YAML, so the small fallback parser below handles
 * the mapping/list subset used by `compose config`.
 */
export function parseComposeConfig(source) {
  const text = String(source)
  if (text.trimStart().startsWith('{')) {
    return JSON.parse(text)
  }
  return parseYamlDocument(text)
}

/**
 * Validate the effective production Compose configuration and service
 * environments. The returned errors intentionally contain only variable and
 * service names; secret values are never included.
 */
export function validateDeployment({
  composeConfig,
  composeFile,
  apiEnvFile,
  webEnvFile,
  expectedWebPort,
  apiReplicas = '1',
}) {
  const errors = []
  const add = (message) => errors.push(message)

  if (apiEnvFile && !fs.existsSync(apiEnvFile)) {
    add('the production API environment file is missing')
  }
  if (webEnvFile && !fs.existsSync(webEnvFile)) {
    add('the production Web environment file is missing')
  }

  let rendered
  try {
    rendered = typeof composeConfig === 'string'
      ? parseComposeConfig(composeConfig)
      : composeConfig
  }
  catch {
    add('rendered Compose configuration could not be parsed')
    return { errors }
  }

  if (!isRecord(rendered?.services)) {
    add('rendered Compose configuration must contain a services mapping')
    return { errors }
  }

  const services = rendered.services
  const web = services.web
  const api = services.api
  if (!isRecord(web)) add('rendered Compose configuration must define the web service')
  if (!isRecord(api)) add('rendered Compose configuration must define the api service')
  if (!isRecord(web) || !isRecord(api)) return { errors }

  const composeDirectory = composeFile ? path.dirname(path.resolve(composeFile)) : undefined
  if (!composeDirectory) {
    add('the production Compose file path is required to validate service environment files')
  } else {
    validateServiceEnvFile('api', api, apiEnvFile, composeDirectory, add)
    validateServiceEnvFile('web', web, webEnvFile, composeDirectory, add)
  }

  // `podman-compose config` keeps env_file entries as references instead of
  // expanding their values. Materialize the same operator-supplied files only
  // after their service references match, then apply explicit Compose
  // environment entries last to preserve runtime precedence.
  web.environment = mergeEffectiveEnvironment(web.environment, webEnvFile)
  api.environment = mergeEffectiveEnvironment(api.environment, apiEnvFile)

  const expectedPort = String(expectedWebPort ?? '').trim()
  if (!/^\d+$/.test(expectedPort) || Number(expectedPort) < 1 || Number(expectedPort) > 65535) {
    add('the expected Web host port is invalid')
  }

  const webPorts = publishedPorts(web)
  if (webPorts.length === 0) {
    add('the web service must publish the configured Web host port')
  }
  for (const port of webPorts) {
    if (port.published !== expectedPort) {
      add('the web service has a host-published port different from DEPLOYMENT_WEB_HOST_PORT')
    }
    if (port.target !== '3001') {
      add('the web service must publish only container port 3001')
    }
  }

  for (const [serviceName, service] of Object.entries(services)) {
    if (!isRecord(service)) continue
    if (serviceName !== 'web' && publishedPorts(service).length > 0) {
      add(`${serviceName} must not publish a host port; only Web may be edge-published`)
    }
    if (usesHostNetwork(service)) {
      add(`${serviceName} must not use host networking in the production Compose topology`)
    }
  }

  if (hasPublicRoutingMetadata(api) || hasPublicNetworkName(api)) {
    add('the api service contains public ingress/routing metadata')
  }

  const configuredReplicas = deploymentReplicas(api)
  if (configuredReplicas !== undefined && configuredReplicas !== 1) {
    add('the api service must configure exactly one replica')
  }
  if (String(apiReplicas).trim() !== '1') {
    add('DEPLOYMENT_API_REPLICAS must be exactly 1 for the process-local rate limiter')
  }

  const sharedNetworks = intersection(serviceNetworks(web), serviceNetworks(api))
  if (sharedNetworks.length === 0) {
    add('web and api must share an explicit private Compose network')
  }

  requireExact('api', api, 'APP_ENV', 'production', add)
  requireExact('web', web, 'APP_ENV', 'production', add)
  for (const selector of ['NUXT_APP_ENV', 'NODE_ENV']) {
    if (hasEnvironmentKey(web, selector) && textValue(environmentValue(web, selector)) !== 'production') {
      add(`web.${selector} conflicts with the required production APP_ENV`)
    }
  }
  requireExact('api', api, 'REDIS_ENABLED', 'false', add)
  requireExact('api', api, 'OPENAPI_ENABLED', 'false', add)
  requireExact('api', api, 'OPENAPI_SWAGGER_UI_ENABLED', 'false', add)
  requireExact('api', api, 'AUTH_CLIENT_IP_MODE', 'trusted-header', add)
  requireExact('web', web, 'NUXT_CLIENT_IP_MODE', 'trusted-header', add)
  requireBoolean('api', api, 'GOOGLE_OAUTH_ENABLED', add)
  requireBoolean('api', api, 'TURNSTILE_ENABLED', add)

  requireTrustedCidrs('api', api, 'AUTH_TRUSTED_BFF_CIDRS', add)
  requireTrustedCidrs('web', web, 'NUXT_TRUSTED_INGRESS_CIDRS', add)

  for (const key of [
    'DATABASE_URL',
    'JWT_ACCESS_SECRET',
    'TOTP_ENCRYPTION_KEY',
    'EMAIL_OUTBOX_ENCRYPTION_KEY',
  ]) {
    requireSecretFile('api', api, key, add)
  }
  for (const key of [
    'EMAIL_VERIFICATION_HEX_CUTOVER_AT',
    'CORS_ALLOWED_ORIGINS',
  ]) {
    requireValue('api', api, key, add)
  }
  for (const key of ['NUXT_SECRET', 'NUXT_WEB_DB_URL']) {
    requireSecretFile('web', web, key, add)
  }
  for (const key of ['NUXT_AUTH_SERVER_BASE_URL', 'NUXT_PUBLIC_WEB_URL', 'AUTH_ORIGIN']) {
    requireValue('web', web, key, add)
  }
  for (const alias of ['NUXT_API_BASE_URL', 'NUXT_AUTHSERVER_BASE_URL']) {
    if (hasEnvironmentKey(web, alias)) add(`web.${alias} is a legacy API origin alias and must not be set in production`)
  }
  for (const key of [
    'REDIS_URL',
    'SMTP_USER',
    'SMTP_PASS',
    'GOOGLE_CLIENT_SECRET',
    'TURNSTILE_SECRET_KEY',
  ]) {
    validateOptionalSecretFileSource('api', api, key, add)
  }
  validateOptionalSecretFileSource('web', web, 'WEB_DATABASE_URL', add)
  requireCookieName('web', web, 'NUXT_AUTH_CHALLENGE_COOKIE_NAME', add)
  requireCookieName('web', web, 'NUXT_SENSITIVE_REAUTH_COOKIE_NAME', add)
  const challengeCookieName = textValue(environmentValue(web, 'NUXT_AUTH_CHALLENGE_COOKIE_NAME')).trim()
  const sensitiveReauthCookieName = textValue(environmentValue(web, 'NUXT_SENSITIVE_REAUTH_COOKIE_NAME')).trim()
  if (!isUnset(challengeCookieName)
    && !isUnset(sensitiveReauthCookieName)
    && challengeCookieName === sensitiveReauthCookieName) {
    add('web.NUXT_SENSITIVE_REAUTH_COOKIE_NAME must differ from NUXT_AUTH_CHALLENGE_COOKIE_NAME')
  }

  const emailProvider = textValue(environmentValue(api, 'EMAIL_PROVIDER'))
  if (!['disabled', 'smtp'].includes(emailProvider)) {
    add('api.EMAIL_PROVIDER must be explicitly disabled or smtp in production; log is forbidden')
  }

  validateWebAndApiRelationship(web, api, add)
  validateGoogle(api, web, add)
  validateTurnstile(api, add)
  validateCutover(api, add)
  validateTransportFiles(api, web, add)
  const healthcheckText = JSON.stringify(api.healthcheck ?? '').toLowerCase()
  if (/http:\/\/(?:api|localhost|127\.0\.0\.1):3000\b/u.test(healthcheckText)) add('api healthcheck must not use plaintext HTTP for the AuthServer listener')

  return { errors }
}

export function resolveCaMount({ composeConfig, composeFile, apiEnvFile, webEnvFile, expectedWebPort, apiReplicas }) {
  const rendered = typeof composeConfig === 'string' ? parseComposeConfig(composeConfig) : composeConfig
  const validation = validateDeployment({ composeConfig: rendered, composeFile, apiEnvFile, webEnvFile, expectedWebPort, apiReplicas })
  if (validation.errors.length) throw new Error('deployment configuration is invalid')
  const target = textValue(environmentValue(rendered.services.web, 'NUXT_AUTH_SERVER_CA_FILE')).trim()
  if (!target || !path.posix.isAbsolute(target)) throw new Error('configured Web CA runtime path is invalid')
  const mount = normalizedMounts(rendered?.services?.web).find(item => item.target === target && item.readOnly)
  if (!mount || typeof mount.source !== 'string' || !path.isAbsolute(mount.source)) throw new Error('effective Web CA mount is unavailable')
  return { source: mount.source, target }
}

function validateWebAndApiRelationship(web, api, add) {
  const publicWebUrl = parseUrl(environmentValue(web, 'NUXT_PUBLIC_WEB_URL'))
  const authOrigin = parseUrl(environmentValue(web, 'AUTH_ORIGIN'))
  const apiBaseUrl = parseUrl(environmentValue(web, 'NUXT_AUTH_SERVER_BASE_URL'))

  if (!publicWebUrl || publicWebUrl.protocol !== 'https:' || publicWebUrl.pathname !== '/' || publicWebUrl.search || publicWebUrl.hash) {
    add('web.NUXT_PUBLIC_WEB_URL must be an HTTPS origin without a path, query, or fragment')
  }
  if (publicWebUrl && isDevelopmentHostname(publicWebUrl.hostname)) {
    add('web.NUXT_PUBLIC_WEB_URL must not use a development hostname')
  }

  if (!authOrigin || authOrigin.pathname !== '/api/auth' || authOrigin.search || authOrigin.hash) {
    add('web.AUTH_ORIGIN must end with exactly /api/auth')
  }
  if (publicWebUrl && authOrigin && authOrigin.origin !== publicWebUrl.origin) {
    add('web.AUTH_ORIGIN and web.NUXT_PUBLIC_WEB_URL must use the same origin')
  }

  if (!apiBaseUrl
    || apiBaseUrl.protocol !== 'https:'
    || apiBaseUrl.hostname !== 'api'
    || apiBaseUrl.port !== '3000'
    || apiBaseUrl.pathname !== '/'
    || apiBaseUrl.search
    || apiBaseUrl.hash
    || apiBaseUrl.username
    || apiBaseUrl.password) {
    add('web.NUXT_AUTH_SERVER_BASE_URL must point to the private api service on port 3000')
  }
  if (textValue(environmentValue(web, 'NUXT_AUTH_SERVER_BASE_URL')) !== 'https://api:3000') {
    add('web.NUXT_AUTH_SERVER_BASE_URL must use the exact canonical production origin')
  }

  if (publicWebUrl) {
    const corsOrigins = textValue(environmentValue(api, 'CORS_ALLOWED_ORIGINS'))
      .split(',')
      .map(value => value.trim())
      .filter(Boolean)
    if (!corsOrigins.includes(publicWebUrl.origin)) {
      add('api.CORS_ALLOWED_ORIGINS must contain the exact public Web origin')
    }
  }
}

function validateTransportFiles(api, web, add) {
  const apiCert = textValue(environmentValue(api, 'AUTH_API_TLS_CERT_FILE')).trim()
  const apiKey = textValue(environmentValue(api, 'AUTH_API_TLS_KEY_FILE')).trim()
  const webCa = textValue(environmentValue(web, 'NUXT_AUTH_SERVER_CA_FILE')).trim()
  for (const [name, value] of [['api.AUTH_API_TLS_CERT_FILE', apiCert], ['api.AUTH_API_TLS_KEY_FILE', apiKey], ['web.NUXT_AUTH_SERVER_CA_FILE', webCa]]) {
    if (!value || value.includes('${') || !path.posix.isAbsolute(value) || /[:\t\r\n]/.test(value)) add(`${name} must be an absolute runtime file path without mount delimiters`)
  }
  if (apiCert && apiKey && apiCert === apiKey) add('api TLS certificate and private key paths must differ')
  const apiMounts = normalizedMounts(api)
  const webMounts = normalizedMounts(web)
  const applicationRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
  for (const [name, target, mounts] of [
    ['api.AUTH_API_TLS_CERT_FILE', apiCert, apiMounts],
    ['api.AUTH_API_TLS_KEY_FILE', apiKey, apiMounts],
    ['web.NUXT_AUTH_SERVER_CA_FILE', webCa, webMounts],
  ]) {
    if (target && !mounts.some(mount => mount.target === target && mount.readOnly)) add(`${name} must resolve to a read-only service file mount`)
    const mount = mounts.find(item => item.target === target)
    if (mount && path.isAbsolute(mount.source || '')) {
      try {
        const stat = fs.lstatSync(mount.source)
        if (!stat.isFile() || stat.isSymbolicLink()) add(`${name} source must be a regular non-symlink file`)
        const realSource = fs.realpathSync(mount.source)
        if (isPathWithin(realSource, applicationRoot)) add(`${name} source must be outside the application and build context`)
      } catch { add(`${name} source file is missing or unreadable on the deployment host`) }
    }
  }
  if (apiKey && webMounts.some(mount => mount.target === apiKey || apiKey.startsWith(`${mount.target}/`) || mount.source === apiMounts.find(item => item.target === apiKey)?.source || apiMounts.find(item => item.target === apiKey)?.source?.startsWith(`${mount.source}/`))) {
    add('the API private key must not be mounted into the web service')
  }
  if (webCa && apiMounts.some(mount => mount.target === webCa || webCa.startsWith(`${mount.target}/`))) {
    add('the Web CA bundle must not be mounted into the API service')
  }
  const keySource = apiMounts.find(mount => mount.target === apiKey)?.source
  const caSource = webMounts.find(mount => mount.target === webCa)?.source
  if (keySource && caSource) {
    try {
      if (fs.realpathSync(keySource) === fs.realpathSync(caSource)) add('the Web CA bundle must use a distinct source file from the API private key')
    } catch { /* Missing source paths are reported above */ }
  }
}

function isPathWithin(candidate, parent) {
  const relative = path.relative(path.resolve(parent), path.resolve(candidate))
  return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative))
}

function normalizedMounts(service) {
  if (!Array.isArray(service?.volumes)) return []
  return service.volumes.map(volume => {
    if (typeof volume === 'string') {
      const [source, target, mode = 'rw'] = volume.split(':')
      if ([source, target, mode].some(value => /[\t\r\n]/.test(value))) return undefined
      return { source, target, readOnly: mode.split(',').includes('ro') }
    }
    if (isRecord(volume)) {
      if ([volume.source, volume.target].some(value => typeof value === 'string' && /[\t\r\n:]/.test(value))) return undefined
      return { source: volume.source, target: volume.target, readOnly: volume.read_only === true }
    }
    return undefined
  }).filter(mount => mount && typeof mount.target === 'string')
}

function validateGoogle(api, web, add) {
  const enabled = textValue(environmentValue(api, 'GOOGLE_OAUTH_ENABLED'))
  if (enabled !== 'true') return

  requireValue('api', api, 'GOOGLE_CLIENT_ID', add)
  requireSecretFile('api', api, 'GOOGLE_CLIENT_SECRET', add)

  const redirectValue = environmentValue(api, 'GOOGLE_OAUTH_REDIRECT_URL')
  const redirect = parseUrl(redirectValue)
  if (!redirect || redirect.protocol !== 'https:' || isDevelopmentHostname(redirect.hostname)) {
    add('api.GOOGLE_OAUTH_REDIRECT_URL must be an HTTPS production URL')
    return
  }

  const webUrl = parseUrl(environmentValue(web, 'NUXT_PUBLIC_WEB_URL'))
  if (webUrl) {
    const expected = `${webUrl.origin}/api/bff/auth/oauth/google/callback`
    if (redirect.href !== expected) {
      add('api.GOOGLE_OAUTH_REDIRECT_URL must exactly match the public Web BFF callback')
    }
  }

  const sensitiveRedirectValue = environmentValue(api, 'GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL')
  const sensitiveRedirect = parseUrl(sensitiveRedirectValue)
  if (!sensitiveRedirect || sensitiveRedirect.protocol !== 'https:' || isDevelopmentHostname(sensitiveRedirect.hostname)) {
    add('api.GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL must be an HTTPS production URL')
  } else if (webUrl) {
    const expected = `${webUrl.origin}/api/bff/auth/2fa/sensitive/google/callback`
    if (sensitiveRedirect.href !== expected) {
      add('api.GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL must exactly match the public Web BFF callback')
    }
  }
}

function validateTurnstile(api, add) {
  const enabled = textValue(environmentValue(api, 'TURNSTILE_ENABLED'))
  if (enabled !== 'true') return

  requireSecretFile('api', api, 'TURNSTILE_SECRET_KEY', add)
  if (textValue(environmentValue(api, 'TURNSTILE_VERIFY_URL')) !== APPROVED_TURNSTILE_VERIFY_URL) {
    add('api.TURNSTILE_VERIFY_URL must exactly equal the approved HTTPS Cloudflare Siteverify endpoint')
  }
}

function validateCutover(api, add) {
  const value = textValue(environmentValue(api, 'EMAIL_VERIFICATION_HEX_CUTOVER_AT')).trim()
  if (!value || Number.isNaN(Date.parse(value)) || !/(?:Z|[+-]00:00)$/.test(value)) {
    add('api.EMAIL_VERIFICATION_HEX_CUTOVER_AT must be an RFC3339 UTC timestamp')
  }
}

function requireCookieName(name, service, key, add) {
  const value = textValue(environmentValue(service, key)).trim()
  if (isUnset(value)) {
    add(`${name}.${key} is required in the effective production environment`)
    return
  }
  if (value.length > 256 || !/^[A-Za-z0-9!#$%&'*+.^_\x60|~-]+$/.test(value)) {
    add(`${name}.${key} must be a valid HTTP cookie token name`)
  }
}

function mergeEffectiveEnvironment(composeEnvironment, envFile) {
  const fromFile = envFile && fs.existsSync(envFile) ? parseEnvFile(envFile) : {}
  const explicit = environmentRecord(composeEnvironment)
  return { ...fromFile, ...explicit }
}

function validateServiceEnvFile(name, service, expectedFile, composeDirectory, add) {
  const value = service.env_file
  const entries = typeof value === 'string' ? [value] : Array.isArray(value) ? value : []
  if (entries.length !== 1 || typeof entries[0] !== 'string' || isUnset(entries[0])) {
    add(`${name} service must reference exactly its configured production environment file`)
    return
  }

  const reference = entries[0].trim()
  const referencedFile = path.isAbsolute(reference)
    ? path.resolve(reference)
    : path.resolve(composeDirectory, reference)
  if (!expectedFile || referencedFile !== path.resolve(expectedFile)) {
    add(`${name} service must reference exactly its configured production environment file`)
  }
}

function environmentRecord(environment) {
  if (isRecord(environment)) return { ...environment }
  if (!Array.isArray(environment)) return {}

  const values = {}
  for (const item of environment) {
    const text = textValue(item)
    const separator = text.indexOf('=')
    if (separator > 0) values[text.slice(0, separator)] = text.slice(separator + 1)
  }
  return values
}

function parseEnvFile(filePath) {
  const values = {}
  let source
  try {
    source = fs.readFileSync(filePath, 'utf8')
  }
  catch {
    return values
  }

  for (const rawLine of source.split(/\r?\n/)) {
    let line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    if (line.startsWith('export ')) line = line.slice(7).trimStart()

    const separator = line.indexOf('=')
    if (separator <= 0) continue
    const key = line.slice(0, separator).trim()
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue

    let value = line.slice(separator + 1).trim()
    if (value.startsWith('"') && value.endsWith('"')) {
      try {
        value = JSON.parse(value)
      }
      catch {
        value = value.slice(1, -1)
      }
    }
    else if (value.startsWith("'") && value.endsWith("'")) {
      value = value.slice(1, -1).replaceAll("''", "'")
    }
    else {
      value = value.replace(/\s+#.*$/, '').trim()
    }
    values[key] = value
  }

  return values
}

function requireValue(name, service, key, add) {
  if (isUnset(environmentValue(service, key))) {
    add(`${name}.${key} is required in the effective production environment`)
  }
}

function requireSecretFile(name, service, key, add) {
  validateOptionalSecretFileSource(name, service, key, add)

  const fileKey = `${key}_FILE`
  if (isUnset(environmentValue(service, fileKey))) {
    add(`${name}.${fileKey} is required in the effective production environment`)
  }
}

function validateOptionalSecretFileSource(name, service, key, add) {
  const fileKey = `${key}_FILE`
  const filePath = environmentValue(service, fileKey)

  if (hasEnvironmentKey(service, key)) {
    add(`${name}.${key} must not be set directly in production; use ${fileKey}`)
  }
  if (hasEnvironmentKey(service, fileKey) && isUnset(filePath)) {
    add(`${name}.${fileKey} must contain a private file path in production`)
  }
}

function requireExact(name, service, key, expected, add) {
  if (textValue(environmentValue(service, key)) !== expected) {
    add(`${name}.${key} must be exactly ${expected}`)
  }
}

function requireBoolean(name, service, key, add) {
  const value = textValue(environmentValue(service, key))
  if (value !== 'true' && value !== 'false') {
    add(`${name}.${key} must be explicitly true or false`)
  }
}

function requireTrustedCidrs(name, service, key, add) {
  const value = textValue(environmentValue(service, key))
  const entries = value.split(',').map(entry => entry.trim())
  if (isUnset(value) || entries.some(entry => !entry || entry.includes('${'))) {
    add(`${name}.${key} must contain at least one trusted CIDR`)
  }
}

function environmentValue(service, key) {
  if (!isRecord(service)) return undefined
  const environment = service.environment
  if (isRecord(environment) && Object.prototype.hasOwnProperty.call(environment, key)) {
    return environment[key]
  }
  if (Array.isArray(environment)) {
    for (const item of environment) {
      const value = textValue(item)
      const separator = value.indexOf('=')
      if (separator < 0 && value === key) return undefined
      if (separator > 0 && value.slice(0, separator) === key) return value.slice(separator + 1)
    }
  }
  return undefined
}

function hasEnvironmentKey(service, key) {
  return isRecord(service?.environment)
    && Object.prototype.hasOwnProperty.call(service.environment, key)
}

function textValue(value) {
  if (value === undefined || value === null) return ''
  if (typeof value === 'boolean') return value ? 'true' : 'false'
  return String(value)
}

function isUnset(value) {
  const text = textValue(value).trim()
  return text.length === 0 || /\$\{[^}]+\}/.test(text)
}

function parseUrl(value) {
  if (isUnset(value)) return undefined
  try {
    return new URL(textValue(value).trim())
  }
  catch {
    return undefined
  }
}

function isDevelopmentHostname(hostname) {
  const host = textValue(hostname).trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '')
  if (!host) return true

  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    const octets = host.split('.').map(Number)
    return octets[0] === 0
      || octets[0] === 10
      || octets[0] === 127
      || (octets[0] === 169 && octets[1] === 254)
      || (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31)
      || (octets[0] === 192 && octets[1] === 168)
  }
  if (host === '::1' || host === '::' || host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe8') || host.startsWith('fe9') || host.startsWith('fea') || host.startsWith('feb')) {
    return true
  }

  return host === 'localhost'
    || host.endsWith('.localhost')
    || host === 'local'
    || host.endsWith('.local')
    || host === 'dev'
    || host.startsWith('dev.')
    || host.endsWith('.dev')
    || host === 'development'
    || host.startsWith('development.')
    || host.endsWith('.development')
    || host === 'test'
    || host.endsWith('.test')
    || host === 'invalid'
    || host.endsWith('.invalid')
}

function publishedPorts(service) {
  const ports = service?.ports
  if (!Array.isArray(ports)) return []
  return ports.map(parsePublishedPort).filter(Boolean)
}

function parsePublishedPort(value) {
  if (isRecord(value)) {
    const published = textValue(value.published)
    if (!published) return undefined
    return { published, target: normalizePort(textValue(value.target)) }
  }
  if (typeof value !== 'string') return undefined

  const raw = value.trim().replace(/^['"]|['"]$/g, '').split('/')[0]
  // Compose's single-number short syntax publishes the target on an
  // ephemeral host port. Treat it as published so it cannot bypass the
  // private-service check.
  if (!raw.includes(':')) return raw ? { published: 'dynamic', target: normalizePort(raw) } : undefined
  const parts = raw.split(':')
  if (parts.length < 2) return undefined
  return {
    published: parts.at(-2),
    target: normalizePort(parts.at(-1)),
  }
}

function normalizePort(value) {
  return value.trim().replace(/^['"]|['"]$/g, '')
}

function deploymentReplicas(service) {
  if (!isRecord(service?.deploy)) return undefined
  const value = textValue(service.deploy.replicas).trim()
  if (!value) return undefined
  const replicas = Number(value)
  return Number.isInteger(replicas) ? replicas : Number.NaN
}

function serviceNetworks(service) {
  const networks = service?.networks
  if (Array.isArray(networks)) return networks.map(textValue).filter(Boolean)
  if (isRecord(networks)) return Object.keys(networks)
  return []
}

function intersection(left, right) {
  const rightSet = new Set(right)
  return [...new Set(left.filter(value => rightSet.has(value)))]
}

function hasPublicNetworkName(service) {
  return serviceNetworks(service).some(name => /(^|[-_.])(public|edge|ingress|proxy)([-_.]|$)/i.test(name))
}

function usesHostNetwork(service) {
  if (textValue(service?.network_mode).trim() === 'host') return true
  return serviceNetworks(service).some(name => name === 'host')
}

function hasPublicRoutingMetadata(service) {
  const entries = [
    ...routingLabelEntries(service?.labels),
    ...routingLabelEntries(service?.deploy?.labels),
  ]
  if (entries.some(([key, value]) => /(traefik|caddy|nginx|ingress|cloudflare|virtual[_-]?host|public[_-]?host)/i.test(`${key} ${textValue(value)}`))) {
    return true
  }

  const environment = service?.environment
  const environmentKeys = isRecord(environment)
    ? Object.keys(environment)
    : Array.isArray(environment)
      ? environment.map(value => textValue(value).split('=', 2)[0])
      : []
  return environmentKeys.some(key => /(traefik|caddy|nginx|ingress|virtual[_-]?host|public[_-]?host)/i.test(key))
}

function routingLabelEntries(labels) {
  if (isRecord(labels)) return Object.entries(labels)
  if (Array.isArray(labels)) return labels.map(value => [textValue(value).split('=', 2)[0], value])
  return []
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function parseYamlDocument(source) {
  const lines = source
    .split(/\r?\n/)
    .map((raw, index) => {
      if (/\t/.test(raw)) throw new Error(`tabs are not supported in rendered Compose YAML at line ${index + 1}`)
      const content = raw.trim()
      if (!content || content.startsWith('#') || content === '---' || content === '...') return undefined
      const indent = raw.match(/^ */)?.[0].length ?? 0
      return { indent, content: raw.slice(indent).trimEnd(), raw: raw.slice(indent), line: index + 1 }
    })
    .filter(Boolean)

  if (lines.length === 0) throw new Error('empty rendered Compose YAML')
  const [value] = parseYamlBlock(lines, 0, lines[0].indent)
  if (!isRecord(value)) throw new Error('rendered Compose YAML is not a mapping')
  return value
}

function parseYamlBlock(lines, start, indent) {
  const array = lines[start]?.indent === indent && lines[start].content.startsWith('-')
  const value = array ? [] : {}
  let index = start

  while (index < lines.length) {
    const line = lines[index]
    if (line.indent < indent) break
    if (line.indent > indent) throw new Error(`unexpected YAML indentation at line ${line.line}`)

    if (array) {
      if (!line.content.startsWith('-')) break
      const item = line.content.slice(1).trimStart()
      index += 1
      if (!item) {
        if (index < lines.length && lines[index].indent > indent) {
          const [child, nextIndex] = parseYamlBlock(lines, index, lines[index].indent)
          value.push(child)
          index = nextIndex
        } else {
          value.push(null)
        }
        continue
      }

      const entry = splitYamlEntry(item)
      if (!entry) {
        let scalar = parseYamlScalar(item)
        // Canonical Compose YAML may wrap a quoted healthcheck command onto
        // indented continuation lines. Those continuations are part of the
        // scalar list item, not a nested mapping relevant to this validator.
        while (index < lines.length && lines[index].indent > indent) {
          scalar = `${textValue(scalar)} ${lines[index].raw.trim()}`
          index += 1
        }
        value.push(scalar)
        continue
      }

      const itemObject = {}
      index = assignYamlEntry(itemObject, entry, lines, index, indent)
      if (index < lines.length && lines[index].indent > indent) {
        const [child, nextIndex] = parseYamlBlock(lines, index, lines[index].indent)
        if (isRecord(child)) Object.assign(itemObject, child)
        index = nextIndex
      }
      value.push(itemObject)
      continue
    }

    if (line.content.startsWith('-')) break
    const entry = splitYamlEntry(line.content)
    if (!entry) throw new Error(`invalid YAML mapping at line ${line.line}`)
    index = assignYamlEntry(value, entry, lines, index + 1, indent)
  }

  return [value, index]
}

function assignYamlEntry(target, entry, lines, nextIndex, parentIndent) {
  if (entry.value === '|' || entry.value === '>' || entry.value === '|-' || entry.value === '>-') {
    const chunks = []
    let index = nextIndex
    while (index < lines.length && lines[index].indent > parentIndent) {
      chunks.push(lines[index].raw)
      index += 1
    }
    target[entry.key] = chunks.join(entry.value.startsWith('>') ? ' ' : '\n')
    return index
  }

  if (entry.value !== '') {
    target[entry.key] = parseYamlScalar(entry.value)
    return nextIndex
  }

  const nextLine = lines[nextIndex]
  const hasIndentlessSequence = nextLine
    && nextLine.indent === parentIndent
    && nextLine.content.startsWith('-')
  if (nextLine && (nextLine.indent > parentIndent || hasIndentlessSequence)) {
    const [child, index] = parseYamlBlock(lines, nextIndex, hasIndentlessSequence ? parentIndent : nextLine.indent)
    target[entry.key] = child
    return index
  }

  target[entry.key] = null
  return nextIndex
}

function splitYamlEntry(content) {
  const separator = content.indexOf(':')
  if (separator <= 0) return undefined
  const key = content.slice(0, separator).trim()
  const rest = content.slice(separator + 1)
  if (!key || (rest.length > 0 && !/^\s/.test(rest))) return undefined
  return { key: parseYamlKey(key), value: content.slice(separator + 1).trim() }
}

function parseYamlKey(value) {
  const parsed = parseYamlScalar(value)
  return textValue(parsed)
}

function parseYamlScalar(value) {
  const withoutComment = value.replace(/\s+#.*$/, '').trim()
  if (withoutComment === '[]') return []
  if (withoutComment === '{}') return {}
  if (withoutComment === 'null' || withoutComment === '~') return null
  if (withoutComment.startsWith('"') && withoutComment.endsWith('"')) {
    try {
      return JSON.parse(withoutComment)
    }
    catch {
      return withoutComment.slice(1, -1)
    }
  }
  if (withoutComment.startsWith("'") && withoutComment.endsWith("'")) {
    return withoutComment.slice(1, -1).replace(/''/g, "'")
  }
  return withoutComment
}

function parseArgs(argv) {
  const options = {}
  const valueOptions = new Set([
    '--compose-config',
    '--compose-file',
    '--api-env',
    '--web-env',
    '--expected-web-port',
    '--api-replicas',
    '--resolve-ca-mount',
  ])
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index]
    if (!valueOptions.has(flag) || !argv[index + 1]) {
      throw new Error(`unknown or incomplete option: ${flag}`)
    }
    options[flag.slice(2).replaceAll('-', '_')] = argv[index + 1]
    index += 1
  }
  return options
}

function main() {
  let options
  try {
    options = parseArgs(process.argv.slice(2))
    for (const key of ['compose_config', 'compose_file', 'api_env', 'web_env', 'expected_web_port']) {
      if (!options[key]) throw new Error(`missing required option --${key.replaceAll('_', '-')}`)
    }
  }
  catch (error) {
    console.error(`Production deployment preflight usage error: ${error.message}`)
    process.exitCode = 2
    return
  }

  let composeConfig
  try {
    composeConfig = fs.readFileSync(options.compose_config, 'utf8')
  }
  catch {
    console.error('Production deployment preflight could not read rendered Compose configuration')
    process.exitCode = 1
    return
  }

  const result = validateDeployment({
    composeConfig,
    composeFile: options.compose_file,
    apiEnvFile: options.api_env,
    webEnvFile: options.web_env,
    expectedWebPort: options.expected_web_port,
    apiReplicas: options.api_replicas ?? '1',
  })

  if (options.resolve_ca_mount === 'true') {
    try {
      const mount = resolveCaMount({ composeConfig, composeFile: options.compose_file, apiEnvFile: options.api_env, webEnvFile: options.web_env, expectedWebPort: options.expected_web_port, apiReplicas: options.api_replicas ?? '1' })
      console.log(`${mount.source}\t${mount.target}`)
    } catch {
      console.error('Production deployment preflight could not resolve the Web CA mount')
      process.exitCode = 1
    }
    return
  }

  if (result.errors.length > 0) {
    for (const error of result.errors) console.error(`ERROR: ${error}`)
    console.error(`Production deployment preflight failed with ${result.errors.length} error(s).`)
    process.exitCode = 1
    return
  }

  console.log('Production deployment preflight passed: private single-AuthServer topology and effective configuration are valid.')
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main()
}
