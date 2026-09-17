import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { access, mkdir, readFile, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { dirname, isAbsolute, resolve } from 'node:path'
import net from 'node:net'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const EXECUTION_REPORT_PATH = resolve(REPO_ROOT, 'reports/essential-test-profiles-execution-report.md')
export const EXECUTION_HISTORY_PATH = resolve(REPO_ROOT, 'reports/.auth-profile-history.json')

export const LOCAL_DEFAULTS = Object.freeze({
  webUrl: 'http://localhost:3101',
  apiUrl: 'http://localhost:3100',
  providerPort: 3900,
  composeProject: 'atlas-auth-development',
  composeFile: 'compose.development.yaml',
  deploymentEnvFile: '.env.deployment.development',
  apiContainer: 'atlas-auth-development-api-1',
  webContainer: 'atlas-auth-development-web-1',
  authPostgresContainer: 'atlas-auth-development-auth-postgres-dev-1',
  webPostgresContainer: 'atlas-auth-development-web-postgres-dev-1',
})

export class ProfileContractError extends Error {
  constructor(message, code = 'PROFILE_CONTRACT_ERROR') {
    super(message)
    this.name = 'ProfileContractError'
    this.code = code
  }
}

export function envValue(name, fallback = '') {
  const value = process.env[name]
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : fallback
}

export function hashRecipient(recipient) {
  return createHash('sha256').update(recipient, 'utf8').digest('hex').slice(0, 8)
}

export function isLocalHostname(hostname) {
  const normalized = hostname.trim().toLowerCase().replace(/\.$/, '')
  if (normalized === 'localhost' || normalized.endsWith('.localhost')) return true
  if (normalized === 'host.containers.internal' || normalized === 'host.docker.internal') return true
  if (normalized === 'local-oauth-provider') return true
  const addressType = net.isIP(normalized)
  if (addressType === 4) {
    return normalized.split('.').length === 4 && normalized.split('.')[0] === '127'
  }
  return addressType === 6 && (normalized === '::1' || normalized === '[::1]')
}

function isPrivateIpv4(hostname) {
  const parts = hostname.split('.').map(Number)
  if (parts.length !== 4 || parts.some(value => !Number.isInteger(value) || value < 0 || value > 255)) {
    return false
  }
  return parts[0] === 10
    || (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31)
    || (parts[0] === 192 && parts[1] === 168)
    || (parts[0] === 169 && parts[1] === 254)
}

export function isDevelopmentHostname(hostname) {
  const normalized = hostname.trim().toLowerCase().replace(/\.$/, '')
  return isLocalHostname(normalized)
    || normalized === 'local'
    || normalized.endsWith('.local')
    || normalized === 'dev'
    || normalized.endsWith('.dev')
    || normalized === 'development'
    || normalized.endsWith('.development')
    || normalized === 'test'
    || normalized.endsWith('.test')
    || isPrivateIpv4(normalized)
}

export function parseUrl(value, label) {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new ProfileContractError(label + ' is required')
  }
  let parsed
  try {
    parsed = new URL(value)
  } catch {
    throw new ProfileContractError(label + ' must be a valid URL')
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new ProfileContractError(label + ' must use HTTP or HTTPS')
  }
  return parsed
}

export function assertLocalUrl(value, label) {
  const parsed = parseUrl(value, label)
  if (!isLocalHostname(parsed.hostname)) {
    throw new ProfileContractError(label + ' must resolve to an approved loopback/local provider host')
  }
  return parsed
}

export function assertProductionUrl(value, label) {
  const parsed = parseUrl(value, label)
  if (parsed.protocol !== 'https:') {
    throw new ProfileContractError(label + ' must use HTTPS for a production profile')
  }
  if (isDevelopmentHostname(parsed.hostname)) {
    throw new ProfileContractError(label + ' must not point at localhost, loopback, private, or development host')
  }
  return parsed
}

function presentEnvironment(names) {
  return names.filter(name => typeof process.env[name] === 'string' && process.env[name].trim() !== '')
}

export function assertLocalTarget({
  webUrl = envValue('AUTH_TEST_LOCAL_WEB_URL', LOCAL_DEFAULTS.webUrl),
  apiUrl = envValue('AUTH_TEST_LOCAL_API_URL', LOCAL_DEFAULTS.apiUrl),
  discoveryUrl = envValue('AUTH_TEST_LOCAL_PROVIDER_DISCOVERY_URL', ''),
  userinfoUrl = envValue('AUTH_TEST_LOCAL_PROVIDER_USERINFO_URL', ''),
  appEnv = envValue('AUTH_TEST_APP_ENV', 'development'),
} = {}) {
  assertLocalUrl(webUrl, 'AUTH_TEST_LOCAL_WEB_URL')
  assertLocalUrl(apiUrl, 'AUTH_TEST_LOCAL_API_URL')
  if (discoveryUrl) assertLocalUrl(discoveryUrl, 'AUTH_TEST_LOCAL_PROVIDER_DISCOVERY_URL')
  if (userinfoUrl) assertLocalUrl(userinfoUrl, 'AUTH_TEST_LOCAL_PROVIDER_USERINFO_URL')
  if (!['development', 'test'].includes(appEnv.toLowerCase())) {
    throw new ProfileContractError('local profile requires AUTH_TEST_APP_ENV=development or test')
  }

  const forbiddenCredentials = presentEnvironment([
    'GOOGLE_CLIENT_SECRET',
    'SMTP_PASS',
    'TURNSTILE_SECRET_KEY',
    'AUTH_TEST_PRODUCTION_GOOGLE_CLIENT_SECRET',
    'AUTH_TEST_PRODUCTION_MAILBOX_TOKEN',
    'AUTH_TEST_PRODUCTION_TURNSTILE_SECRET',
    'AUTH_TEST_MAILBOX_TOKEN',
    'AUTH_TEST_GOOGLE_PASSWORD',
    'AUTH_TEST_ACCOUNT_PASSWORD',
    'AUTH_TEST_ACCOUNT_NEW_PASSWORD',
    'AUTH_TEST_SMOKE_PASSWORD',
  ])
  if (forbiddenCredentials.length > 0) {
    throw new ProfileContractError(
      'local profile refuses production/provider credentials in the runner environment: '
        + forbiddenCredentials.join(', '),
    )
  }

  if (['production', 'real'].includes(envValue('AUTH_TEST_PROVIDER_MODE', '').toLowerCase())) {
    throw new ProfileContractError('local profile refuses production/real provider mode')
  }

  return { webUrl, apiUrl, appEnv }
}

export function assertProductionTarget({
  webUrl = envValue('AUTH_TEST_PRODUCTION_WEB_URL', ''),
  targetEnv = envValue('AUTH_TEST_TARGET_ENV', ''),
  allowedHosts = envValue('AUTH_TEST_PRODUCTION_ALLOWED_HOSTS', ''),
  localDiscoveryUrl = envValue('AUTH_TEST_LOCAL_PROVIDER_DISCOVERY_URL', ''),
  localUserinfoUrl = envValue('AUTH_TEST_LOCAL_PROVIDER_USERINFO_URL', ''),
  providerMode = envValue('AUTH_TEST_PROVIDER_MODE', ''),
} = {}) {
  const parsed = assertProductionUrl(webUrl, 'AUTH_TEST_PRODUCTION_WEB_URL')
  if (!['production', 'qa', 'staging'].includes(targetEnv.toLowerCase())) {
    throw new ProfileContractError(
      'production profile requires AUTH_TEST_TARGET_ENV=production, qa, or staging',
    )
  }
  const approvedHosts = allowedHosts
    .split(',')
    .map(host => host.trim().toLowerCase())
    .filter(Boolean)
  if (approvedHosts.length === 0) {
    throw new ProfileContractError(
      'production profile requires AUTH_TEST_PRODUCTION_ALLOWED_HOSTS with exact approved hostnames',
    )
  }
  if (!approvedHosts.includes(parsed.hostname.toLowerCase())) {
    throw new ProfileContractError(
      'production target hostname is not in AUTH_TEST_PRODUCTION_ALLOWED_HOSTS',
    )
  }
  if (localDiscoveryUrl || localUserinfoUrl) {
    throw new ProfileContractError('production profile refuses local OIDC provider overrides')
  }
  if (['local', 'mock', 'fake', 'stub'].includes(providerMode.toLowerCase())) {
    throw new ProfileContractError('production profile refuses local/mock provider mode')
  }

  const forbiddenLocalNames = presentEnvironment([
    'DEV_GOOGLE_OIDC_DISCOVERY_URL',
    'DEV_GOOGLE_OAUTH_USERINFO_URL',
    'AUTH_TEST_LOCAL_PROVIDER_API_ORIGIN',
    'AUTH_TEST_LOCAL_PROVIDER_BROWSER_ORIGIN',
    'AUTH_TEST_LOCAL_PROVIDER_DISCOVERY_URL',
    'AUTH_TEST_LOCAL_PROVIDER_USERINFO_URL',
    'AUTH_TEST_LOCAL_EMAIL_PROVIDER',
  ])
  if (forbiddenLocalNames.length > 0) {
    throw new ProfileContractError(
      'production profile refuses local provider environment values: ' + forbiddenLocalNames.join(', '),
    )
  }

  return { webUrl, targetEnv, origin: parsed.origin }
}

export function assertProviderPrerequisites(names, profile = 'provider') {
  const missing = names.filter(name => envValue(name, '') === '')
  if (missing.length > 0) {
    throw new ProfileContractError(
      profile + ' profile prerequisites are missing: ' + missing.join(', '),
      'MISSING_PROVIDER_PREREQUISITE',
    )
  }
}

export function redactText(value) {
  return String(value)
    .replace(/(password|secret|token|code|verifier|credential|cookie|authorization|mailbox)[^=\s]*[=\s]+[^\s]+/gi, '$1=[REDACTED]')
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
}

export async function runCommand(command, args = [], {
  cwd = REPO_ROOT,
  env = process.env,
  timeoutMs = 120000,
  input = undefined,
} = {}) {
  const commandName = process.platform === 'win32' && command === 'pnpm' ? 'pnpm.cmd' : command
  return await new Promise((resolveResult, reject) => {
    let child
    try {
      child = spawn(commandName, args, {
        cwd,
        env: { ...env },
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
        // Windows command shims such as pnpm.cmd require the shell; native
        // binaries (podman, cargo wrappers) continue to use direct spawn.
        shell: process.platform === 'win32' && commandName.endsWith('.cmd'),
      })
    } catch (error) {
      reject(new ProfileContractError(
        command + ' could not start: ' + (error instanceof Error ? error.message : String(error)),
        'COMMAND_START_ERROR',
      ))
      return
    }
    let stdout = ''
    let stderr = ''
    let settled = false
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      child.kill()
      reject(new ProfileContractError(
        command + ' timed out after ' + timeoutMs + 'ms',
        'COMMAND_TIMEOUT',
      ))
    }, timeoutMs)

    child.stdout.on('data', chunk => { stdout += chunk.toString() })
    child.stderr.on('data', chunk => { stderr += chunk.toString() })
    child.on('error', error => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      reject(new ProfileContractError(command + ' could not start: ' + error.message, 'COMMAND_START_ERROR'))
    })
    child.on('close', (code, signal) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolveResult({
        command: commandName,
        args,
        code: code ?? 1,
        signal,
        stdout,
        stderr,
        output: stdout + stderr,
      })
    })
    if (input !== undefined) child.stdin.end(input)
    else child.stdin.end()
  })
}

export async function waitForHttp(url, {
  expectedStatus = 200,
  timeoutMs = 90000,
  intervalMs = 1500,
  headers = {},
  method = 'GET',
} = {}) {
  const deadline = Date.now() + timeoutMs
  let lastError = 'not attempted'
  while (Date.now() < deadline) {
    try {
      const response = await fetch(url, {
        method,
        headers,
        redirect: 'manual',
        signal: AbortSignal.timeout(Math.min(7000, Math.max(1000, deadline - Date.now()))),
      })
      if (response.status === expectedStatus) {
        return { ok: true, status: response.status, headers: response.headers }
      }
      lastError = 'HTTP ' + response.status
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error)
    }
    await new Promise(resolve => setTimeout(resolve, intervalMs))
  }
  throw new ProfileContractError('timed out waiting for ' + url + ' (' + lastError + ')', 'DEPENDENCY_UNAVAILABLE')
}

export async function fetchJson(url, {
  method = 'GET',
  body = undefined,
  headers = {},
  expectedStatus = undefined,
  timeoutMs = 10000,
} = {}) {
  const response = await fetch(url, {
    method,
    headers: {
      Accept: 'application/json',
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  })
  let payload
  try {
    payload = await response.json()
  } catch {
    payload = undefined
  }
  if (expectedStatus !== undefined && response.status !== expectedStatus) {
    throw new ProfileContractError(
      url + ' returned HTTP ' + response.status + '; expected ' + expectedStatus,
      'UNEXPECTED_HTTP_STATUS',
    )
  }
  return { response, payload }
}

export function composeContext(env = process.env) {
  const project = envValueFrom(env, 'AUTH_TEST_LOCAL_COMPOSE_PROJECT', LOCAL_DEFAULTS.composeProject)
  const composeFile = envValueFrom(env, 'AUTH_TEST_LOCAL_COMPOSE_FILE', LOCAL_DEFAULTS.composeFile)
  const deploymentEnvFile = envValueFrom(env, 'AUTH_TEST_LOCAL_DEPLOYMENT_ENV_FILE', LOCAL_DEFAULTS.deploymentEnvFile)
  const apiContainer = project + '-api-1'
  const webContainer = project + '-web-1'
  const authPostgresContainer = project + '-auth-postgres-dev-1'
  const webPostgresContainer = project + '-web-postgres-dev-1'
  const localProviderContainer = project + '-local-oauth-provider-1'
  return {
    project,
    composeFile,
    deploymentEnvFile,
    apiContainer,
    webContainer,
    authPostgresContainer,
    webPostgresContainer,
    localProviderContainer,
  }
}

export function envValueFrom(env, name, fallback = '') {
  const value = env[name]
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : fallback
}

export async function composeUpLocal({
  providerApiOrigin,
  webUrl,
  providerPort,
  env = process.env,
} = {}) {
  const context = composeContext(env)
  const envFilePath = isAbsolute(context.deploymentEnvFile)
    ? context.deploymentEnvFile
    : resolve(REPO_ROOT, context.deploymentEnvFile)
  try {
    await access(envFilePath)
  } catch {
    throw new ProfileContractError(
      'local deployment env file is missing: ' + context.deploymentEnvFile,
      'LOCAL_ENV_FILE_MISSING',
    )
  }

  const childEnv = {
    ...env,
    DEV_GOOGLE_OAUTH_ENABLED: 'true',
    DEV_GOOGLE_CLIENT_ID: 'atlas-auth-local-test-client',
    DEV_GOOGLE_CLIENT_SECRET: 'atlas-auth-local-test-secret',
    DEV_OAUTH_REDIRECT_URL: webUrl + '/api/bff/auth/oauth/google/callback',
    DEV_GOOGLE_OIDC_DISCOVERY_URL: providerApiOrigin + '/.well-known/openid-configuration',
    DEV_GOOGLE_OAUTH_USERINFO_URL: providerApiOrigin + '/userinfo',
    DEV_LOCAL_OAUTH_PROVIDER_PORT: String(providerPort || LOCAL_DEFAULTS.providerPort),
    DEV_LOCAL_OAUTH_PROVIDER_BIND_ADDRESS: '127.0.0.1',
    DEV_LOCAL_OAUTH_BROWSER_ORIGIN: webUrl + '/api/bff/auth/oauth/local-provider',
    DEV_LOCAL_OAUTH_EMAIL: envValueFrom(env, 'AUTH_TEST_LOCAL_OAUTH_EMAIL', 'atlas-oauth-test@example.test'),
    DEV_LOCAL_OAUTH_SUBJECT: envValueFrom(env, 'AUTH_TEST_LOCAL_OAUTH_SUBJECT', 'atlas-local-oauth-subject'),
    DEV_LOCAL_OAUTH_CLIENT_ID: 'atlas-auth-local-test-client',
    DEV_LOCAL_OAUTH_CLIENT_SECRET: 'atlas-auth-local-test-secret',
  }
  const result = await runCommand('podman', [
    'compose',
    '-p',
    context.project,
    '--env-file',
    envFilePath,
    '-f',
    resolve(REPO_ROOT, context.composeFile),
    'up',
    '-d',
    '--no-build',
    '--force-recreate',
    'local-oauth-provider',
    'api',
    'web',
  ], { env: childEnv, timeoutMs: 120000 })
  if (result.code !== 0) {
    throw new ProfileContractError(
      'local compose could not start the API/Web services: ' + redactText(result.output).slice(-1200),
      'LOCAL_COMPOSE_ERROR',
    )
  }
  return context
}

export function startLocalOAuthProvider({
  port = LOCAL_DEFAULTS.providerPort,
  browserOrigin = 'http://localhost:' + port,
  apiOrigin = 'http://host.containers.internal:' + port,
  email,
  subject = 'atlas-local-oauth-subject',
  clientId = 'atlas-auth-local-test-client',
  clientSecret = 'atlas-auth-local-test-secret',
  env = process.env,
} = {}) {
  const script = resolve(REPO_ROOT, 'scripts/auth-local-oauth-provider.mjs')
  const child = spawn(process.execPath, [script], {
    cwd: REPO_ROOT,
    env: {
      ...env,
      AUTH_TEST_LOCAL_PROVIDER_PORT: String(port),
      AUTH_TEST_LOCAL_PROVIDER_BROWSER_ORIGIN: browserOrigin,
      AUTH_TEST_LOCAL_PROVIDER_API_ORIGIN: apiOrigin,
      AUTH_TEST_LOCAL_PROVIDER_ISSUER: apiOrigin,
      AUTH_TEST_LOCAL_PROVIDER_CLIENT_ID: clientId,
      AUTH_TEST_LOCAL_PROVIDER_CLIENT_SECRET: clientSecret,
      AUTH_TEST_LOCAL_OAUTH_EMAIL: email || env.AUTH_TEST_EMAIL || 'atlas-oauth-test@example.test',
      AUTH_TEST_LOCAL_OAUTH_SUBJECT: subject,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  })
  // The provider intentionally emits only a readiness line and startup
  // errors. Consume both streams so a long-running test cannot block on a
  // full pipe, while keeping them out of profile output.
  child.stdout?.on('data', () => {})
  child.stderr?.on('data', () => {})
  return {
    child,
    async stop() {
      if (child.exitCode !== null || child.killed) return
      child.kill()
      await new Promise(resolveStop => {
        const timer = setTimeout(resolveStop, 3000)
        child.once('exit', () => {
          clearTimeout(timer)
          resolveStop()
        })
      })
    },
  }
}

export async function inspectHealthyContainer(container, timeoutMs = 90000) {
  const deadline = Date.now() + timeoutMs
  let lastOutput = ''
  while (Date.now() < deadline) {
    const result = await runCommand('podman', [
      'inspect',
      container,
      '--format',
      '{{.State.Health.Status}}',
    ], { timeoutMs: 10000 })
    lastOutput = result.output.trim()
    if (result.code === 0 && lastOutput === 'healthy') return
    await new Promise(resolve => setTimeout(resolve, 1500))
  }
  throw new ProfileContractError(
    'container ' + container + ' did not become healthy (' + lastOutput + ')',
    'DEPENDENCY_UNAVAILABLE',
  )
}

export async function localDependencyPreflight(context, {
  webUrl = envValue('AUTH_TEST_LOCAL_WEB_URL', LOCAL_DEFAULTS.webUrl),
  apiUrl = envValue('AUTH_TEST_LOCAL_API_URL', LOCAL_DEFAULTS.apiUrl),
  providerBrowserOrigin,
  providerApiOrigin,
} = {}) {
  await Promise.all([
    inspectHealthyContainer(context.webContainer),
    inspectHealthyContainer(context.apiContainer),
    inspectHealthyContainer(context.authPostgresContainer),
    inspectHealthyContainer(context.webPostgresContainer),
    inspectHealthyContainer(context.localProviderContainer),
  ])
  await waitForHttp(webUrl + '/api/health', { expectedStatus: 200 })
  await waitForHttp(providerBrowserOrigin + '/health', { expectedStatus: 200 })
  const apiHealth = await runCommand('podman', [
    'exec',
    context.apiContainer,
    'curl',
    '--fail',
    '--silent',
    '--show-error',
    'http://127.0.0.1:3000/api/health',
  ], { timeoutMs: 10000 })
  if (apiHealth.code !== 0) {
    throw new ProfileContractError('AuthServer liveness check failed inside the local container', 'DEPENDENCY_UNAVAILABLE')
  }
  const apiDbHealth = await runCommand('podman', [
    'exec',
    context.apiContainer,
    'curl',
    '--fail',
    '--silent',
    '--show-error',
    'http://127.0.0.1:3000/api/health/db',
  ], { timeoutMs: 10000 })
  if (apiDbHealth.code !== 0) {
    throw new ProfileContractError('AuthServer PostgreSQL readiness check failed', 'DEPENDENCY_UNAVAILABLE')
  }
  for (const [name, expected] of [
    ['APP_ENV', 'development'],
    ['EMAIL_PROVIDER', 'log'],
    ['REDIS_ENABLED', 'false'],
    ['AUTH_CLIENT_IP_MODE', 'local-development'],
  ]) {
    const value = await runCommand('podman', ['exec', context.apiContainer, 'printenv', name], { timeoutMs: 10000 })
    if (value.code !== 0 || value.stdout.trim().toLowerCase() !== expected) {
      throw new ProfileContractError(
        'local AuthServer preflight expected ' + name + '=' + expected,
        'DEPENDENCY_CONFIGURATION_ERROR',
      )
    }
  }
  const emailFrom = await runCommand('podman', ['exec', context.apiContainer, 'printenv', 'EMAIL_FROM'], { timeoutMs: 10000 })
  if (emailFrom.code !== 0 || emailFrom.stdout.trim() === '') {
    throw new ProfileContractError(
      'local AuthServer preflight requires a non-empty EMAIL_FROM',
      'DEPENDENCY_CONFIGURATION_ERROR',
    )
  }
  for (const [container, name] of [
    [context.apiContainer, 'TURNSTILE_SECRET_KEY'],
    [context.webContainer, 'NUXT_PUBLIC_TURNSTILE_SITE_KEY'],
  ]) {
    const value = await runCommand('podman', ['exec', container, 'printenv', name], { timeoutMs: 10000 })
    if (value.code === 0 && value.stdout.trim() !== '') {
      throw new ProfileContractError(
        'local Auth profile requires Turnstile to be disabled; found ' + name,
        'DEPENDENCY_CONFIGURATION_ERROR',
      )
    }
  }
  const capability = await fetchJson(webUrl + '/api/bff/auth/oauth/capabilities', {
    expectedStatus: 200,
  })
  if (!capability.payload || capability.payload.google_oauth_enabled !== true) {
    throw new ProfileContractError(
      'local OAuth provider is not enabled through the Web/BFF/AuthServer path',
      'DEPENDENCY_UNAVAILABLE',
    )
  }
  return {
    web: true,
    authServer: true,
    postgres: true,
    provider: true,
    logProvider: true,
    apiUrl,
  }
}

export function countTestOutput(output) {
  const normalized = String(output).replace(/\u001B\[[0-?]*[ -/]*[@-~]/g, '')
  const result = { executed: 0, failed: 0, skipped: 0 }
  const tests = [...normalized.matchAll(/(?:#|ℹ)\s+tests\s+(\d+)/g)]
  const fails = [...normalized.matchAll(/(?:#|ℹ)\s+fail\s+(\d+)/g)]
  const skips = [...normalized.matchAll(/(?:#|ℹ)\s+skipped\s+(\d+)/g)]
  const nodeTests = tests.reduce((sum, match) => sum + Number(match[1] ?? 0), 0)
  const nodeFails = fails.reduce((sum, match) => sum + Number(match[1] ?? 0), 0)
  const nodeSkips = skips.reduce((sum, match) => sum + Number(match[1] ?? 0), 0)
  result.executed += Math.max(0, nodeTests - nodeSkips)
  result.failed += nodeFails
  result.skipped += nodeSkips
  for (const match of normalized.matchAll(/(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored/g)) {
    result.executed += Number(match[1]) + Number(match[2])
    result.failed += Number(match[2])
    result.skipped += Number(match[3])
  }
  return result
}

export function mergeCounts(...counts) {
  return counts.reduce((total, current) => ({
    executed: total.executed + (current.executed ?? 0),
    failed: total.failed + (current.failed ?? 0),
    skipped: total.skipped + (current.skipped ?? 0),
    notApplicable: total.notApplicable + (current.notApplicable ?? 0),
  }), { executed: 0, failed: 0, skipped: 0, notApplicable: 0 })
}

export async function writeExecutionReport({
  profile,
  targetOrigin,
  runId = 'not recorded',
  environmentGuard = 'not recorded',
  selectors = [],
  mailEvidence = 'not applicable',
  dependencyPreflight,
  counts,
  providerMode,
  evidenceClass,
  cleanupResult,
  result,
  limitations = [],
} = {}) {
  const generatedAt = new Date().toISOString()
  const currentRun = {
    generatedAt,
    profile: profile ?? 'unknown',
    targetOrigin: targetOrigin ?? 'unknown',
    runId,
    environmentGuard,
    dependencyPreflight: dependencyPreflight ?? 'unknown',
    executed: counts?.executed ?? 0,
    failed: counts?.failed ?? 0,
    skipped: counts?.skipped ?? 0,
    notApplicable: counts?.notApplicable ?? 0,
    result: result ?? 'unknown',
  }
  let history = []
  try {
    const prior = JSON.parse(await readFile(EXECUTION_HISTORY_PATH, 'utf8'))
    if (Array.isArray(prior)) history = prior
  } catch {
    history = []
  }
  history = [
    ...history.filter(entry => entry && entry.profile !== currentRun.profile),
    currentRun,
  ].slice(-10)
  await mkdir(dirname(EXECUTION_HISTORY_PATH), { recursive: true })
  await writeFile(EXECUTION_HISTORY_PATH, JSON.stringify(history, null, 2) + '\n', 'utf8')

  const report = [
    '# Atlas Auth Essential Test Profiles Execution Report',
    '',
    'Generated: ' + generatedAt,
    '',
    '## Verdict',
    '',
    result === 'PASS' ? 'PASS' : result === 'PASS WITH LIMITATIONS' ? 'PASS WITH LIMITATIONS' : 'FAIL',
    '',
    '## Latest profile run',
    '',
    '| Field | Value |',
    '| --- | --- |',
    '| Profile | ' + (profile ?? 'unknown') + ' |',
    '| Target origin | ' + (targetOrigin ?? 'unknown') + ' |',
    '| Run ID | ' + runId + ' |',
    '| Environment guard | ' + environmentGuard + ' |',
    '| Selectors | ' + (selectors.length > 0 ? selectors.join('; ') : 'not recorded') + ' |',
    '| Dependency preflight | ' + (dependencyPreflight ?? 'unknown') + ' |',
    '| Executed | ' + (counts?.executed ?? 0) + ' |',
    '| Failed | ' + (counts?.failed ?? 0) + ' |',
    '| Skipped | ' + (counts?.skipped ?? 0) + ' |',
    '| Not Applicable | ' + (counts?.notApplicable ?? 0) + ' |',
    '| Provider mode | ' + (providerMode ?? 'unknown') + ' |',
    '| Mail/log evidence | ' + mailEvidence + ' |',
    '| Evidence class | ' + (evidenceClass ?? 'unknown') + ' |',
    '| Cleanup | ' + (cleanupResult ?? 'unknown') + ' |',
    '',
    '## Latest validated lanes',
    '',
    '| Generated | Profile | Result | Executed | Failed | Skipped | N/A |',
    '| --- | --- | --- | ---: | ---: | ---: | ---: |',
    ...history.map(entry =>
      '| ' + entry.generatedAt + ' | ' + entry.profile + ' | ' + entry.result + ' | '
        + entry.executed + ' | ' + entry.failed + ' | ' + entry.skipped + ' | ' + entry.notApplicable + ' |',
    ),
    '',
    '## Implemented boundaries',
    '',
    '- Four explicit root commands select separate local, local-extended, production-smoke, and production-provider runners.',
    '- Local browser tests use a Playwright browser context and same-origin BFF requests; they are not source-level Web stubs.',
    '- Local email codes are acquired only from the email_sensitive development log event and are never reconstructed from PostgreSQL.',
    '- Local OAuth uses the development-only OIDC discovery/UserInfo override and a local authorization-code provider with PKCE, nonce, signed ID token, JWKS, UserInfo, and OAuth-plus-2FA support.',
    '- Production profiles reject loopback targets, local OIDC overrides, development environments, and mock provider modes before sending requests.',
    '- Provider acceptance requires a dedicated mailbox and real provider configuration; it has no mock fallback.',
    '- Essential profile setup fails on unavailable dependencies or selected test skips.',
    '',
    '## Result and limitations',
    '',
    '- Run result: ' + (result ?? 'unknown') + '.',
    ...(limitations.length > 0 ? limitations.map(value => '- ' + value) : ['- No additional limitations were recorded.']),
    '',
    'This generated report intentionally excludes raw codes, passwords, cookies, JWTs, OAuth values, TOTP material, recovery codes, mailbox credentials, and provider secrets.',
    '',
  ].join('\n')
  await mkdir(dirname(EXECUTION_REPORT_PATH), { recursive: true })
  await writeFile(EXECUTION_REPORT_PATH, report, 'utf8')
  return EXECUTION_REPORT_PATH
}

export async function readProfileSummary() {
  try {
    const value = await readFile(resolve(REPO_ROOT, 'reports/.auth-profile-summary.json'), 'utf8')
    return JSON.parse(value)
  } catch {
    return undefined
  }
}
