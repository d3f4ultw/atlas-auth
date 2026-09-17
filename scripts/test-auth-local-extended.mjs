import { readdir } from 'node:fs/promises'
import { relative, resolve } from 'node:path'
import {
  LOCAL_DEFAULTS,
  ProfileContractError,
  REPO_ROOT,
  assertLocalTarget,
  composeUpLocal,
  countTestOutput,
  envValue,
  localDependencyPreflight,
  mergeCounts,
  redactText,
  runCommand,
  writeExecutionReport,
} from './auth-profile-common.mjs'

const webUrl = envValue('AUTH_TEST_LOCAL_WEB_URL', LOCAL_DEFAULTS.webUrl).replace(/\/$/, '')
const apiUrl = envValue('AUTH_TEST_LOCAL_API_URL', LOCAL_DEFAULTS.apiUrl).replace(/\/$/, '')
const providerPort = Number(envValue('AUTH_TEST_LOCAL_PROVIDER_PORT', String(LOCAL_DEFAULTS.providerPort)))
const providerBrowserOrigin = webUrl + '/api/bff/auth/oauth/local-provider'
const providerApiOrigin = 'http://local-oauth-provider:3900'
const runId = envValue('AUTH_TEST_RUN_ID', `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`)
const email = envValue('AUTH_TEST_EMAIL', `atlas-extended-${Date.now()}@example.test`)

const RUST_INTEGRATION_TARGETS = Object.freeze([
  'email_verification',
  'email_verification_challenge',
  'email_verification_login_origin',
  'identity_update',
  'login_rate_limit',
  'oauth',
  'password_reset_cooldown',
  'password_update_access',
  'sensitive_reauth_rate_limit',
  'two_factor_confirm_access',
  'two_factor_enrollment_security',
  'users_status_enforcement',
])

const RUST_LIBRARY_FILTERS = Object.freeze([
  'common::rate_limit',
  'common::tokens',
  'modules::auth',
  'modules::email_verification',
  'modules::oauth',
  'modules::password_reset',
  'modules::two_factor',
  'modules::users',
])

const WEB_EXTENDED_DIRECTORIES = Object.freeze([
  'auth-challenge-cookie',
  'auth-identity',
  'authoritative-session',
  'bff-session-finalization',
  'email-verification-challenge',
  'logout-session-sync',
  'oauth-browser-proof',
  'oauth-capabilities',
  'password-change',
  'password-update-access',
  'password-update-page-phase-1',
  'post-auth-route',
  'profile-sessions',
  'profile-settings',
  'real-client-ip',
  'refresh-coordination',
  'register-direct-verification',
  'register-name-fields',
  'two-factor-confirm-access',
  'two-factor-sensitive-actions',
  'two-factor-setup',
  'two-factor-visit-scoped',
])

let composeContext
let preflightPassed = false
let failure
let rustResult = { code: 1, output: '' }
let webResult = { code: 1, output: '' }
const rustResults = []
const webResults = []

async function testFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true })
  const files = []
  for (const entry of entries) {
    const path = resolve(directory, entry.name)
    if (entry.isDirectory()) files.push(...await testFiles(path))
    else if (/\.(?:test|spec)\.(?:ts|tsx|js|mjs|cjs)$/.test(entry.name)) files.push(path)
  }
  return files.sort()
}

function hasSelectedSkips(output) {
  if (/^\s*(?:#\s*)?(?:SKIP(?:PED)?|skipping)\b/im.test(output)) return true
  return [...output.matchAll(/(?:#|ℹ)\s+skipped\s+(\d+)|(?<!\d)(\d+)\s+(?:skipped|ignored)\b/gi)]
    .some(match => Number(match[1] ?? match[2]) > 0)
}

async function runRustSelector(args) {
  const cargoArgs = [...args, '--', '--test-threads=1']
  const result = await runCommand('podman', [
    'exec', composeContext.apiContainer,
    'sh', '-lc',
    `cd /workspace/apps/api && /usr/local/cargo/bin/cargo ${cargoArgs.join(' ')}`,
  ], { timeoutMs: 30 * 60 * 1000 })
  const validated = result.code === 0 && /\brunning\s+0\s+tests\b/i.test(result.output)
    ? { ...result, code: 1, output: result.output + '\nselector executed zero tests\n' }
    : result
  rustResults.push(validated)
  return validated
}

try {
  if (!Number.isInteger(providerPort) || providerPort < 1024 || providerPort > 65535) {
    throw new ProfileContractError('AUTH_TEST_LOCAL_PROVIDER_PORT must be a valid local TCP port')
  }
  assertLocalTarget({
    webUrl,
    apiUrl,
    discoveryUrl: providerApiOrigin + '/.well-known/openid-configuration',
    userinfoUrl: providerApiOrigin + '/userinfo',
  })
  const runnerEnv = {
    ...process.env,
    AUTH_TEST_PROFILE: 'local-extended',
    AUTH_TEST_TARGET_ORIGIN: webUrl,
    AUTH_TEST_LOCAL_WEB_URL: webUrl,
    AUTH_TEST_LOCAL_API_URL: apiUrl,
    AUTH_TEST_LOCAL_PROVIDER_BROWSER_ORIGIN: providerBrowserOrigin,
    AUTH_TEST_LOCAL_PROVIDER_API_ORIGIN: providerApiOrigin,
    AUTH_TEST_LOCAL_PROVIDER_DISCOVERY_URL: providerApiOrigin + '/.well-known/openid-configuration',
    AUTH_TEST_LOCAL_PROVIDER_USERINFO_URL: providerApiOrigin + '/userinfo',
    AUTH_TEST_LOCAL_PROVIDER_PORT: String(providerPort),
    AUTH_TEST_LOCAL_EMAIL_PROVIDER: 'log',
    AUTH_TEST_LOCAL_OAUTH_EMAIL: email,
    AUTH_TEST_PROVIDER_MODE: 'local-oidc',
  }
  composeContext = await composeUpLocal({ providerApiOrigin, webUrl, providerPort, env: runnerEnv })
  const preflight = await localDependencyPreflight(composeContext, {
    webUrl,
    apiUrl,
    providerBrowserOrigin,
    providerApiOrigin,
  })
  preflightPassed = Boolean(preflight.web && preflight.authServer && preflight.postgres && preflight.provider && preflight.logProvider)

  await runRustSelector([
    'test',
    '--no-fail-fast',
    ...RUST_INTEGRATION_TARGETS.flatMap(target => ['--test', target]),
  ])
  for (const filter of RUST_LIBRARY_FILTERS) {
    await runRustSelector(['test', '--lib', '--no-fail-fast', filter])
  }
  rustResult = {
    code: rustResults.some(result => result.code !== 0) ? 1 : 0,
    output: rustResults.map(result => result.output).join('\n'),
  }

  const webTestDirectory = resolve(REPO_ROOT, 'apps/web/test')
  for (const directory of WEB_EXTENDED_DIRECTORIES) {
    const files = await testFiles(resolve(webTestDirectory, directory))
    if (files.length === 0) {
      throw new ProfileContractError('local extended profile found no Web test files in ' + directory)
    }
    const relativeFiles = files.map(file => relative(resolve(REPO_ROOT, 'apps/web'), file).replaceAll('\\', '/'))
    // Keep each explicit directory in its own process. Windows shell command
    // shims do not preserve a long variadic argument list reliably, and a
    // truncated list would accidentally fall back to tsx test discovery.
    const result = await runCommand('pnpm', ['--filter', 'web', 'exec', 'tsx', '--test', ...relativeFiles], {
      cwd: REPO_ROOT,
      timeoutMs: 30 * 60 * 1000,
    })
    webResults.push(result.code === 0 && countTestOutput(result.output).executed === 0
      ? { ...result, code: 1, output: result.output + '\nselector executed zero tests\n' }
      : result)
  }
  webResult = {
    code: webResults.some(result => result.code !== 0) ? 1 : 0,
    output: webResults.map(result => result.output).join('\n'),
  }
} catch (error) {
  failure = error
  process.stderr.write(redactText(error instanceof Error ? error.message : String(error)) + '\n')
} finally {
  const rustCounts = countTestOutput(rustResult.output)
  const webCounts = countTestOutput(webResult.output)
  const counts = mergeCounts(rustCounts, webCounts)
  const rustHasSkips = hasSelectedSkips(rustResult.output)
  const webHasSkips = hasSelectedSkips(webResult.output)
  const failureReasons = [
    ...(failure ? ['setup error'] : []),
    ...(!preflightPassed ? ['dependency preflight failed'] : []),
    ...(rustResult.code !== 0 ? [`Rust selector exit ${rustResult.code}`] : []),
    ...(webResult.code !== 0 ? [`Web selector exit ${webResult.code}`] : []),
    ...(counts.failed > 0 ? [`reported test failures ${counts.failed}`] : []),
    ...(counts.skipped > 0 ? [`reported skips ${counts.skipped}`] : []),
    ...(rustHasSkips ? ['Rust selector reported a skip/ignored test'] : []),
    ...(webHasSkips ? ['Web selector reported a skip'] : []),
  ]
  const failed = failureReasons.length > 0
  await writeExecutionReport({
    profile: 'local-extended',
    targetOrigin: webUrl,
    runId,
    environmentGuard: 'PASS: assertLocalTarget',
    selectors: [
      'Cargo integration targets: ' + RUST_INTEGRATION_TARGETS.join(', '),
      'Cargo library filters: ' + RUST_LIBRARY_FILTERS.join(', '),
      'Web auth/security directories: ' + WEB_EXTENDED_DIRECTORIES.join(', '),
    ],
    dependencyPreflight: preflightPassed ? 'PASS' : 'FAIL',
    counts,
    providerMode: 'local OIDC seam + existing Rust/Web deep tests',
    mailEvidence: 'EMAIL_PROVIDER=log preflight only; no extended profile code extraction',
    evidenceClass: 'full local Rust integration/unit + existing Web tests; no duplicate browser flow suite',
    cleanupResult: 'local OIDC provider and Compose services preserved under the development project',
    result: failed ? 'FAIL' : 'PASS',
    limitations: [
      'This profile reuses the repository deep Rust/Web tests and does not repeat the local essential browser flows.',
      'Any selected Rust/Web skip or ignored test is treated as a profile failure.',
      'Production smoke and provider acceptance were not executed; no approved public target, mailbox, or provider credentials were available in this workspace.',
      ...(failureReasons.length > 0 ? ['Failure reasons: ' + failureReasons.join('; ')] : []),
      ...(failure ? ['Setup error: ' + redactText(failure instanceof Error ? failure.message : String(failure))] : []),
    ],
  })
  if (failureReasons.length > 0) {
    process.stderr.write('Local extended failure reasons: ' + failureReasons.join('; ') + '\n')
  }
  if (rustResult.code !== 0) {
    process.stderr.write('Rust extended test command failed:\n' + redactText(rustResult.output).slice(-6000) + '\n')
  }
  if (webResult.code !== 0) {
    process.stderr.write('Web extended test command failed:\n' + redactText(webResult.output).slice(-6000) + '\n')
  }
  if (failed) process.exitCode = 1
}
