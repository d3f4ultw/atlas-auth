import { resolve } from 'node:path'
import {
  LOCAL_DEFAULTS,
  ProfileContractError,
  assertLocalTarget,
  composeUpLocal,
  countTestOutput,
  envValue,
  fetchJson,
  localDependencyPreflight,
  mergeCounts,
  readProfileSummary,
  redactText,
  runCommand,
  writeExecutionReport,
} from './auth-profile-common.mjs'

const runId = envValue('AUTH_TEST_RUN_ID', `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`)
const webUrl = envValue('AUTH_TEST_LOCAL_WEB_URL', LOCAL_DEFAULTS.webUrl).replace(/\/$/, '')
const apiUrl = envValue('AUTH_TEST_LOCAL_API_URL', LOCAL_DEFAULTS.apiUrl).replace(/\/$/, '')
const providerPort = Number(envValue('AUTH_TEST_LOCAL_PROVIDER_PORT', String(LOCAL_DEFAULTS.providerPort)))
const providerBrowserOrigin = webUrl + '/api/bff/auth/oauth/local-provider'
const providerApiOrigin = 'http://local-oauth-provider:3900'
const email = envValue('AUTH_TEST_EMAIL', `atlas-auth-${runId}@example.test`)
const oauthEmail = envValue('AUTH_TEST_LOCAL_OAUTH_EMAIL', `atlas-oauth-${runId}@example.test`)
const oauthSubject = envValue('AUTH_TEST_LOCAL_OAUTH_SUBJECT', `atlas-local-oauth-${runId}`)

let context
let guardPassed = false
let preflightPassed = false
let preflightError
let playwrightResult = { code: 1, output: '' }
let statusResult = { code: 1, output: '' }
const runStartedAt = Date.now()

function selectedTestWasSkipped(output) {
  if (/^\s*(?:#\s*)?(?:SKIP(?:PED)?|skipping)\b/im.test(output)) return true
  return [...output.matchAll(/(?:#|ℹ)\s+skipped\s+(\d+)|(?<!\d)(\d+)\s+(?:skipped|ignored)\b/gi)]
    .some(match => Number(match[1] ?? match[2]) > 0)
}

function summaryForRun(summary, startedAt) {
  if (!summary || !summary.generatedAt) return undefined
  const timestamp = Date.parse(summary.generatedAt)
  return Number.isFinite(timestamp) && timestamp >= startedAt ? summary : undefined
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
  guardPassed = true

  const runnerEnv = {
    ...process.env,
    AUTH_TEST_PROFILE: 'local',
    AUTH_TEST_TARGET_ORIGIN: webUrl,
    AUTH_TEST_LOCAL_WEB_URL: webUrl,
    AUTH_TEST_LOCAL_API_URL: apiUrl,
    AUTH_TEST_LOCAL_PROVIDER_BROWSER_ORIGIN: providerBrowserOrigin,
    AUTH_TEST_LOCAL_PROVIDER_API_ORIGIN: providerApiOrigin,
    AUTH_TEST_LOCAL_PROVIDER_DISCOVERY_URL: providerApiOrigin + '/.well-known/openid-configuration',
    AUTH_TEST_LOCAL_PROVIDER_USERINFO_URL: providerApiOrigin + '/userinfo',
    AUTH_TEST_LOCAL_PROVIDER_PORT: String(providerPort),
    AUTH_TEST_LOCAL_EMAIL_PROVIDER: 'log',
    AUTH_TEST_LOCAL_OAUTH_EMAIL: oauthEmail,
    AUTH_TEST_LOCAL_OAUTH_SUBJECT: oauthSubject,
    AUTH_TEST_EMAIL: email,
    AUTH_TEST_RUN_ID: runId,
    AUTH_TEST_APP_ENV: 'development',
    AUTH_TEST_PROVIDER_MODE: 'local-oidc',
  }
  context = await composeUpLocal({
    providerApiOrigin,
    webUrl,
    providerPort,
    env: runnerEnv,
  })
  const preflight = await localDependencyPreflight(context, {
    webUrl,
    apiUrl,
    providerBrowserOrigin,
    providerApiOrigin,
  })
  preflightPassed = Boolean(preflight.web && preflight.authServer && preflight.postgres && preflight.provider && preflight.logProvider)

  playwrightResult = await runCommand('pnpm', [
    'exec',
    'playwright',
    'test',
    '--config=playwright.auth.local.config.ts',
  ], {
    env: {
      ...runnerEnv,
      AUTH_TEST_LOCAL_API_CONTAINER: context.apiContainer,
    },
    timeoutMs: 20 * 60 * 1000,
  })

  statusResult = await runCommand('podman', [
    'exec',
    context.apiContainer,
    'sh',
    '-lc',
    'cd /workspace/apps/api && /usr/local/cargo/bin/cargo test --test users_status_enforcement status_transition_denies_live_access_refresh_and_sensitive_paths -- --nocapture',
  ], { timeoutMs: 10 * 60 * 1000 })
  if (selectedTestWasSkipped(statusResult.output)) {
    statusResult = { ...statusResult, code: statusResult.code || 1 }
  }
} catch (error) {
  preflightError = error
  if (error instanceof Error) process.stderr.write(redactText(error.message) + '\n')
  else process.stderr.write('local auth profile failed before completion\n')
} finally {
  if (playwrightResult.code !== 0 && playwrightResult.output) {
    process.stderr.write(redactText(playwrightResult.output).slice(-6000) + '\n')
  }
  if (statusResult.code !== 0 && statusResult.output) {
    process.stderr.write(redactText(statusResult.output).slice(-3000) + '\n')
  }
  const summary = summaryForRun(await readProfileSummary(), runStartedAt)
  const playwrightCounts = summary
    ? {
        executed: Number(summary.executed || 0),
        failed: Number(summary.failed || 0),
        skipped: Number(summary.skipped || 0),
        notApplicable: Number(summary.notApplicable || 0),
      }
    : {
        executed: 0,
        failed: playwrightResult.code === 0 ? 0 : 1,
        skipped: selectedTestWasSkipped(playwrightResult.output) ? 1 : 0,
        notApplicable: 0,
      }
  const statusCounts = countTestOutput(statusResult.output)
  const counts = mergeCounts(playwrightCounts, statusCounts)
  const failed = Boolean(
    preflightError
      || !preflightPassed
      || playwrightResult.code !== 0
      || statusResult.code !== 0
      || counts.failed > 0
      || counts.skipped > 0
      || selectedTestWasSkipped(statusResult.output),
  )
  const result = failed ? 'FAIL' : 'PASS'
  await writeExecutionReport({
    profile: 'local-essential',
    targetOrigin: webUrl,
    runId,
    environmentGuard: guardPassed ? 'PASS: assertLocalTarget' : 'FAIL before network: assertLocalTarget',
    selectors: [
      'Playwright config: playwright.auth.local.config.ts -> tests/auth/local-essential/**',
      'Cargo target: users_status_enforcement::status_transition_denies_live_access_refresh_and_sensitive_paths',
    ],
    dependencyPreflight: preflightPassed ? 'PASS' : 'FAIL',
    counts,
    providerMode: 'local OIDC seam + EMAIL_PROVIDER=log',
    mailEvidence: 'email_sensitive API log + exact local reader; no database code lookup',
    evidenceClass: 'runtime/browser + AuthServer/PostgreSQL + local email-sensitive log + targeted Rust denial',
    cleanupResult: 'local OIDC provider and Compose services preserved under the development project',
    result,
    limitations: [
      'The local provider is a development-only OIDC seam; it is not evidence for Google, Turnstile, SMTP, or a real mailbox.',
      'Production smoke and provider acceptance were not executed; no approved public target, mailbox, or provider credentials were available in this workspace.',
      'The generated report contains no raw email code, password, cookie, token, recovery code, TOTP secret, or provider credential.',
      ...(preflightError ? ['Preflight or setup error: ' + redactText(preflightError instanceof Error ? preflightError.message : String(preflightError))] : []),
    ],
  })
  if (failed) process.exitCode = 1
}
