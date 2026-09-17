import {
  ProfileContractError,
  assertProductionTarget,
  countTestOutput,
  envValue,
  fetchJson,
  readProfileSummary,
  redactText,
  runCommand,
  waitForHttp,
  writeExecutionReport,
} from './auth-profile-common.mjs'

const webUrl = envValue('AUTH_TEST_PRODUCTION_WEB_URL', '').replace(/\/$/, '')
const runId = envValue('AUTH_TEST_RUN_ID', `smoke-${Date.now()}`)
let target
let guardPassed = false
let preflightPassed = false
let failure
let playwrightResult = { code: 1, output: '' }
const runStartedAt = Date.now()

function runSummary(summary) {
  if (!summary || !summary.generatedAt) return undefined
  return Date.parse(summary.generatedAt) >= runStartedAt ? summary : undefined
}

try {
  // This guard intentionally runs before the first target network request.
  target = assertProductionTarget({ webUrl })
  guardPassed = true
  await waitForHttp(webUrl + '/api/health', { expectedStatus: 200, timeoutMs: 60_000 })
  const openapi = await fetchJson(webUrl + '/api-docs/openapi.json')
  if (![401, 403, 404].includes(openapi.response.status)) {
    throw new ProfileContractError('public OpenAPI endpoint is available; production smoke requires it to be unavailable')
  }
  preflightPassed = true
  playwrightResult = await runCommand('pnpm', [
    'exec', 'playwright', 'test', '--config=playwright.auth.production-smoke.config.ts',
  ], {
    env: {
      ...process.env,
      AUTH_TEST_PROFILE: 'production-smoke',
      AUTH_TEST_TARGET_ORIGIN: target.origin,
      AUTH_TEST_PRODUCTION_WEB_URL: webUrl,
    },
    timeoutMs: 15 * 60 * 1000,
  })
} catch (error) {
  failure = error
  process.stderr.write(redactText(error instanceof Error ? error.message : String(error)) + '\n')
} finally {
  const summary = runSummary(await readProfileSummary())
  const counts = summary
    ? {
        executed: Number(summary.executed || 0),
        failed: Number(summary.failed || 0),
        skipped: Number(summary.skipped || 0),
        notApplicable: Number(summary.notApplicable || 0),
      }
    : {
        ...countTestOutput(playwrightResult.output),
        notApplicable: 0,
      }
  const failed = Boolean(
    failure
      || !preflightPassed
      || playwrightResult.code !== 0
      || counts.failed > 0
      || counts.skipped > 0,
  )
  const result = failed ? 'FAIL' : counts.notApplicable > 0 ? 'PASS WITH LIMITATIONS' : 'PASS'
  await writeExecutionReport({
    profile: 'production-smoke',
    targetOrigin: webUrl || 'unvalidated',
    runId,
    environmentGuard: guardPassed ? 'PASS: assertProductionTarget' : 'FAIL before network: assertProductionTarget',
    selectors: [
      'Public boundary: tests/auth/production-smoke/public-boundary.spec.ts',
      'Preflight: HTTPS target, /api/health, public OpenAPI unavailable',
    ],
    dependencyPreflight: preflightPassed ? 'PASS' : 'FAIL',
    counts,
    providerMode: 'none; production smoke intentionally excludes external provider credentials',
    mailEvidence: 'not applicable; smoke lane never reads a mailbox or server email log',
    evidenceClass: 'public HTTPS runtime/browser + security/CORS/OpenAPI boundary probes',
    cleanupResult: 'no deployment or production state was modified',
    result,
    limitations: [
      'Real provider, mailbox, and Turnstile acceptance belongs to production-provider.',
      ...(counts.notApplicable > 0 ? ['One or more optional smoke evidence items were explicitly marked Not Applicable by missing operator probe/credentials.'] : []),
      ...(failure ? ['Setup or validation error: ' + redactText(failure instanceof Error ? failure.message : String(failure))] : []),
    ],
  })
  if (failed) process.exitCode = 1
}
