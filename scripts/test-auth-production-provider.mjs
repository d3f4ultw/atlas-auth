import {
  ProfileContractError,
  assertProductionTarget,
  assertProviderPrerequisites,
  assertProductionUrl,
  countTestOutput,
  envValue,
  readProfileSummary,
  redactText,
  runCommand,
  writeExecutionReport,
} from './auth-profile-common.mjs'

const webUrl = envValue('AUTH_TEST_PRODUCTION_WEB_URL', '').replace(/\/$/, '')
const runId = envValue('AUTH_TEST_RUN_ID', `provider-${Date.now()}`)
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
  // All safety and credential checks happen before the first provider request.
  target = assertProductionTarget({ webUrl })
  guardPassed = true
  if (envValue('AUTH_TEST_PROVIDER_MODE', '').toLowerCase() !== 'real') {
    throw new ProfileContractError('production-provider requires AUTH_TEST_PROVIDER_MODE=real')
  }
  assertProviderPrerequisites([
    'AUTH_TEST_ACCOUNT_EMAIL',
    'AUTH_TEST_ACCOUNT_PASSWORD',
    'AUTH_TEST_ACCOUNT_NEW_PASSWORD',
    'AUTH_TEST_GOOGLE_LOGIN_MODE',
    'AUTH_TEST_TURNSTILE_MODE',
  ], 'production-provider')
  if (envValue('AUTH_TEST_ACCOUNT_PASSWORD') === envValue('AUTH_TEST_ACCOUNT_NEW_PASSWORD')) {
    throw new ProfileContractError('production-provider account passwords must be distinct')
  }

  const mailboxUrl = envValue('AUTH_TEST_MAILBOX_API_URL', '')
  const manualAcceptance = envValue('AUTH_TEST_MANUAL_PROVIDER_ACCEPTANCE', '').toLowerCase() === 'true'
  if (!manualAcceptance) {
    assertProviderPrerequisites(['AUTH_TEST_MAILBOX_API_URL', 'AUTH_TEST_MAILBOX_TOKEN'], 'production-provider')
    assertProductionUrl(mailboxUrl, 'AUTH_TEST_MAILBOX_API_URL')
  } else if (mailboxUrl) {
    assertProductionUrl(mailboxUrl, 'AUTH_TEST_MAILBOX_API_URL')
  }

  const googleMode = envValue('AUTH_TEST_GOOGLE_LOGIN_MODE').toLowerCase()
  if (!['automated', 'manual'].includes(googleMode)) {
    throw new ProfileContractError('AUTH_TEST_GOOGLE_LOGIN_MODE must be automated or manual')
  }
  if (googleMode === 'automated') {
    assertProviderPrerequisites(['AUTH_TEST_GOOGLE_EMAIL', 'AUTH_TEST_GOOGLE_PASSWORD'], 'production-provider')
  } else if (envValue('AUTH_TEST_HEADFUL', '').toLowerCase() !== 'true') {
    throw new ProfileContractError('manual Google acceptance requires AUTH_TEST_HEADFUL=true')
  }

  const turnstileMode = envValue('AUTH_TEST_TURNSTILE_MODE').toLowerCase()
  if (!['real', 'manual', 'disabled'].includes(turnstileMode)) {
    throw new ProfileContractError('AUTH_TEST_TURNSTILE_MODE must be real, manual, or disabled')
  }
  if (turnstileMode === 'disabled' && envValue('AUTH_TEST_TURNSTILE_DISABLED', '').toLowerCase() !== 'true') {
    throw new ProfileContractError('TURNSTILE disabled mode requires AUTH_TEST_TURNSTILE_DISABLED=true')
  }

  preflightPassed = true
  playwrightResult = await runCommand('pnpm', [
    'exec', 'playwright', 'test', '--config=playwright.auth.production-provider.config.ts',
  ], {
    env: {
      ...process.env,
      AUTH_TEST_PROFILE: 'production-provider',
      AUTH_TEST_TARGET_ORIGIN: webUrl,
      AUTH_TEST_PRODUCTION_WEB_URL: webUrl,
      AUTH_TEST_PROVIDER_MODE: 'real',
    },
    timeoutMs: 45 * 60 * 1000,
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
    profile: 'production-provider',
    targetOrigin: webUrl || 'unvalidated',
    runId,
    environmentGuard: guardPassed ? 'PASS: assertProductionTarget' : 'FAIL before network: assertProductionTarget',
    selectors: [
      'Playwright config: playwright.auth.production-provider.config.ts -> tests/auth/production-provider/**',
      'Mailbox: tests/auth/support/mailbox-adapter.ts',
      'Provider modes: real Google/Turnstile configuration only',
    ],
    dependencyPreflight: preflightPassed ? 'PASS' : 'FAIL',
    counts,
    providerMode: 'real deployed email provider/mailbox + real Google when enabled + real Turnstile mode',
    mailEvidence: 'dedicated synthetic mailbox adapter or explicit manual acceptance; never server logs',
    evidenceClass: 'real production/staging runtime/browser/provider acceptance',
    cleanupResult: 'no deployment or production state was modified',
    result,
    limitations: [
      'This command never falls back to a local OAuth provider, mock mailbox, logged email code, or synthetic Turnstile response.',
      ...(counts.notApplicable > 0 ? ['A provider explicitly disabled by target configuration or an explicitly selected manual mailbox acceptance was marked Not Applicable.'] : []),
      ...(failure ? ['Guard or validation error: ' + redactText(failure instanceof Error ? failure.message : String(failure))] : []),
    ],
  })
  if (failed) process.exitCode = 1
}
