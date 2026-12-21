import type { FullConfig, FullResult, Reporter, TestCase, TestResult } from '@playwright/test'
import { mkdir, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'

type ReporterOptions = {
  profile?: string
  target?: string
}

type TestOutcome = {
  status: TestResult['status']
  notApplicable: boolean
}

function isNotApplicable(test: TestCase): boolean {
  return test.annotations.some(annotation => annotation.type === 'not-applicable')
}

/**
 * Profile reporter with an explicit executed/failed/skipped/N/A contract.
 * The runner consumes the JSON file; no test output or credential is copied
 * into the execution report.
 */
export default class AuthProfileReporter implements Reporter {
  private readonly profile: string
  private readonly target: string
  private readonly outcomes = new Map<string, TestOutcome>()

  constructor(options: ReporterOptions = {}) {
    this.profile = options.profile ?? process.env.AUTH_TEST_PROFILE ?? 'unknown'
    this.target = options.target ?? process.env.AUTH_TEST_TARGET_ORIGIN ?? 'unknown'
  }

  onBegin(_config: FullConfig): void {
    this.outcomes.clear()
  }

  onTestEnd(test: TestCase, result: TestResult): void {
    this.outcomes.set(test.id, {
      status: result.status,
      notApplicable: isNotApplicable(test),
    })
  }

  async onEnd(result: FullResult): Promise<void> {
    // `playwright test --list` invokes reporters without executing a test. Do
    // not replace a real run summary with an apparently passing zero-test
    // result that a profile orchestrator could mistake for evidence.
    if (process.argv.includes('--list')) {
      process.stdout.write(
        `AUTH_PROFILE_SUMMARY profile=${this.profile} target=${this.target} `
        + 'status=not-run executed=0 failed=0 skipped=0 not_applicable=0\n',
      )
      return
    }

    let executed = 0
    let failed = 0
    let skipped = 0
    let notApplicable = 0

    for (const outcome of this.outcomes.values()) {
      if (outcome.notApplicable) {
        notApplicable += 1
        continue
      }
      if (outcome.status === 'skipped') {
        skipped += 1
        continue
      }
      executed += 1
      if (outcome.status !== 'passed') failed += 1
    }

    const summary = {
      profile: this.profile,
      target: this.target,
      status: result.status,
      executed,
      failed,
      skipped,
      notApplicable,
      generatedAt: new Date().toISOString(),
    }
    const reportDirectory = resolve(process.cwd(), 'reports')
    await mkdir(reportDirectory, { recursive: true })
    await writeFile(
      resolve(reportDirectory, '.auth-profile-summary.json'),
      JSON.stringify(summary, null, 2) + '\n',
      'utf8',
    )
    process.stdout.write(
      `AUTH_PROFILE_SUMMARY profile=${this.profile} target=${this.target} `
      + `status=${result.status} executed=${executed} failed=${failed} `
      + `skipped=${skipped} not_applicable=${notApplicable}\n`,
    )
  }
}
