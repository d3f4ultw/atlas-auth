import { defineConfig } from '@playwright/test'
import { resolve } from 'node:path'

export default defineConfig({
  testDir: resolve('tests/auth/production-smoke'),
  testMatch: '**/*.spec.ts',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  outputDir: resolve('test-results/auth-production-smoke'),
  use: {
    baseURL: (process.env.AUTH_TEST_PRODUCTION_WEB_URL || '').replace(/\/$/, ''),
    browserName: 'chromium',
    headless: process.env.AUTH_TEST_HEADFUL !== 'true',
    trace: 'off',
  },
  reporter: [
    [resolve('tests/auth/support/auth-reporter.ts'), { profile: 'production-smoke' }],
    ['line'],
  ],
})
