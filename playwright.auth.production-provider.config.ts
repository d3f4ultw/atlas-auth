import { defineConfig } from '@playwright/test'
import { resolve } from 'node:path'

export default defineConfig({
  testDir: resolve('tests/auth/production-provider'),
  testMatch: '**/*.spec.ts',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 180_000,
  expect: { timeout: 20_000 },
  outputDir: resolve('test-results/auth-production-provider'),
  use: {
    baseURL: (process.env.AUTH_TEST_PRODUCTION_WEB_URL || '').replace(/\/$/, ''),
    browserName: 'chromium',
    headless: process.env.AUTH_TEST_HEADFUL !== 'true',
    trace: 'off',
  },
  reporter: [
    [resolve('tests/auth/support/auth-reporter.ts'), { profile: 'production-provider' }],
    ['line'],
  ],
})
