import { defineConfig } from '@playwright/test'
import { resolve } from 'node:path'

export default defineConfig({
  testDir: resolve('tests/auth/local-essential'),
  testMatch: '**/*.spec.ts',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 180_000,
  expect: { timeout: 15_000 },
  outputDir: resolve('test-results/auth-local'),
  use: {
    baseURL: (process.env.AUTH_TEST_LOCAL_WEB_URL || 'http://localhost:3101').replace(/\/$/, ''),
    browserName: 'chromium',
    headless: process.env.AUTH_TEST_HEADFUL !== 'true',
    trace: 'off',
    video: 'off',
  },
  reporter: [
    [resolve('tests/auth/support/auth-reporter.ts'), { profile: 'local-essential' }],
    ['line'],
  ],
})
