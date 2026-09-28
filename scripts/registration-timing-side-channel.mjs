#!/usr/bin/env node

// Keep the Node entrypoint as a compatibility wrapper around the guarded
// staging-only runner. The Bash runner validates the exact local endpoint,
// real SMTP configuration, database/network labels, and continuation cleanup.
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const runner = fileURLToPath(new URL('./registration-timing-staging-run', import.meta.url))
const result = spawnSync(runner, [], { stdio: 'inherit', env: process.env })

if (result.error) {
  process.stderr.write('staging registration timing runner could not be started\n')
  process.exitCode = 1
} else {
  process.exitCode = result.status ?? 1
}
