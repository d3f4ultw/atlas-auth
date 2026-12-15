// Run from apps/web with pnpm exec node --env-file=../../.git/s05a-web.env test/s05a/dev.mjs
import { randomBytes } from 'node:crypto'
import { unlinkSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawn } from 'node:child_process'
import { stripVTControlCharacters } from 'node:util'

const origin = 'http://127.0.0.1:38761'
const secret = randomBytes(48).toString('hex')
const secretPath = resolve(process.cwd(), '../../.git/s05a-test-key')
const countPath = resolve(process.cwd(), '../../.git/s05a-read-counts.log')
const readyPath = resolve(process.cwd(), '../../.git/s05a-ready')
writeFileSync(secretPath, secret, { flag: 'wx', mode: 0o600 })
try {
  writeFileSync(countPath, '', { flag: 'wx', mode: 0o600 })
} catch (error) {
  unlinkSync(secretPath)
  throw error
}
try {
  writeFileSync(readyPath, 'starting\n', { flag: 'wx', mode: 0o600 })
} catch (error) {
  unlinkSync(secretPath)
  unlinkSync(countPath)
  throw error
}
const server = spawn('pnpm', ['exec', 'nuxt', 'dev', '--extends', './test/s05a',
  '--host', '127.0.0.1', '--port', '38761', '--no-tui'], {
  stdio: ['inherit', 'pipe', 'pipe'],
  env: {
    ...process.env,
    NUXT_SECRET: secret,
    AUTH_ORIGIN: origin + '/api/auth',
    NUXT_PUBLIC_WEB_URL: origin,
    NUXT_AUTH_SERVER_BASE_URL: 'http://127.0.0.1:38762',
    NUXT_AUTH_CHALLENGE_COOKIE_NAME: 'advanced-auth.challenge-token',
    NUXT_SENSITIVE_REAUTH_COOKIE_NAME: 'advanced-auth.sensitive-reauth',
    NUXT_TELEMETRY_DISABLED: '1',
    S05A_READ_COUNT_FILE: countPath,
  },
})
let stopping = false
let cleaned = false
let readinessWritten = false
const readySignals = new Set()

function recordReadiness(line) {
  const plain = stripVTControlCharacters(line)
  if (/\bReady in \d+(?:\.\d+)?s/.test(plain)) readySignals.add('nuxt')
  if (/Vite server built in/.test(plain)) readySignals.add('vite-server')
  if (/Vite client built in/.test(plain)) readySignals.add('vite-client')
  if (readySignals.size === 3 && !readinessWritten) {
    readinessWritten = true
    writeFileSync(readyPath, 'ready\n', { mode: 0o600 })
  }
}

function forwardOutput(stream, destination) {
  let pending = ''
  stream.on('data', (chunk) => {
    destination.write(chunk)
    pending += chunk.toString()
    const lines = pending.split(/\r?\n/)
    pending = lines.pop() ?? ''
    for (const line of lines) recordReadiness(line)
  })
}

forwardOutput(server.stdout, process.stdout)
forwardOutput(server.stderr, process.stderr)

function cleanup() {
  if (cleaned) return
  cleaned = true
  for (const path of [secretPath, countPath, readyPath]) {
    try {
      unlinkSync(path)
    } catch {
      // The temporary files may already have been removed
    }
  }
}

process.once('SIGINT', () => {
  stopping = true
  server.kill('SIGINT')
})
process.once('SIGTERM', () => {
  stopping = true
  server.kill('SIGTERM')
})
server.once('error', () => {
  cleanup()
  process.exitCode = 1
})
server.once('exit', (code) => {
  cleanup()
  process.exitCode = stopping ? 0 : (code ?? 1)
})
