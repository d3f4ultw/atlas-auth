import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const validatorPath = path.join(repositoryRoot, 'scripts/validate-development-env')

function validApi(overrides = {}) {
  return {
    APP_ENV: 'development',
    DATABASE_URL: 'postgresql://127.0.0.1:5432/atlas_auth_test',
    CORS_ALLOWED_ORIGINS: 'http://localhost:3001',
    JWT_ACCESS_SECRET: 'synthetic-local-fixture',
    EMAIL_PROVIDER: 'smtp',
    EMAIL_FROM: 'no-reply@atlas.test',
    SMTP_HOST: '127.0.0.1',
    SMTP_PORT: '1025',
    SMTP_TLS_MODE: 'none',
    ...overrides,
  }
}

function validWeb() {
  return {
    APP_ENV: 'development',
    NUXT_PUBLIC_WEB_URL: 'http://localhost:3001',
    AUTH_ORIGIN: 'http://localhost:3001/api/auth',
    NUXT_AUTH_SERVER_BASE_URL: 'http://127.0.0.1:3000',
    NUXT_WEB_DB_URL: 'postgresql://127.0.0.1:5432/atlas_web_test',
    NUXT_SECRET: 'synthetic-local-fixture',
    NUXT_AUTH_CHALLENGE_COOKIE_NAME: 'atlas.test.challenge',
    NUXT_SENSITIVE_REAUTH_COOKIE_NAME: 'atlas.test.reauth',
  }
}

function serializeEnv(values) {
  return Object.entries(values)
    .filter(([, value]) => value !== undefined)
    .map(([key, value]) => `${key}=${value}`)
    .join('\n') + '\n'
}

function runValidation(apiOverrides = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'atlas-smtp-validator-'))
  const apiEnv = path.join(directory, 'api.env')
  const webEnv = path.join(directory, 'web.env')
  fs.writeFileSync(apiEnv, serializeEnv(validApi(apiOverrides)))
  fs.writeFileSync(webEnv, serializeEnv(validWeb()))

  try {
    const result = spawnSync(process.execPath, [
      validatorPath,
      '--mode', 'linux-native',
      '--api-env', apiEnv,
      '--web-env', webEnv,
    ], {
      cwd: repositoryRoot,
      encoding: 'utf8',
      timeout: 5000,
    })
    return {
      status: result.status,
      output: `${result.stdout || ''}${result.stderr || ''}`,
      error: result.error,
    }
  } finally {
    fs.rmSync(directory, { recursive: true, force: true })
  }
}

function runContainerValidation(deploymentOverrides = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'atlas-compose-validator-'))
  const apiEnv = path.join(directory, 'api.env')
  const webEnv = path.join(directory, 'web.env')
  const deploymentEnv = path.join(directory, 'deployment.env')
  fs.writeFileSync(apiEnv, serializeEnv(validApi()))
  fs.writeFileSync(webEnv, serializeEnv(validWeb()))
  fs.writeFileSync(deploymentEnv, serializeEnv({
    DEV_PROJECT_NAME: 'fixture-development',
    DEV_NETWORK_NAME: 'fixture-network',
    DEV_WEB_PORT: '3101',
    DEV_API_PORT: '3100',
    DEV_AUTH_POSTGRES_PORT: '15433',
    DEV_WEB_POSTGRES_PORT: '15434',
    DEV_AUTH_POSTGRES_VOLUME: 'fixture-auth-volume',
    DEV_WEB_POSTGRES_VOLUME: 'fixture-web-volume',
    DEV_AUTH_POSTGRES_DB: 'fixture_auth',
    DEV_AUTH_POSTGRES_USER: 'fixture_admin',
    DEV_AUTH_POSTGRES_PASSWORD: 'fixture-bootstrap-secret',
    DEV_AUTH_RUNTIME_PASSWORD: 'fixture-runtime-secret',
    DEV_WEB_POSTGRES_DB: 'fixture_web',
    DEV_WEB_POSTGRES_USER: 'fixture_web',
    DEV_WEB_POSTGRES_PASSWORD: 'fixture-web-secret',
    ...deploymentOverrides,
  }))

  try {
    const result = spawnSync(process.execPath, [
      validatorPath,
      '--mode', 'local-container',
      '--api-env', apiEnv,
      '--web-env', webEnv,
      '--deployment-env', deploymentEnv,
    ], { cwd: repositoryRoot, encoding: 'utf8', timeout: 5000 })
    return { status: result.status, output: `${result.stdout || ''}${result.stderr || ''}`, error: result.error }
  } finally {
    fs.rmSync(directory, { recursive: true, force: true })
  }
}

test('accepts separate Auth bootstrap and runtime passwords in container mode', () => {
  const result = runContainerValidation()
  assert.equal(result.error, undefined)
  assert.equal(result.status, 0, result.output)
})

test('uses the Compose default Auth database when no database is configured', () => {
  const result = runContainerValidation({ DEV_AUTH_POSTGRES_DB: undefined })
  assert.equal(result.error, undefined)
  assert.equal(result.status, 0, result.output)
})

test('pins Compose Auth connections to the public schema and migrator owner', () => {
  const source = fs.readFileSync(path.join(repositoryRoot, 'compose.development.yaml'), 'utf8')
  function serviceOptions(name) {
    const service = source.match(new RegExp(`^  ${name}:\\n([\\s\\S]*?)(?=^  [a-z][a-z0-9-]*:\\n|^networks:\\n)`, 'm'))
    assert.ok(service, `missing ${name} service`)
    const connection = service[1].match(/^\s+DATABASE_URL:\s*"([^"]+)"/m)
    assert.ok(connection, `missing ${name} DATABASE_URL`)
    const interpolated = connection[1].replace(/\$\{[^}]+\}/g, 'fixture')
    return new URL(interpolated).searchParams.getAll('options')
  }
  assert.deepEqual(serviceOptions('api'), ['-c search_path=public'])
  assert.deepEqual(serviceOptions('auth-db-migrate'), ['-c role=atlas_auth_owner -c search_path=public'])
})

test('requires a runtime password distinct from the bootstrap password', () => {
  const missing = runContainerValidation({ DEV_AUTH_RUNTIME_PASSWORD: '' })
  assert.notEqual(missing.status, 0)
  assert.match(missing.output, /DEV_AUTH_RUNTIME_PASSWORD\) is missing or empty/)

  const reused = runContainerValidation({ DEV_AUTH_RUNTIME_PASSWORD: 'fixture-bootstrap-secret' })
  assert.notEqual(reused.status, 0)
  assert.match(reused.output, /DEV_AUTH_RUNTIME_PASSWORD must differ from DEV_AUTH_POSTGRES_PASSWORD/)
})

test('rejects URI-unsafe characters in Auth Compose passwords', () => {
  for (const key of ['DEV_AUTH_POSTGRES_PASSWORD', 'DEV_AUTH_RUNTIME_PASSWORD']) {
    for (const value of ['fixture#secret', 'fixture%secret', 'fixture/secret', 'fixture secret']) {
      const result = runContainerValidation({ [key]: value })
      assert.notEqual(result.status, 0)
      assert.match(result.output, new RegExp(`${key} must contain only ASCII letters, digits, and -\\._~`))
    }
  }
})

test('rejects URI-unsafe characters in the Auth bootstrap user and database', () => {
  for (const key of ['DEV_AUTH_POSTGRES_USER', 'DEV_AUTH_POSTGRES_DB']) {
    const result = runContainerValidation({ [key]: 'fixture/name' })
    assert.notEqual(result.status, 0)
    assert.match(result.output, new RegExp(`${key} must contain only ASCII letters, digits, and -\\._~`))
  }
})

test('accepts development loopback plaintext without SMTP credentials', () => {
  const result = runValidation()

  assert.equal(result.error, undefined)
  assert.equal(result.status, 0, result.output)
  assert.match(result.output, /validation passed/)
})

test('accepts explicit empty credentials and normalizes the SMTP provider name', () => {
  const result = runValidation({
    EMAIL_PROVIDER: ' SMTP ',
    SMTP_USER: '',
    SMTP_PASS: '',
  })

  assert.equal(result.status, 0, result.output)
})

test('accepts IPv6 loopback plaintext', () => {
  const result = runValidation({ SMTP_HOST: '::1' })

  assert.equal(result.status, 0, result.output)
})

test('rejects plaintext SMTP outside exact development APP_ENV', () => {
  for (const APP_ENV of ['staging', 'production', 'Development']) {
    const result = runValidation({ APP_ENV })

    assert.notEqual(result.status, 0)
    assert.match(result.output, /SMTP_TLS_MODE=none requires API APP_ENV exactly development/)
  }
})

test('rejects hostnames and non-loopback addresses for plaintext SMTP', () => {
  for (const SMTP_HOST of ['localhost', '192.0.2.10', '0.0.0.0']) {
    const result = runValidation({ SMTP_HOST })

    assert.notEqual(result.status, 0)
    assert.match(result.output, /SMTP_TLS_MODE=none requires SMTP_HOST to be a literal loopback IP address/)
  }
})

test('rejects SMTP credentials in plaintext mode', () => {
  for (const overrides of [
    { SMTP_USER: 'test-user' },
    { SMTP_PASS: 'test-pass' },
  ]) {
    const result = runValidation(overrides)

    assert.notEqual(result.status, 0)
    assert.match(result.output, /must be absent or empty when SMTP_TLS_MODE=none/)
  }
})

test('rejects explicit legacy TLS flags with SMTP_TLS_MODE=none', () => {
  for (const SMTP_SECURE of ['true', 'false']) {
    const result = runValidation({ SMTP_SECURE })

    assert.notEqual(result.status, 0)
    assert.match(result.output, /SMTP_TLS_MODE=none must not be combined with SMTP_SECURE/)
  }
})

test('accepts matching explicit TLS modes and legacy flags', () => {
  const cases = [
    { SMTP_TLS_MODE: 'implicit', SMTP_SECURE: 'true' },
    { SMTP_TLS_MODE: 'starttls', SMTP_SECURE: 'false' },
    { SMTP_TLS_MODE: '"  StArTtLs  "', SMTP_SECURE: 'false' },
  ]

  for (const overrides of cases) {
    const result = runValidation({
      ...overrides,
      SMTP_USER: 'test-user',
      SMTP_PASS: 'test-pass',
    })

    assert.equal(result.status, 0, result.output)
  }
})

test('normalizes SMTP_TLS_MODE case and surrounding whitespace', () => {
  const starttls = runValidation({
    SMTP_TLS_MODE: '"  StArTtLs  "',
    SMTP_USER: 'test-user',
    SMTP_PASS: 'test-pass',
  })
  const plaintext = runValidation({ SMTP_TLS_MODE: '" NoNe "' })

  assert.equal(starttls.status, 0, starttls.output)
  assert.equal(plaintext.status, 0, plaintext.output)
})

test('rejects conflicting explicit TLS modes and legacy flags', () => {
  for (const overrides of [
    { SMTP_TLS_MODE: 'implicit', SMTP_SECURE: 'false' },
    { SMTP_TLS_MODE: 'starttls', SMTP_SECURE: 'true' },
  ]) {
    const result = runValidation({
      ...overrides,
      SMTP_USER: 'test-user',
      SMTP_PASS: 'test-pass',
    })

    assert.notEqual(result.status, 0)
    assert.match(result.output, /SMTP_TLS_MODE conflicts with SMTP_SECURE/)
  }
})

test('preserves legacy implicit and STARTTLS modes when the new mode is absent', () => {
  for (const SMTP_SECURE of ['true', 'false']) {
    const result = runValidation({
      SMTP_TLS_MODE: undefined,
      SMTP_SECURE,
      SMTP_USER: 'test-user',
      SMTP_PASS: 'test-pass',
    })

    assert.equal(result.status, 0, result.output)
  }
})

test('rejects invalid SMTP_TLS_MODE and SMTP_SECURE values', () => {
  for (const overrides of [
    { SMTP_TLS_MODE: '' },
    { SMTP_TLS_MODE: 'opportunistic' },
    { SMTP_TLS_MODE: undefined, SMTP_SECURE: 'yes' },
  ]) {
    const result = runValidation(overrides)

    assert.notEqual(result.status, 0)
    assert.match(result.output, /SMTP_TLS_MODE must be implicit, starttls, or none|SMTP_SECURE must be exactly true or false/)
  }
})

test('requires sender, host, and port for SMTP mode', () => {
  for (const key of ['EMAIL_FROM', 'SMTP_HOST', 'SMTP_PORT']) {
    const result = runValidation({ [key]: undefined })

    assert.notEqual(result.status, 0)
    assert.match(result.output, new RegExp(`${key}\\) is missing or empty`))
  }
})

test('preserves credential requirements for secure SMTP modes', () => {
  const result = runValidation({
    SMTP_TLS_MODE: 'implicit',
    SMTP_USER: undefined,
    SMTP_PASS: undefined,
  })

  assert.notEqual(result.status, 0)
  assert.match(result.output, /SMTP username \(SMTP_USER\) is missing or empty/)
  assert.match(result.output, /SMTP password \(SMTP_PASS\) is missing or empty/)
})
