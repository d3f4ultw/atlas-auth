import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'

import { RuntimeSecretError, readRuntimeSecret } from '../apps/web/server/utils/runtime-secret.mjs'

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const DEPLOY_SCRIPT = path.join(REPO_ROOT, 'scripts/deploy-atlas-auth')
const RELEASE_SCRIPT = path.join(REPO_ROOT, 'scripts/atlas-release')
const API_FINGERPRINT = 'a'.repeat(64)
const IMAGE_ID = 'sha256:' + 'b'.repeat(64)
const CAPTURED_ENVIRONMENT_KEYS = [
  'DATABASE_URL',
  'DATABASE_URL_FILE',
  'JWT_ACCESS_SECRET',
  'JWT_ACCESS_SECRET_FILE',
  'TOTP_ENCRYPTION_KEY',
  'TOTP_ENCRYPTION_KEY_FILE',
  'EMAIL_OUTBOX_ENCRYPTION_KEY',
  'EMAIL_OUTBOX_ENCRYPTION_KEY_FILE',
  'MIGRATOR_DATABASE_URL',
  'MIGRATOR_DATABASE_URL_FILE',
  'API_MIGRATOR_DATABASE_URL',
  'API_MIGRATOR_DATABASE_URL_FILE',
  'WEB_DATABASE_URL',
  'WEB_DATABASE_URL_FILE',
  'NUXT_SECRET',
  'NUXT_SECRET_FILE',
  'NUXT_WEB_DB_URL',
  'NUXT_WEB_DB_URL_FILE',
  'GOOGLE_CLIENT_SECRET',
  'GOOGLE_CLIENT_SECRET_FILE',
  'TURNSTILE_SECRET_KEY',
  'TURNSTILE_SECRET_KEY_FILE',
  'REDIS_URL',
  'REDIS_URL_FILE',
  'SMTP_USER',
  'SMTP_USER_FILE',
  'SMTP_PASS',
  'SMTP_PASS_FILE',
  'DEPLOYMENT_API_MIGRATOR_DATABASE_URL_FILE',
  'DEPLOYMENT_API_IMAGE',
  'DEPLOYMENT_WEB_IMAGE',
  'UNRELATED_SECRET',
]

function makeComposeConfig({ apiEnvFile, webEnvFile, tlsDirectory }) {
  return {
    name: 'atlas-auth',
    services: {
      web: {
        volumes: [`${path.join(tlsDirectory, 'auth-ca.pem')}:/run/authserver-trust/ca-bundle.pem:ro`],
        env_file: [webEnvFile],
        ports: [{ host_ip: '127.0.0.1', published: '3101', target: 3001 }],
        networks: ['private'],
        environment: {
          APP_ENV: 'production',
          AUTH_ORIGIN: 'https://app.example.com/api/auth',
          NUXT_PUBLIC_WEB_URL: 'https://app.example.com',
          NUXT_AUTH_SERVER_BASE_URL: 'https://api:3000',
          NUXT_AUTH_SERVER_CA_FILE: '/run/authserver-trust/ca-bundle.pem',
          NUXT_SECRET_FILE: '/run/secrets/web-nuxt-secret',
          NUXT_WEB_DB_URL_FILE: '/run/secrets/web-database-url',
          NUXT_AUTH_CHALLENGE_COOKIE_NAME: 'application.challenge-token',
          NUXT_SENSITIVE_REAUTH_COOKIE_NAME: 'application.sensitive-reauth',
          NUXT_CLIENT_IP_MODE: 'trusted-header',
          NUXT_TRUSTED_INGRESS_CIDRS: '10.0.0.0/8',
        },
      },
      api: {
        volumes: [`${path.join(tlsDirectory, 'api-chain.pem')}:/run/authserver-tls/server-chain.pem:ro`, `${path.join(tlsDirectory, 'api-key.pem')}:/run/authserver-tls/server-key.pem:ro`],
        env_file: [apiEnvFile],
        networks: ['private'],
        deploy: { replicas: 1 },
        environment: {
          APP_ENV: 'production',
          AUTH_API_TLS_CERT_FILE: '/run/authserver-tls/server-chain.pem',
          AUTH_API_TLS_KEY_FILE: '/run/authserver-tls/server-key.pem',
          REDIS_ENABLED: 'false',
          OPENAPI_ENABLED: 'false',
          OPENAPI_SWAGGER_UI_ENABLED: 'false',
          AUTH_CLIENT_IP_MODE: 'trusted-header',
          AUTH_TRUSTED_BFF_CIDRS: '10.0.0.0/8',
          DATABASE_URL_FILE: '/run/secrets/api-database-url',
          JWT_ACCESS_SECRET_FILE: '/run/secrets/api-jwt-access-secret',
          TOTP_ENCRYPTION_KEY_FILE: '/run/secrets/api-totp-encryption-key',
          EMAIL_OUTBOX_ENCRYPTION_KEY_FILE: '/run/secrets/api-email-outbox-encryption-key',
          EMAIL_VERIFICATION_HEX_CUTOVER_AT: '2030-01-01T00:00:00Z',
          CORS_ALLOWED_ORIGINS: 'https://app.example.com',
          EMAIL_PROVIDER: 'disabled',
          GOOGLE_OAUTH_ENABLED: 'false',
          TURNSTILE_ENABLED: 'false',
        },
      },
      'auth-postgres': { image: 'postgres:19', networks: ['private'], ports: [] },
      'web-postgres': { image: 'postgres:19', networks: ['private'], ports: [] },
    },
    networks: { private: { external: true } },
  }
}

function writePrivateFile(filePath, content, mode = 0o600) {
  fs.writeFileSync(filePath, content, { mode })
  fs.chmodSync(filePath, mode)
}

function replaceDeploymentSetting(fixture, key, value) {
  const lines = fs.readFileSync(fixture.deploymentConfig, 'utf8').trimEnd().split('\n')
  const index = lines.findIndex((line) => line.startsWith(key + '='))
  assert.notEqual(index, -1, 'The deployment fixture must define ' + key)
  lines[index] = key + '=' + value
  writePrivateFile(fixture.deploymentConfig, lines.join('\n') + '\n')
}

function makeRestrictedPath(fixture, executableNames) {
  const restrictedPath = path.join(fixture.root, 'restricted command path ' + crypto.randomBytes(4).toString('hex'))
  fs.mkdirSync(restrictedPath, { mode: 0o700 })
  for (const name of executableNames) {
    const source = name === 'node'
      ? process.execPath
      : name === 'env'
        ? '/usr/bin/env'
        : path.join(fixture.binDir, name)
    fs.symlinkSync(source, path.join(restrictedPath, name))
  }
  return restrictedPath
}

function makeFixture({
  secretMode = 0o600,
  failMigration = false,
  leakMigrationDiagnostic = false,
  failSecretCreate = false,
  failSecretRemoval = false,
  preexistingFirstSecret = false,
  blockMigration = false,
  omitComposeCapability = '',
  omitPodmanCapability = '',
  podmanRootless = true,
  podmanVersion = '3.4.3',
  failProbe = false,
  runningWebFingerprint = API_FINGERPRINT,
} = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'atlas deployment security-'))
  fs.chmodSync(root, 0o700)
  const appRoot = path.join(root, 'app root')
  const scriptsDir = path.join(appRoot, 'scripts')
  const binDir = path.join(root, 'command shims')
  const temporaryDir = path.join(root, 'tmp')
  const homeDir = path.join(root, 'home')
  const runtimeDir = path.join(root, 'runtime')
  for (const directory of [appRoot, scriptsDir, binDir, temporaryDir, homeDir, runtimeDir]) {
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
    fs.chmodSync(directory, 0o700)
  }

  const nonce = crypto.randomBytes(12).toString('hex')
  const migrationUrl = 'postgresql://migrator:p%3A%24%60%27%3B' + nonce + '@auth-db:5432/atlas_auth?sslmode=verify-full'
  const apiDatabaseUrl = 'postgresql://runtime-api:' + crypto.randomBytes(12).toString('hex') + '@auth-db:5432/atlas_auth'
  const webDatabaseUrl = 'postgresql://runtime-web:' + crypto.randomBytes(12).toString('hex') + '@web-db:5432/web'
  const apiJwt = crypto.randomBytes(32).toString('hex')
  const apiTotp = crypto.randomBytes(32).toString('hex')
  const webSecret = crypto.randomBytes(32).toString('hex')
  const unrelatedSecret = 'synthetic-unrelated-secret-' + crypto.randomBytes(12).toString('hex')
  const credentials = [migrationUrl, apiDatabaseUrl, webDatabaseUrl, apiJwt, apiTotp, webSecret, unrelatedSecret]
  const deploymentProjectName = 'atlas-security-' + nonce
  const releaseApiImage = 'localhost/atlas-security-api:release-fixture'

  const migratorFile = path.join(appRoot, 'secrets', 'migration url.txt')
  fs.mkdirSync(path.dirname(migratorFile), { recursive: true, mode: 0o700 })
  fs.chmodSync(path.dirname(migratorFile), 0o700)
  writePrivateFile(migratorFile, migrationUrl + '\n', secretMode)
  const expectedSecretFile = path.join(root, 'expected-migration-url')
  writePrivateFile(expectedSecretFile, migrationUrl + '\n')

  const apiEnvFile = path.join(appRoot, '.env.api.production')
  const webEnvFile = path.join(appRoot, '.env.web.production')
  const composeFile = path.join(appRoot, 'compose.yaml')
  const tlsDirectory = path.join(root, 'tls')
  fs.mkdirSync(tlsDirectory, { mode: 0o700 })
  for (const name of ['auth-ca.pem', 'api-chain.pem', 'api-key.pem']) writePrivateFile(path.join(tlsDirectory, name), 'synthetic material\n')
  writePrivateFile(apiEnvFile, '# controlled API fixture\n')
  writePrivateFile(webEnvFile, '# controlled Web fixture\n')
  writePrivateFile(composeFile, 'services: {}\n')

  const deploymentConfig = path.join(appRoot, '.env.deployment')
  const configLines = [
    'DEPLOYMENT_SLUG=' + deploymentProjectName,
    'DEPLOYMENT_PROJECT_NAME=' + deploymentProjectName,
    'DEPLOYMENT_WEB_IMAGE=localhost/atlas-security-web:current',
    'DEPLOYMENT_API_IMAGE=localhost/atlas-security-api:current',
    'DEPLOYMENT_WEB_ROLLBACK_IMAGE_PREFIX=localhost/atlas-security-web:rollback',
    'DEPLOYMENT_NETWORK=atlas-security-private',
    'DEPLOYMENT_WEB_HOST_PORT=3101',
    'DEPLOYMENT_API_REPLICAS=1',
    'DEPLOYMENT_COMPOSE_FILE=' + composeFile,
    'DEPLOYMENT_API_ENV_FILE=' + apiEnvFile,
    'DEPLOYMENT_WEB_ENV_FILE=' + webEnvFile,
    'DEPLOYMENT_API_MIGRATOR_DATABASE_URL_FILE=' + migratorFile,
  ]
  writePrivateFile(deploymentConfig, configLines.join('\n') + '\n')

  const renderedComposeFile = path.join(root, 'rendered-compose.json')
  writePrivateFile(
    renderedComposeFile,
    JSON.stringify(makeComposeConfig({ apiEnvFile, webEnvFile, tlsDirectory })),
  )

  const manifestFile = path.join(root, 'release.manifest')
  const releaseId = 'fixture-' + nonce
  writePrivateFile(manifestFile, [
    'schema=atlas-release:v1',
    'release_id=' + releaseId,
    'created_at=2026-12-02T00:00:00Z',
    'target=api',
    'api.image_ref=' + releaseApiImage,
    'api.image_id=' + IMAGE_ID,
    'api.image_digest=sha256:' + 'c'.repeat(64),
    'api.source_fingerprint=' + API_FINGERPRINT,
    'api.archive=' + path.join(root, 'api.oci.tar'),
    'api.archive_sha256=' + 'd'.repeat(64),
    '',
  ].join('\n'))

  const captureFile = path.join(root, 'private-command-capture.jsonl')
  const eventFile = path.join(root, 'private-event-capture.jsonl')
  const controlFile = path.join(root, 'private-test-controls.json')
  const secretStateFile = path.join(root, 'private-secret-state.json')
  const traceFile = path.join(root, 'trace-on.sh')
  for (const filePath of [captureFile, eventFile]) writePrivateFile(filePath, '')
  writePrivateFile(controlFile, JSON.stringify({
    failMigration,
    leakMigrationDiagnostic,
    failSecretCreate,
    failSecretRemoval,
    preexistingFirstSecret,
    blockMigration,
    omitComposeCapability,
    omitPodmanCapability,
    podmanRootless,
    podmanVersion,
    failProbe,
    runningWebFingerprint,
  }))
  writePrivateFile(secretStateFile, JSON.stringify({ sourcePath: '', createdName: '', preexistingName: '' }))
  writePrivateFile(traceFile, 'set -x\n')

  const stubSource = [
    '#!' + process.execPath,
    "import { spawnSync as runHostUtility } from 'node:child_process'",
    "import fs from 'node:fs'",
    "import path from 'node:path'",
    'const tool = path.basename(process.argv[1])',
    'const args = process.argv.slice(2)',
    'const captureFile = ' + JSON.stringify(captureFile),
    'const eventFile = ' + JSON.stringify(eventFile),
    'const controlFile = ' + JSON.stringify(controlFile),
    'const stateFile = ' + JSON.stringify(secretStateFile),
    'const expectedSecretFile = ' + JSON.stringify(expectedSecretFile),
    'const renderedComposeFile = ' + JSON.stringify(renderedComposeFile),
    'const fp = ' + JSON.stringify(API_FINGERPRINT),
    'const imageId = ' + JSON.stringify(IMAGE_ID),
    'const hostExecutables = ' + JSON.stringify({
      awk: '/usr/bin/awk',
      node: process.execPath,
      stat: '/usr/bin/stat',
    }),
    'const trackedKeys = ' + JSON.stringify(CAPTURED_ENVIRONMENT_KEYS),
    'const controls = JSON.parse(fs.readFileSync(controlFile, "utf8"))',
    'const stdin = fs.readFileSync(0)',
    'const expectedSecret = fs.readFileSync(expectedSecretFile)',
    'const credential = expectedSecret.subarray(0, Math.max(0, expectedSecret.length - 1))',
    'const stdinContainsCredential = credential.length > 0 && stdin.includes(credential)',
    'const environment = {}',
    'for (const key of trackedKeys) if (Object.hasOwn(process.env, key)) environment[key] = process.env[key]',
    'const writeRecord = (file, value) => fs.appendFileSync(file, JSON.stringify(value) + "\\n", { mode: 0o600 })',
    'writeRecord(captureFile, { tool, args, environment, stdinContainsCredential })',
    'const event = (type, fields = {}) => writeRecord(eventFile, { type, ...fields })',
    'const normalized = args[0] === "--remote=false" ? args.slice(1) : args',
    'const exit = (code) => { process.exitCode = code }',
    'function main() {',
    'if (Object.hasOwn(hostExecutables, tool)) {',
    '  const inputPath = stdin.length ? path.join(path.dirname(captureFile), ".host-utility-input-" + process.pid) : "/dev/null"',
    '  let inputDescriptor',
    '  let result',
    '  try {',
    '    if (stdin.length) fs.writeFileSync(inputPath, stdin, { flag: "wx", mode: 0o600 })',
    '    inputDescriptor = fs.openSync(inputPath, "r")',
    '    result = runHostUtility(hostExecutables[tool], args, { stdio: [inputDescriptor, "pipe", "pipe"], timeout: 5000, maxBuffer: 2 * 1024 * 1024 })',
    '  } catch {',
    '    result = { error: new Error("Controlled host utility failed"), status: null }',
    '  } finally {',
    '    if (inputDescriptor !== undefined) fs.closeSync(inputDescriptor)',
    '    if (stdin.length) fs.rmSync(inputPath, { force: true })',
    '  }',
    '  if (result.stdout) fs.writeSync(1, result.stdout)',
    '  if (result.stderr) fs.writeSync(2, result.stderr)',
    '  if (result.error) fs.writeSync(2, "Controlled host utility failed\\n")',
    '  exit(result.error ? 127 : result.status ?? 1)',
    '  return',
    '}',
    'if (tool === "podman-compose") {',
    '  if (normalized.includes("--help")) {',
    '    const command = normalized[0] === "up" ? "up" : normalized[0] === "logs" ? "logs" : "global"',
    '    const capabilities = command === "up"',
    '      ? ["--detach", "-d", "--no-build", "--no-deps", "--force-recreate"]',
    '      : command === "logs" ? ["--tail"] : ["--env-file", "--podman-path", "-f", "-p", "config", "up", "logs"]',
    '    fs.writeSync(1, capabilities.filter((value) => value !== controls.omitComposeCapability).join(" "))',
    '    process.exit()',
    '  }',
    '  if (normalized.includes("config")) {',
    '    event("compose-config")',
    '    fs.writeSync(1, fs.readFileSync(renderedComposeFile))',
    '  } else if (normalized.includes("up")) {',
    '    event("compose-up", { services: normalized.slice(normalized.indexOf("up") + 1) })',
    '  } else if (normalized.includes("logs")) {',
    '    event("compose-logs")',
    '  }',
    '  process.exit()',
    '}',
    'if (tool === "git" || tool === "curl" || tool === "sleep") process.exit()',
    'if (tool === "podman") {',
    '  if (normalized[0] === "version") {',
    '    fs.writeSync(1, controls.podmanVersion)',
    '    process.exit()',
    '  }',
    '  if (normalized[0] === "info") {',
    '    event("podman-info", { local: args[0] === "--remote=false" })',
    '    fs.writeSync(1, controls.podmanRootless ? "true" : "false")',
    '    process.exit()'
    ,'  }',
    '  if (normalized[0] === "secret" && normalized[1] === "create" && normalized.includes("--help")) {',
    '    const capabilities = ["--driver", "file"]',
    '    fs.writeSync(1, capabilities.filter((value) => value !== controls.omitPodmanCapability).join(" "))',
    '    process.exit()'
    ,'  }',
    '  if (normalized[0] === "run" && normalized.includes("--help")) {',
    '    const capabilities = ["--rm", "--secret", "--network", "--entrypoint", "--env"]',
    '    fs.writeSync(1, capabilities.filter((value) => value !== controls.omitPodmanCapability).join(" "))',
    '    process.exit()'
    ,'  }',
    '  if (normalized[0] === "secret" && ["inspect", "exists"].includes(normalized[1])) {',
    '    const state = JSON.parse(fs.readFileSync(stateFile, "utf8"))',
    '    const name = normalized[2] || ""',
    '    if (controls.preexistingFirstSecret && !state.preexistingName && name) {',
    '      state.preexistingName = name',
    '      fs.writeFileSync(stateFile, JSON.stringify(state), { mode: 0o600 })',
    '      event("secret-preexisting", { name })',
    '      process.exit()',
    '    }',
    '    if (name && name === state.preexistingName) process.exit()',
    '    exit(1)',
    '  }',
    '  if (normalized[0] === "secret" && normalized[1] === "create") {',
    '    const driverIndex = normalized.indexOf("--driver=file")',
    '    const nameIndex = driverIndex >= 0 ? driverIndex + 1 : 2',
    '    const name = normalized[nameIndex] || ""',
    '    const sourcePath = normalized[nameIndex + 1] || ""',
    '    const state = JSON.parse(fs.readFileSync(stateFile, "utf8"))',
    '    if (controls.failSecretCreate || (controls.preexistingFirstSecret && !state.preexistingName) || (state.preexistingName && name === state.preexistingName)) {',
    '      if (controls.preexistingFirstSecret && !state.preexistingName) state.preexistingName = name',
    '      fs.writeFileSync(stateFile, JSON.stringify(state), { mode: 0o600 })',
    '      event("secret-create-failed", { name })',
    '      fs.writeSync(2, "Synthetic secret creation failed\\n")',
    '      process.exit(73)',
    '    }',
    '    state.sourcePath = sourcePath',
    '    state.createdName = name',
    '    fs.writeFileSync(stateFile, JSON.stringify(state), { mode: 0o600 })',
    '    event("secret-create-succeeded", { name, sourcePath })',
    '    process.exit()',
    '  }',
    '  if (normalized[0] === "secret" && normalized[1] === "rm") {',
    '    const state = JSON.parse(fs.readFileSync(stateFile, "utf8"))',
    '    const names = normalized.slice(2).filter((value) => !value.startsWith("-"))',
    '    if (controls.failSecretRemoval) {',
    '      event("secret-remove-failed", { names, createdName: state.createdName, preexistingName: state.preexistingName })',
    '      fs.writeSync(2, "Synthetic secret removal failed\\n")',
    '      process.exit(76)',
    '    }',
    '    event("secret-remove", { names, createdName: state.createdName, preexistingName: state.preexistingName })',
    '    process.exit()',
    '  }',
    '  if (normalized[0] === "run") {',
    '    if (normalized.includes("--input-type=module")) { event("tls-probe", { args: normalized }); if (!controls.failProbe) fs.writeSync(1, fp); process.exit(controls.failProbe ? 81 : 0) }',
    '    const entryIndex = normalized.indexOf("--entrypoint")',
    '    const entrypoint = entryIndex >= 0 ? normalized[entryIndex + 1] : ""',
    '    if (entrypoint === "/app/api-db-migrate-production") {',
    '      const state = JSON.parse(fs.readFileSync(stateFile, "utf8"))',
    '      const secretIndex = normalized.indexOf("--secret")',
    '      const envIndex = normalized.findIndex((value, index) => value === "-e" && (normalized[index + 1] || "").startsWith("DATABASE_URL_FILE="))',
    '      let consumerMatchedSource = false',
    '      if (state.sourcePath) {',
    '        try { consumerMatchedSource = fs.readFileSync(state.sourcePath).equals(fs.readFileSync(expectedSecretFile)) } catch {}',
    '      }',
    '      event("migration-start", { hasSecretMount: secretIndex >= 0, secretMount: secretIndex >= 0 ? normalized[secretIndex + 1] : "", databaseUrlFile: envIndex >= 0 ? normalized[envIndex + 1] : "", consumerMatchedSource })',
    '      if (controls.failMigration) {',
    '        event("migration-failed")',
    '        fs.writeSync(2, controls.leakMigrationDiagnostic ? fs.readFileSync(expectedSecretFile) : "Synthetic migration failed\\n")',
    '        process.exit(74)',
    '      }',
    '      if (controls.blockMigration) {',
    '        const wait = setInterval(() => {}, 1000)',
    '        process.on("SIGTERM", () => { event("migration-interrupted"); clearInterval(wait); process.exit(143) })',
    '        event("migration-blocked")',
    '        return',
    '      }',
    '      event("migration-succeeded")',
    '      process.exit()',
    '    }',
    '    if (normalized.includes("node")) fs.writeSync(1, fp)',
    '    else if (normalized.includes("cat /app/api-source-fingerprint")) fs.writeSync(1, fp)',
    '    process.exit()',
    '  }',
    '  if (normalized[0] === "image" && normalized[1] === "inspect") {',
    '    const formatIndex = normalized.indexOf("--format")',
    '    const format = formatIndex >= 0 ? normalized[formatIndex + 1] || "" : ""',
    '    if (format.includes(".Config.Env")) fs.writeSync(1, "API_SOURCE_FINGERPRINT=" + fp + "\\n")',
    '    else if (format.includes("source-fingerprint")) fs.writeSync(1, controls.runningWebFingerprint)',
    '    else if (format.includes(".Id")) fs.writeSync(1, imageId)',
    '    process.exit()',
    '  }',
    '  if (normalized[0] === "container" && normalized[1] === "inspect") {',
    '    const formatIndex = normalized.indexOf("--format")',
    '    const format = formatIndex >= 0 ? normalized[formatIndex + 1] || "" : ""',
    '    if (format.includes(".Image")) fs.writeSync(1, imageId)',
    '    else if (format.includes("source-fingerprint")) fs.writeSync(1, controls.runningWebFingerprint)',
    '    process.exit()',
    '  }',
    '  if (normalized[0] === "image" && normalized[1] === "exists") process.exit()',
    '  if (normalized[0] === "image" && normalized[1] === "ls") process.exit()',
    '  if (normalized[0] === "save") {',
    '    const outputIndex = normalized.indexOf("-o")',
    '    if (outputIndex >= 0) fs.writeFileSync(normalized[outputIndex + 1], "synthetic OCI archive\\n", { mode: 0o600 })',
    '    process.exit()'
    ,'  }',
    '  process.exit()',
    '}',
    'process.exit()',
    '}',
    'main()',
  ].join('\n')
  const stubFile = path.join(binDir, 'command-shim.mjs')
  writePrivateFile(stubFile, stubSource, 0o700)
  for (const name of ['podman', 'podman-compose', 'git', 'curl', 'sleep', 'awk', 'node', 'stat']) {
    fs.symlinkSync(stubFile, path.join(binDir, name))
  }

  const preflightDestination = path.join(scriptsDir, 'deployment-preflight.mjs')
  fs.copyFileSync(path.join(REPO_ROOT, 'scripts/deployment-preflight.mjs'), preflightDestination)
  fs.copyFileSync(path.join(REPO_ROOT, 'scripts/deployment-api-probe.mjs'), path.join(scriptsDir, 'deployment-api-probe.mjs'))
  fs.copyFileSync(
    path.join(REPO_ROOT, 'scripts/deployment-runtime-parity'),
    path.join(scriptsDir, 'deployment-runtime-parity'),
  )
  fs.copyFileSync(path.join(REPO_ROOT, 'scripts/atlas-podman'), path.join(scriptsDir, 'atlas-podman'))
  fs.chmodSync(path.join(scriptsDir, 'atlas-podman'), 0o700)
  writePrivateFile(
    path.join(scriptsDir, 'api-source-fingerprint'),
    '#!/usr/bin/env bash\nprintf "%s\\n" "' + API_FINGERPRINT + '"\n',
    0o700,
  )
  writePrivateFile(
    path.join(scriptsDir, 'web-source-fingerprint'),
    '#!/usr/bin/env bash\nprintf "%s\\n" "' + API_FINGERPRINT + '"\n',
    0o700,
  )
  fs.chmodSync(path.join(scriptsDir, 'api-source-fingerprint'), 0o700)
  fs.chmodSync(path.join(scriptsDir, 'web-source-fingerprint'), 0o700)
  writePrivateFile(path.join(appRoot, 'Containerfile.api'), 'FROM scratch\n')
  writePrivateFile(path.join(appRoot, 'Containerfile.web'), 'FROM scratch\n')

  return {
    root,
    appRoot,
    binDir,
    temporaryDir,
    homeDir,
    runtimeDir,
    deploymentConfig,
    migratorFile,
    expectedSecretFile,
    manifestFile,
    captureFile,
    eventFile,
    controlFile,
    traceFile,
    composeFile,
    deploymentProjectName,
    releaseApiImage,
    unrelatedSecret,
    credentials,
  }
}

function shellEnvironment(fixture, options = {}) {
  const { trace = false, omitDeploymentAppDir = false } = options
  const pathEntries = options.path ? [options.path] : [fixture.binDir, path.dirname(process.execPath), '/usr/bin', '/bin']
  const env = {
    PATH: pathEntries.join(path.delimiter),
    HOME: fixture.homeDir,
    TMPDIR: fixture.temporaryDir,
    XDG_RUNTIME_DIR: fixture.runtimeDir,
    DEPLOYMENT_ENV_FILE: options.deploymentEnvFile ?? fixture.deploymentConfig,
    ATLAS_RELEASE_DIR: options.atlasReleaseDir ?? '',
    APP_ENV: 'production',
    NODE_ENV: 'production',
    UNRELATED_SECRET: fixture.unrelatedSecret,
    LANG: 'C',
    LC_ALL: 'C',
  }
  if (options.deploymentAppDir !== undefined) env.DEPLOYMENT_APP_DIR = options.deploymentAppDir
  else if (!omitDeploymentAppDir) env.DEPLOYMENT_APP_DIR = fixture.appRoot
  if (trace) env.BASH_ENV = fixture.traceFile
  return env
}

function runShell(fixture, scriptPath, args, options = {}) {
  const result = spawnSync('/bin/bash', [scriptPath, ...args], {
    cwd: options.cwd ?? fixture.appRoot,
    env: shellEnvironment(fixture, options),
    stdio: ['ignore', 'pipe', 'pipe'],
    encoding: 'utf8',
    timeout: 15000,
    maxBuffer: 2 * 1024 * 1024,
  })
  return {
    status: result.status,
    signal: result.signal,
    stdout: result.stdout || '',
    stderr: result.stderr || '',
    error: result.error,
  }
}

function startShell(fixture, scriptPath, args, options = {}) {
  const child = spawn('/bin/bash', [scriptPath, ...args], {
    cwd: options.cwd ?? fixture.appRoot,
    env: shellEnvironment(fixture, options),
    detached: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const capture = { stdout: '', stderr: '', closed: false, outcome: undefined }
  child.stdout.setEncoding('utf8')
  child.stderr.setEncoding('utf8')
  child.stdout.on('data', (chunk) => { capture.stdout += chunk })
  child.stderr.on('data', (chunk) => { capture.stderr += chunk })
  child.on('error', () => {})
  const closed = new Promise((resolve) => {
    child.once('close', (status, signal) => {
      capture.closed = true
      capture.outcome = { status, signal }
      resolve(capture.outcome)
    })
  })
  return { child, capture, closed }
}

async function waitForEvent(fixture, execution, eventType, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (readRecords(fixture.eventFile).some((entry) => entry.type === eventType)) return true
    if (execution.capture.closed) return false
    await delay(25)
  }
  return readRecords(fixture.eventFile).some((entry) => entry.type === eventType)
}

async function waitForClose(execution, timeoutMs) {
  let timer
  const timedOut = new Promise((resolve) => {
    timer = setTimeout(() => resolve(undefined), timeoutMs)
  })
  const result = await Promise.race([execution.closed, timedOut])
  clearTimeout(timer)
  return result
}

function runDeployment(fixture, options) {
  return runShell(fixture, DEPLOY_SCRIPT, [options?.target ?? 'api'], options)
}

function runPromotion(fixture, options) {
  return runShell(fixture, RELEASE_SCRIPT, ['promote', fixture.manifestFile, 'api'], options)
}

function readRecords(filePath) {
  const content = fs.readFileSync(filePath, 'utf8').trim()
  if (!content) return []
  const records = []
  for (const line of content.split('\n')) {
    try {
      records.push(JSON.parse(line))
    } catch {
      assert.fail('Private command evidence was not valid JSON')
    }
  }
  return records
}

function commandArgs(record) {
  return record.args[0] === '--remote=false' ? record.args.slice(1) : record.args
}

function evidenceFindings(fixture, result) {
  const calls = readRecords(fixture.captureFile)
  const events = readRecords(fixture.eventFile)
  const output = result.stdout + '\n' + result.stderr
  const findings = []
  if (fixture.credentials.some((value) => calls.some((call) => call.args.some((argument) => String(argument).includes(value))))) {
    findings.push('credential-in-process-arguments')
  }
  if (fixture.credentials.some((value) => calls.some((call) => Object.values(call.environment).some((entry) => String(entry).includes(value))))) {
    findings.push('credential-in-child-environment')
  }
  if (calls.some((call) => call.stdinContainsCredential === true)) {
    findings.push('credential-on-child-stdin')
  }
  if (fixture.credentials.some((value) => output.includes(value))) findings.push('credential-in-diagnostics')
  try {
    const stat = fs.lstatSync(fixture.migratorFile)
    const mode = stat.mode & 0o777
    if (!stat.isFile() || stat.isSymbolicLink() || stat.uid !== process.getuid() || ![0o400, 0o600].includes(mode)) {
      findings.push('insecure-secret-file')
    }
  } catch {
    findings.push('insecure-secret-file')
  }
  const failedMigration = events.findIndex((entry) => entry.type === 'migration-failed')
  const laterComposeUp = events.findIndex((entry) => entry.type === 'compose-up')
  if (failedMigration >= 0 && laterComposeUp > failedMigration) findings.push('compose-after-failed-migration')
  return findings
}

function assertEvidenceClean(fixture, result) {
  assert.equal(evidenceFindings(fixture, result).length, 0, 'Synthetic credential evidence must remain private')
}

function assertCredentialOutputClean(fixture, result) {
  const findings = evidenceFindings(fixture, result)
  assert.equal(findings.includes('credential-in-process-arguments'), false,
    'Synthetic credentials must not appear in process arguments')
  assert.equal(findings.includes('credential-in-child-environment'), false,
    'Synthetic credentials must not appear in child environment values')
  assert.equal(findings.includes('credential-in-diagnostics'), false,
    'Synthetic credentials must not appear in logs or diagnostics')
}

function assertSecretTransport(fixture, result) {
  const calls = readRecords(fixture.captureFile)
  const events = readRecords(fixture.eventFile)
  const podmanCalls = calls.filter((call) => call.tool === 'podman')
  const podmanCallsWithoutLocalFlag = podmanCalls.filter((call) => call.args[0] !== '--remote=false').length
  assert.equal(podmanCalls.length > 0 && podmanCallsWithoutLocalFlag === 0, true,
    'Every direct Podman operation must select the local engine explicitly')
  assert.equal(events.some((event) => event.type === 'podman-info' && event.local === true), true,
    'The capability preflight must confirm the local Podman invocation')
  const createCalls = calls.filter((call) => {
    const args = commandArgs(call)
    return call.tool === 'podman' && args[0] === 'secret' && args[1] === 'create' && !args.includes('--help')
  })
  const migrationCalls = calls.filter((call) => {
    const args = commandArgs(call)
    return call.tool === 'podman' && args[0] === 'run'
      && args[args.indexOf('--entrypoint') + 1] === '/app/api-db-migrate-production'
  })
  assert.equal(createCalls.length, 1, 'Exactly one task-owned migrator secret must be created')
  assert.equal(migrationCalls.length, 1, 'Exactly one authorized migrator consumer must run')

  const createArgs = commandArgs(createCalls[0])
  assert.equal(createArgs.length, 5, 'Secret creation must use the explicit file driver with only name and source path')
  assert.equal(createArgs[2], '--driver=file', 'Secret creation must select the file-backed driver')
  assert.equal(createArgs[4], fixture.migratorFile, 'Secret creation must use the dedicated migrator URL file')
  const secretName = createArgs[3]

  const migrationArgs = commandArgs(migrationCalls[0])
  const mountIndex = migrationArgs.indexOf('--secret')
  assert.ok(mountIndex >= 0, 'The migrator must receive a mounted Podman secret')
  const mount = migrationArgs[mountIndex + 1] || ''
  assert.ok(mount.startsWith(secretName + ','), 'The mounted secret must be the one created by this task')
  assert.ok(mount.includes('target=/run/secrets/api-database-url'), 'The secret mount target must match the file contract')
  assert.ok(mount.includes('uid=1000'), 'The secret mount must target the migration user')
  assert.ok(mount.includes('gid=1000'), 'The secret mount must target the migration group')
  assert.ok(mount.includes('mode=0400'), 'The secret mount must be read-only for the migration user')
  const migrationEnv = []
  for (let index = 0; index < migrationArgs.length; index += 1) {
    if (migrationArgs[index] === '-e' || migrationArgs[index] === '--env') {
      migrationEnv.push(migrationArgs[index + 1] || '')
    }
  }
  assert.ok(
    migrationEnv.includes('DATABASE_URL_FILE=/run/secrets/api-database-url'),
    'The migration consumer must receive only the mounted file location',
  )
  assert.equal(migrationArgs.includes('--env-file'), false,
    'The migration consumer must not receive an environment file')
  assert.equal(migrationEnv.some((entry) => /^(DATABASE_URL|MIGRATOR_DATABASE_URL|API_MIGRATOR_DATABASE_URL|MIGRATOR_DATABASE_URL_FILE)=/.test(entry)), false,
    'The migration consumer must not receive a raw database URL variable')
  assert.equal(Object.hasOwn(migrationCalls[0].environment, 'UNRELATED_SECRET'), false,
    'Podman must not inherit an unrelated secret variable')
  assert.ok(migrationEnv.includes('APP_ENV=production'), 'Production application mode must remain set')
  assert.ok(migrationEnv.includes('API_MIGRATION_MODE=production'), 'Production migration mode must remain set')
  assert.ok(migrationEnv.includes('API_MIGRATION_AUTHORIZED=true'), 'The production migration authorization gate must remain set')
  assert.equal(
    events.some((entry) => entry.type === 'migration-start' && entry.consumerMatchedSource === true),
    true,
    'The controlled consumer must read the exact synthetic source file content',
  )
  assertEvidenceClean(fixture, result)

  const createdNames = events
    .filter((entry) => entry.type === 'secret-create-succeeded')
    .map((entry) => entry.name)
  const removedNames = events
    .filter((entry) => entry.type === 'secret-remove')
    .flatMap((entry) => entry.names)
  assert.equal(createdNames.length, 1, 'The task must own exactly one created secret')
  assert.equal(removedNames.length > 0 && removedNames.every((name) => name === createdNames[0]), true,
    'Cleanup must remove only the secret created by this task')
  assert.equal(fs.existsSync(fixture.migratorFile), true, 'Cleanup must preserve the operator-owned source file')
  assert.equal(fs.readdirSync(fixture.temporaryDir).length, 0, 'Task temporary files must be cleaned')
  return createdNames[0]
}

function assertPromotionCompose(fixture) {
  const calls = readRecords(fixture.captureFile)
  const composeCalls = calls.filter((call) => {
    const args = commandArgs(call)
    return call.tool === 'podman-compose' && args.includes('up') && !args.includes('--help')
  })
  assert.equal(composeCalls.length, 1, 'Promotion must invoke Compose once for the manifest target')
  const call = composeCalls[0]
  const args = commandArgs(call)
  const projectIndex = args.indexOf('-p')
  const composeFileIndex = args.indexOf('-f')
  const envFileIndex = args.indexOf('--env-file')
  const podmanPathIndex = args.indexOf('--podman-path')
  const upIndex = args.indexOf('up')
  assert.equal(podmanPathIndex >= 0 && args[podmanPathIndex + 1] === path.join(fixture.appRoot, 'scripts/atlas-podman'), true,
    'Promotion must force Compose to use the same local rootless Podman engine')
  assert.equal(projectIndex >= 0 && args[projectIndex + 1] === fixture.deploymentProjectName, true,
    'Promotion must use the configured Compose project')
  assert.equal(composeFileIndex >= 0 && args[composeFileIndex + 1] === fixture.composeFile, true,
    'Promotion must use the configured Compose file')
  assert.equal(envFileIndex >= 0 && args[envFileIndex + 1] === fixture.deploymentConfig, true,
    'Promotion must pass the deployment config as Compose interpolation input')
  assert.equal(
    JSON.stringify(args.slice(upIndex)) === JSON.stringify(['up', '-d', '--no-build', '--no-deps', '--force-recreate', 'api']),
    true,
    'Promotion must recreate only the API service from the exact release manifest without rebuilding',
  )
  assert.equal(call.environment.DEPLOYMENT_API_IMAGE === fixture.releaseApiImage, true,
    'Compose must receive the API image ref validated from the release manifest')
  assert.equal(Object.hasOwn(call.environment, 'DEPLOYMENT_WEB_IMAGE'), false,
    'API promotion must not forward an unrelated Web image ref')
  assert.equal(Object.hasOwn(call.environment, 'UNRELATED_SECRET'), false,
    'Compose must not inherit an unrelated secret variable')
}

function assertReleaseHostValidatorIsolation(fixture) {
  const calls = readRecords(fixture.captureFile)
  const hostTools = ['awk', 'stat']
  const validatorCalls = calls.filter((call) => hostTools.includes(call.tool))
  for (const tool of hostTools) {
    assert.equal(validatorCalls.some((call) => call.tool === tool), true,
      'Release promotion must capture the direct ' + tool + ' child environment')
  }
  assert.equal(validatorCalls.some((call) => Object.hasOwn(call.environment, 'UNRELATED_SECRET')), false,
    'Host validators must not inherit an unrelated secret variable')
  assert.equal(validatorCalls.some((call) => call.stdinContainsCredential), false,
    'Host validator stdin evidence must not contain the synthetic URL')
}

function assertRuntimeSecretError(action, name, hiddenValues) {
  let caught
  try {
    action()
  } catch (error) {
    caught = error
  }
  assert.equal(caught instanceof RuntimeSecretError, true, 'Invalid secret configuration must use the sanitized error type')
  const message = String(caught.message || '')
  assert.equal(message.includes(name), true, 'The sanitized error must identify the configuration variable')
  assert.equal(
    hiddenValues.some((value) => value && message.includes(value)),
    false,
    'The error message must not disclose a secret value or file path',
  )
}

function makeRuntimeSecretFixture({ content, mode = 0o600, symlink = false } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'atlas runtime secret-'))
  fs.chmodSync(root, 0o700)
  const target = path.join(root, 'target secret')
  const filePath = path.join(root, 'runtime secret')
  if (content !== undefined) writePrivateFile(target, content, mode)
  if (symlink) fs.symlinkSync(target, filePath)
  else if (content !== undefined) writePrivateFile(filePath, content, mode)
  return { root, filePath, target }
}

test('deploy-atlas-auth transports the migrator URL only through a private Podman secret', () => {
  const names = []
  for (const mode of [0o600, 0o400]) {
    const fixture = makeFixture({ secretMode: mode })
    try {
      const result = runDeployment(fixture, { trace: true })
      assert.equal(result.status, 0, `The controlled API deployment path must complete. ${result.stderr}`)
      const calls = readRecords(fixture.captureFile)
      const preflightIndex = calls.findIndex((call) => call.tool === 'node'
        && commandArgs(call).includes('--compose-config'))
      const gitIndex = calls.findIndex((call) => call.tool === 'git'
        && commandArgs(call).includes('pull'))
      const buildIndex = calls.findIndex((call) => call.tool === 'podman'
        && commandArgs(call)[0] === 'build')
      const migrationIndex = calls.findIndex((call) => call.tool === 'podman'
        && commandArgs(call)[0] === 'run'
        && commandArgs(call).includes('/app/api-db-migrate-production'))
      const composeUpIndex = calls.findIndex((call) => call.tool === 'podman-compose'
        && commandArgs(call).includes('up')
        && !commandArgs(call).includes('--help'))
      assert.ok(gitIndex >= 0 && gitIndex < preflightIndex,
        'The deploy entry point must run its production preflight after git pull')
      assert.ok(preflightIndex >= 0 && preflightIndex < buildIndex,
        'The deploy entry point must run its production preflight before building images')
      assert.ok(preflightIndex < migrationIndex && preflightIndex < composeUpIndex,
        'The deploy entry point must run its production preflight before migration and Compose recreation')
      const preflightArgs = commandArgs(calls[preflightIndex])
      const composeConfigIndex = preflightArgs.indexOf('--compose-config')
      assert.ok(composeConfigIndex >= 0)
      assert.ok(preflightArgs[composeConfigIndex + 1].startsWith(fixture.temporaryDir + path.sep))
      assert.equal(preflightArgs[preflightArgs.indexOf('--compose-file') + 1], fixture.composeFile)
      assert.equal(preflightArgs[preflightArgs.indexOf('--api-env') + 1], path.join(fixture.appRoot, '.env.api.production'))
      assert.equal(preflightArgs[preflightArgs.indexOf('--web-env') + 1], path.join(fixture.appRoot, '.env.web.production'))
      names.push(assertSecretTransport(fixture, result))
    } finally {
      fs.rmSync(fixture.root, { recursive: true, force: true })
    }
  }
  assert.equal(new Set(names).size, names.length, 'Separate tasks must use distinct secret names')
})

test('partial deployment guards reject incompatible transport pairs before migration or recreation', () => {
  const apiFixture = makeFixture({ runningWebFingerprint: 'f'.repeat(64) })
  try {
    const result = runDeployment(apiFixture, { target: 'api' })
    const events = readRecords(apiFixture.eventFile)
    assert.notEqual(result.status, 0)
    assert.equal(events.some(event => event.type.startsWith('migration-') || event.type === 'compose-up'), false)
  } finally { fs.rmSync(apiFixture.root, { recursive: true, force: true }) }

  const webFixture = makeFixture({ failProbe: true })
  try {
    const result = runDeployment(webFixture, { target: 'web' })
    const events = readRecords(webFixture.eventFile)
    assert.notEqual(result.status, 0)
    assert.equal(events.some(event => event.type === 'tls-probe'), true)
    assert.equal(events.some(event => event.type === 'compose-up'), false)
  } finally { fs.rmSync(webFixture.root, { recursive: true, force: true }) }
})

test('deploy-atlas-auth installed under app/bin resolves app-relative paths outside the application directory', () => {
  const fixture = makeFixture()
  try {
    const deploymentBinDir = path.join(fixture.appRoot, 'bin')
    const installedScript = path.join(deploymentBinDir, 'deploy-atlas-auth')
    const appConfigHelper = path.join(fixture.appRoot, 'scripts', 'deployment-config.sh')
    fs.mkdirSync(deploymentBinDir, { recursive: true, mode: 0o700 })
    fs.chmodSync(deploymentBinDir, 0o700)
    fs.copyFileSync(DEPLOY_SCRIPT, installedScript)
    fs.chmodSync(installedScript, 0o700)
    fs.copyFileSync(path.join(REPO_ROOT, 'scripts/deployment-config.sh'), appConfigHelper)
    fs.copyFileSync(path.join(REPO_ROOT, 'scripts/deployment-api-probe.mjs'), path.join(fixture.appRoot, 'scripts/deployment-api-probe.mjs'))
    fs.chmodSync(appConfigHelper, 0o700)

    assert.equal(fs.existsSync(appConfigHelper), true,
      'The app scripts directory must contain the shared config helper')
    assert.equal(fs.existsSync(path.join(deploymentBinDir, 'deployment-config.sh')), false,
      'The installed script directory must not contain a helper copy')

    const result = runShell(fixture, installedScript, ['api'], {
      cwd: fixture.root,
      deploymentAppDir: '.',
      deploymentEnvFile: '.env.deployment',
    })
    assert.equal(result.status, 0,
      'The installed deployment script must load config from the app scripts directory')
    assertSecretTransport(fixture, result)
    const composeCalls = readRecords(fixture.captureFile).filter((call) => call.tool === 'podman-compose')
    assert.equal(composeCalls.some((call) => {
      const args = commandArgs(call)
      return args.includes('--podman-path')
        && args[args.indexOf('--podman-path') + 1] === path.join(fixture.appRoot, 'scripts/atlas-podman')
        && args[args.indexOf('--env-file') + 1] === fixture.deploymentConfig
        && args[args.indexOf('-f') + 1] === fixture.composeFile
    }), true, 'Compose must receive absolute app paths and the app-local Podman wrapper')
  } finally {
    fs.rmSync(fixture.root, { recursive: true, force: true })
  }

  const unsupportedPodman = makeFixture({ podmanVersion: '3.4.2' })
  try {
    const result = runDeployment(unsupportedPodman, { trace: true })
    const calls = readRecords(unsupportedPodman.captureFile)
    const events = readRecords(unsupportedPodman.eventFile)
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /Podman 3\.4\.3 or newer is required/)
    assert.equal(calls.some((call) => call.tool === 'git' && commandArgs(call).includes('pull')), false)
    assert.equal(calls.some((call) => call.tool === 'podman' && commandArgs(call)[0] === 'build'), false)
    assert.equal(events.some((event) => event.type.startsWith('secret-')
      || event.type.startsWith('migration-') || event.type === 'compose-up'), false)
    assertEvidenceClean(unsupportedPodman, result)
  } finally {
    fs.rmSync(unsupportedPodman.root, { recursive: true, force: true })
  }
})

test('deploy-atlas-auth derives the app root from its installed app/bin location when no override is set', () => {
  const fixture = makeFixture()
  try {
    const deploymentBinDir = path.join(fixture.appRoot, 'bin')
    const installedScript = path.join(deploymentBinDir, 'deploy-atlas-auth')
    fs.mkdirSync(deploymentBinDir, { recursive: true, mode: 0o700 })
    fs.chmodSync(deploymentBinDir, 0o700)
    fs.copyFileSync(DEPLOY_SCRIPT, installedScript)
    fs.chmodSync(installedScript, 0o700)
    fs.copyFileSync(
      path.join(REPO_ROOT, 'scripts/deployment-config.sh'),
      path.join(fixture.appRoot, 'scripts/deployment-config.sh'),
    )
    fs.copyFileSync(path.join(REPO_ROOT, 'scripts/deployment-api-probe.mjs'), path.join(fixture.appRoot, 'scripts/deployment-api-probe.mjs'))
    fs.copyFileSync(path.join(REPO_ROOT, 'scripts/deployment-api-probe.mjs'), path.join(fixture.appRoot, 'scripts/deployment-api-probe.mjs'))
    fs.chmodSync(path.join(fixture.appRoot, 'scripts/deployment-config.sh'), 0o700)

    const result = runShell(fixture, installedScript, ['api'], {
      cwd: fixture.root,
      omitDeploymentAppDir: true,
      deploymentEnvFile: '.env.deployment',
    })
    assert.equal(result.status, 0,
      `The installed app/bin location must supply the default app root outside the caller directory. ${result.stderr}`)
    assertSecretTransport(fixture, result)
  } finally {
    fs.rmSync(fixture.root, { recursive: true, force: true })
  }
})

test('atlas-release promote uses the same file-only migrator contract', () => {
  const fixture = makeFixture({ secretMode: 0o400 })
  try {
    const result = runPromotion(fixture, { trace: true })
    assert.equal(result.status, 0, 'The controlled release promotion path must complete')
    assertSecretTransport(fixture, result)
    assertPromotionCompose(fixture)
    assertReleaseHostValidatorIsolation(fixture)
    assert.equal(
      readRecords(fixture.eventFile).some((entry) => entry.type === 'compose-up'),
      true,
      'The release may recreate the API only after successful migration',
    )
  } finally {
    fs.rmSync(fixture.root, { recursive: true, force: true })
  }
})

test('atlas-release resolves relative config and Compose paths from the app root outside the caller directory', () => {
  const fixture = makeFixture({ secretMode: 0o400 })
  try {
    const deploymentBinDir = path.join(fixture.appRoot, 'bin')
    const installedReleaseScript = path.join(deploymentBinDir, 'atlas-release')
    fs.mkdirSync(deploymentBinDir, { recursive: true, mode: 0o700 })
    fs.chmodSync(deploymentBinDir, 0o700)
    fs.copyFileSync(RELEASE_SCRIPT, installedReleaseScript)
    fs.chmodSync(installedReleaseScript, 0o700)
    fs.copyFileSync(
      path.join(REPO_ROOT, 'scripts/deployment-config.sh'),
      path.join(fixture.appRoot, 'scripts/deployment-config.sh'),
    )
    fs.chmodSync(path.join(fixture.appRoot, 'scripts/deployment-config.sh'), 0o700)
    replaceDeploymentSetting(fixture, 'DEPLOYMENT_COMPOSE_FILE', 'compose.yaml')
    replaceDeploymentSetting(fixture, 'DEPLOYMENT_API_ENV_FILE', '.env.api.production')
    replaceDeploymentSetting(fixture, 'DEPLOYMENT_WEB_ENV_FILE', '.env.web.production')
    replaceDeploymentSetting(fixture, 'DEPLOYMENT_API_MIGRATOR_DATABASE_URL_FILE', 'secrets/migration url.txt')

    const relativeManifest = path.relative(fixture.appRoot, fixture.manifestFile)
    const result = runShell(fixture, installedReleaseScript, ['promote', relativeManifest, 'api'], {
      cwd: fixture.root,
      omitDeploymentAppDir: true,
      deploymentEnvFile: '.env.deployment',
    })
    assert.equal(result.status, 0, 'Release promotion must work from a sibling working directory')
    assertSecretTransport(fixture, result)
    assertPromotionCompose(fixture)

    const calls = readRecords(fixture.captureFile)
    const preflight = calls.find((call) => call.tool === 'node'
      && commandArgs(call).includes('--compose-config'))
    assert.ok(preflight, 'Release promotion must run the existing production preflight')
    const args = commandArgs(preflight)
    assert.equal(args[args.indexOf('--compose-file') + 1], fixture.composeFile)
    assert.equal(args[args.indexOf('--api-env') + 1], path.join(fixture.appRoot, '.env.api.production'))
    assert.equal(args[args.indexOf('--web-env') + 1], path.join(fixture.appRoot, '.env.web.production'))
  } finally {
    fs.rmSync(fixture.root, { recursive: true, force: true })
  }
})

test('atlas-release anchors a relative release directory to the app root', () => {
  const fixture = makeFixture()
  try {
    const result = runShell(fixture, RELEASE_SCRIPT, ['create', 'api'], {
      cwd: fixture.root,
      deploymentAppDir: fixture.appRoot,
      deploymentEnvFile: '.env.deployment',
      atlasReleaseDir: 'release files with spaces',
    })
    assert.equal(result.status, 0,
      'Release creation must succeed from outside the app directory: ' + (result.stderr.trim() || result.stdout.trim()))
    const manifest = result.stdout.trim().split('\n').at(-1)
    const releaseDirectory = path.join(fixture.appRoot, 'release files with spaces')
    assert.equal(path.dirname(manifest), releaseDirectory)
    assert.equal(fs.existsSync(manifest), true)
    assert.equal(fs.existsSync(path.join(fixture.root, 'release files with spaces')), false,
      'Relative release output must not follow the caller working directory')
  } finally {
    fs.rmSync(fixture.root, { recursive: true, force: true })
  }
})

test('deployment preflight stops before git or secret operations when required tools are unavailable', () => {
  const fixture = makeFixture()
  try {
    const emptyPath = makeRestrictedPath(fixture, [])
    const result = runDeployment(fixture, { path: emptyPath })
    const events = readRecords(fixture.eventFile)
    assert.notEqual(result.status, 0)
    assert.match(result.stderr, /Node\.js is required/)
    assert.equal(readRecords(fixture.captureFile).some((call) => call.tool === 'git'), false,
      'A missing Node runtime must be detected before git pull')
    assert.equal(events.some((event) => event.type.startsWith('secret-') || event.type.startsWith('migration-')), false,
      'Unavailable tooling must not create migration side effects')
  } finally {
    fs.rmSync(fixture.root, { recursive: true, force: true })
  }
})

test('release promotion stops before migration when Compose is missing or lacks required capabilities', () => {
  for (const options of [
    { pathTools: ['node', 'env', 'awk'], message: /podman-compose executable not found/ },
    { pathTools: ['node', 'env', 'awk', 'podman-compose'], message: /Podman executable not found/ },
    { omitComposeCapability: '--force-recreate', message: /does not support required capability/ },
    { podmanVersion: '3.4.2', message: /Podman 3\.4\.3 or newer is required/ },
    { omitPodmanCapability: '--driver', message: /does not support required capability/ },
    { omitPodmanCapability: '--rm', message: /does not support required capability/ },
    { omitPodmanCapability: '--secret', message: /does not support required capability/ },
    { podmanRootless: false, message: /requires the local rootless Podman engine/ },
  ]) {
    const fixture = makeFixture({
      omitComposeCapability: options.omitComposeCapability,
      omitPodmanCapability: options.omitPodmanCapability,
      podmanRootless: options.podmanRootless ?? true,
      podmanVersion: options.podmanVersion ?? '3.4.3',
    })
    try {
      const environment = { ...options }
      delete environment.message
      delete environment.omitComposeCapability
      delete environment.omitPodmanCapability
      delete environment.podmanRootless
      delete environment.podmanVersion
      delete environment.pathTools
      if (options.pathTools) environment.path = makeRestrictedPath(fixture, options.pathTools)
      const result = runPromotion(fixture, environment)
      assert.notEqual(result.status, 0)
      assert.match(result.stderr, options.message)
      const events = readRecords(fixture.eventFile)
      assert.equal(events.some((event) => event.type === 'migration-start'), false)
      assert.equal(events.some((event) => event.type === 'secret-create-succeeded'), false)
    } finally {
      fs.rmSync(fixture.root, { recursive: true, force: true })
    }
  }
})

test('both real script paths fail closed and clean only their owned secret after migration failure', () => {
  for (const [run, leakDiagnostic] of [[runDeployment, true], [runPromotion, false]]) {
    const fixture = makeFixture({ failMigration: true, leakMigrationDiagnostic: leakDiagnostic })
    try {
      const result = run(fixture, { trace: true })
      const events = readRecords(fixture.eventFile)
      assert.notEqual(result.status, 0, 'A failed migration must fail the deployment command')
      assertEvidenceClean(fixture, result)
      assert.equal(events.some((entry) => entry.type === 'migration-failed'), true,
        'The controlled migrator failure must be observed')
      const failureIndex = events.findIndex((entry) => entry.type === 'migration-failed')
      assert.equal(events.slice(failureIndex + 1).some((entry) => entry.type === 'compose-up'), false,
        'Compose must not continue after a failed migration')
      const created = events.find((entry) => entry.type === 'secret-create-succeeded')
      const removed = events.filter((entry) => entry.type === 'secret-remove').flatMap((entry) => entry.names)
      assert.equal(Boolean(created), true, 'The test must reach task-owned secret creation')
      assert.equal(removed.length > 0 && removed.every((name) => name === created.name), true,
        'Failure cleanup must remove only the task-owned secret')
      assert.equal(fs.readdirSync(fixture.temporaryDir).length, 0, 'Failure cleanup must remove temporary files')
    } finally {
      fs.rmSync(fixture.root, { recursive: true, force: true })
    }
  }
})

test('deployment config is inert allowlisted data for both script entry points', () => {
  const cases = [
    {
      name: 'command substitution',
      update(contents, fixture) {
        const marker = path.join(fixture.root, 'configuration-was-executed')
        return {
          contents: contents.replace(/^DEPLOYMENT_SLUG=.*$/m, 'DEPLOYMENT_SLUG=$(touch ' + marker + ')'),
          marker,
        }
      },
    },
    {
      name: 'unknown key',
      update(contents) {
        return { contents: contents + 'UNEXPECTED_DEPLOYMENT_VALUE=unused\n' }
      },
    },
    {
      name: 'duplicate key',
      update(contents) {
        return { contents: contents + 'DEPLOYMENT_NETWORK=unexpected-network\n' }
      },
    },
    {
      name: 'malformed line',
      update(contents) {
        return { contents: contents + 'MALFORMED DEPLOYMENT DATA\n' }
      },
    },
  ]
  for (const kind of ['deploy', 'release']) {
    for (const invalidConfig of cases) {
      const fixture = makeFixture()
      try {
        const initial = fs.readFileSync(fixture.deploymentConfig, 'utf8')
        const updated = invalidConfig.update(initial, fixture)
        writePrivateFile(fixture.deploymentConfig, updated.contents)
        const result = kind === 'deploy'
          ? runDeployment(fixture)
          : runPromotion(fixture)
        assert.notEqual(result.status, 0, 'Invalid ' + invalidConfig.name + ' data must be rejected')
        if (updated.marker) {
          assert.equal(fs.existsSync(updated.marker), false, 'Configuration data must never execute shell commands')
        }
        assertCredentialOutputClean(fixture, result)
        assert.equal(readRecords(fixture.eventFile).some((entry) => entry.type === 'compose-up'), false,
          'Invalid deployment data must not reach Compose')
      } finally {
        fs.rmSync(fixture.root, { recursive: true, force: true })
      }
    }
  }
})

test('both script paths reject missing, empty, malformed, and oversized migrator URL files', () => {
  const invalidSources = [
    {
      name: 'missing',
      prepare(fixture) {
        fs.unlinkSync(fixture.migratorFile)
      },
    },
    {
      name: 'empty',
      prepare(fixture) {
        writePrivateFile(fixture.migratorFile, '')
      },
    },
    {
      name: 'malformed',
      prepare(fixture) {
        writePrivateFile(fixture.migratorFile, 'not-a-postgres-url\n')
      },
    },
    {
      name: 'oversized',
      prepare(fixture) {
        writePrivateFile(fixture.migratorFile, 'x'.repeat(64 * 1024 + 1))
      },
    },
    {
      name: 'symlink',
      prepare(fixture) {
        fs.unlinkSync(fixture.migratorFile)
        fs.symlinkSync(fixture.expectedSecretFile, fixture.migratorFile)
      },
    },
    {
      name: 'non-file',
      prepare(fixture) {
        fs.unlinkSync(fixture.migratorFile)
        fs.mkdirSync(fixture.migratorFile, { mode: 0o700 })
      },
    },
  ]
  for (const run of [runDeployment, runPromotion]) {
    for (const invalidSource of invalidSources) {
      const fixture = makeFixture()
      try {
        invalidSource.prepare(fixture)
        const result = run(fixture)
        const events = readRecords(fixture.eventFile)
        assert.notEqual(result.status, 0, 'The ' + invalidSource.name + ' migrator source must fail closed')
        assertCredentialOutputClean(fixture, result)
        assert.equal(events.some((entry) => entry.type === 'secret-create-succeeded'), false,
          'An invalid migrator source must not create a secret')
        assert.equal(events.some((entry) => entry.type === 'migration-start'), false,
          'An invalid migrator source must not start a migrator')
        assert.equal(events.some((entry) => entry.type === 'compose-up'), false,
          'An invalid migrator source must not reach Compose')
      } finally {
        fs.rmSync(fixture.root, { recursive: true, force: true })
      }
    }
  }
})

test('both script paths reject a migrator source owned by another user when a disposable ownership fixture is available', (context) => {
  for (const run of [runDeployment, runPromotion]) {
    const fixture = makeFixture()
    try {
      const otherUid = process.getuid() === 0 ? 65534 : 0
      try {
        fs.chownSync(fixture.migratorFile, otherUid, -1)
      } catch (error) {
        if (['EPERM', 'EACCES', 'ENOSYS', 'EINVAL'].includes(error.code)) {
          context.skip('The current user cannot change ownership of a disposable file')
          return
        }
        throw error
      }

      const result = run(fixture)
      const events = readRecords(fixture.eventFile)
      assert.notEqual(result.status, 0, 'A foreign-owned migrator source must fail closed')
      assertCredentialOutputClean(fixture, result)
      assert.equal(events.some((entry) => entry.type === 'secret-create-succeeded'), false,
        'A foreign-owned source must not create a secret')
      assert.equal(events.some((entry) => entry.type === 'compose-up'), false,
        'A foreign-owned source must not reach Compose')
    } finally {
      fs.rmSync(fixture.root, { recursive: true, force: true })
    }
  }
})

test('insecure, missing, and colliding migrator resources never reach Compose', () => {
  for (const mode of [0o640, 0o644]) {
    const fixture = makeFixture({ secretMode: mode })
    try {
      const result = runDeployment(fixture)
      const events = readRecords(fixture.eventFile)
      assert.notEqual(result.status, 0, 'An insecure source-file mode must fail closed')
      assertCredentialOutputClean(fixture, result)
      assert.equal(events.some((entry) => entry.type === 'secret-create-succeeded'), false,
        'An insecure source file must not create a Podman secret')
      assert.equal(events.some((entry) => entry.type === 'compose-up'), false,
        'An insecure source file must not reach Compose')
    } finally {
      fs.rmSync(fixture.root, { recursive: true, force: true })
    }
  }

  for (const run of [runDeployment, runPromotion]) {
    const fixture = makeFixture({ preexistingFirstSecret: true })
    try {
      const result = run(fixture)
      const events = readRecords(fixture.eventFile)
      const collision = events.find((entry) => entry.type === 'secret-preexisting'
        || entry.type === 'secret-create-failed')
      const removed = events.filter((entry) => entry.type === 'secret-remove').flatMap((entry) => entry.names)
      assert.equal(Boolean(collision), true, 'The fixture must exercise a pre-existing resource name')
      assert.equal(removed.includes(collision.name), false, 'Collision handling must preserve an unrelated secret')
      if (result.status === 0) {
        const created = events.find((entry) => entry.type === 'secret-create-succeeded')
        assert.equal(Boolean(created), true, 'A collision retry must create a different task-owned secret')
        assert.equal(created.name !== collision.name, true, 'A collision retry must use a distinct secret name')
        assert.equal(removed.includes(created.name), true, 'Successful collision recovery must clean the owned secret')
      } else {
        assert.equal(Number.isInteger(result.status), true, 'Collision failure must terminate normally')
        assert.equal(events.some((entry) => entry.type === 'compose-up'), false,
          'Secret creation failure must not reach Compose')
      }
      assertEvidenceClean(fixture, result)
    } finally {
      fs.rmSync(fixture.root, { recursive: true, force: true })
    }
  }

  for (const run of [runDeployment, runPromotion]) {
    const failedPreparation = makeFixture({ failSecretCreate: true })
    try {
      const result = run(failedPreparation)
      const events = readRecords(failedPreparation.eventFile)
      assert.equal(Number.isInteger(result.status) && result.status !== 0, true,
        'Secret preparation failure must abort the deployment command')
      assert.equal(events.some((entry) => entry.type === 'secret-create-failed'), true,
        'The controlled secret-create failure must be observed')
      assert.equal(events.some((entry) => entry.type === 'secret-create-succeeded'), false,
        'A failed secret creation must not be treated as task-owned')
      assert.equal(events.some((entry) => entry.type === 'secret-remove'), false,
        'A failed creation must not delete a pre-existing or unrelated secret')
      assert.equal(events.some((entry) => entry.type === 'compose-up'), false,
        'Secret preparation failure must not reach Compose')
      assertEvidenceClean(failedPreparation, result)
    } finally {
      fs.rmSync(failedPreparation.root, { recursive: true, force: true })
    }
  }
})

test('both script paths block Compose when task-owned secret removal fails', () => {
  for (const run of [runDeployment, runPromotion]) {
    const fixture = makeFixture({ failSecretRemoval: true })
    try {
      const result = run(fixture)
      const events = readRecords(fixture.eventFile)
      const created = events.find((entry) => entry.type === 'secret-create-succeeded')
      const failures = events.filter((entry) => entry.type === 'secret-remove-failed')
      assert.notEqual(result.status, 0, 'Secret removal failure must fail the deployment command')
      assert.equal(Boolean(created), true, 'The fixture must create a task-owned secret before removal fails')
      assert.equal(failures.length > 0, true, 'The fixture must observe a failed task-secret removal')
      assert.equal(
        failures.every((entry) => entry.names.length === 1 && entry.names[0] === created.name),
        true,
        'Removal failure must target only the task-owned secret',
      )
      assert.equal(events.some((entry) => entry.type === 'compose-up'), false,
        'Compose must remain blocked when secret removal fails')
      assertEvidenceClean(fixture, result)
    } finally {
      fs.rmSync(fixture.root, { recursive: true, force: true })
    }
  }
})

test('both script paths remove the task-owned secret after TERM interrupts migration', async () => {
  const runSpecs = [
    { scriptPath: DEPLOY_SCRIPT, args: () => ['api'] },
    { scriptPath: RELEASE_SCRIPT, args: (fixture) => ['promote', fixture.manifestFile, 'api'] },
  ]
  for (const { scriptPath, args } of runSpecs) {
    const fixture = makeFixture({ blockMigration: true })
    let execution
    try {
      execution = startShell(fixture, scriptPath, args(fixture))
      assert.equal(
        await waitForEvent(fixture, execution, 'migration-blocked'),
        true,
        'The controlled migration must reach its interruption point',
      )

      let signalDelivered = true
      try {
        process.kill(-execution.child.pid, 'SIGTERM')
      } catch {
        signalDelivered = false
      }
      assert.equal(signalDelivered, true, 'The isolated migration process group must accept TERM')

      const outcome = await waitForClose(execution, 5000)
      assert.equal(Boolean(outcome), true, 'The interrupted deployment command must exit within the bound')
      assert.equal(execution.capture.closed, true, 'The isolated deployment process must be reaped')
      assert.equal(Number.isInteger(outcome.status) && outcome.status !== 0, true,
        'TERM during migration must fail the deployment command')

      const events = readRecords(fixture.eventFile)
      assert.equal(events.some((entry) => entry.type === 'migration-interrupted'), true,
        'The controlled migrator must observe TERM')
      assert.equal(events.some((entry) => entry.type === 'compose-up'), false,
        'Compose must remain blocked after interrupted migration')
      assertSecretTransport(fixture, {
        stdout: execution.capture.stdout,
        stderr: execution.capture.stderr,
      })
      assert.equal(fs.readdirSync(fixture.temporaryDir).length, 0,
        'Interruption cleanup must remove task temporary files')
    } finally {
      if (execution && !execution.capture.closed) {
        try {
          process.kill(-execution.child.pid, 'SIGKILL')
        } catch {}
        await waitForClose(execution, 2000)
      }
      fs.rmSync(fixture.root, { recursive: true, force: true })
    }
  }
})

function runDisposableControl(fixture, body) {
  const controlScript = path.join(fixture.root, 'disposable-negative-control.sh')
  writePrivateFile(controlScript, '#!/usr/bin/env bash\nset -euo pipefail\n' + body + '\n', 0o700)
  fs.chmodSync(controlScript, 0o700)
  const env = {
    PATH: [fixture.binDir, path.dirname(process.execPath), '/usr/bin', '/bin'].join(path.delimiter),
    HOME: fixture.homeDir,
    TMPDIR: fixture.temporaryDir,
    SECRET_FILE: fixture.migratorFile,
    UNRELATED_SECRET: fixture.unrelatedSecret,
  }
  return spawnSync('/bin/bash', [controlScript], {
    cwd: fixture.root,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
    encoding: 'utf8',
    timeout: 5000,
    maxBuffer: 64 * 1024,
  })
}

test('disposable negative controls prove the exposure and lifecycle detectors reject each defect', () => {
  const controls = [
    {
      name: 'credential-bearing process argument',
      body: 'credential="$(<"$SECRET_FILE")"\npodman "$credential"',
      finding: 'credential-in-process-arguments',
    },
    {
      name: 'secret-bearing diagnostic output',
      body: 'printf "%s\\n" "$(<"$SECRET_FILE")" >&2',
      finding: 'credential-in-diagnostics',
    },
    {
      name: 'unauthorized child environment propagation',
      body: 'podman controlled-child',
      finding: 'credential-in-child-environment',
    },
    {
      name: 'credential-bearing host validator stdin',
      body: "awk 'END { }' < \"$SECRET_FILE\"",
      finding: 'credential-on-child-stdin',
    },
    {
      name: 'failed migration followed by unauthorized Compose continuation',
      body: 'podman run --entrypoint /app/api-db-migrate-production synthetic-image || true\npodman-compose up -d api',
      finding: 'compose-after-failed-migration',
      control: { failMigration: true },
    },
  ]
  for (const control of controls) {
    const fixture = makeFixture(control.control)
    try {
      const result = runDisposableControl(fixture, control.body)
      assert.equal(
        evidenceFindings(fixture, {
          stdout: result.stdout || '',
          stderr: result.stderr || '',
        }).includes(control.finding),
        true,
        'The detector must reject the disposable ' + control.name + ' fixture',
      )
    } finally {
      fs.rmSync(fixture.root, { recursive: true, force: true })
    }
  }

  const insecure = makeFixture({ secretMode: 0o644 })
  try {
    const findings = evidenceFindings(insecure, { stdout: '', stderr: '' })
    assert.equal(findings.includes('insecure-secret-file'), true,
      'The detector must reject an insecure secret-file fixture')
  } finally {
    fs.rmSync(insecure.root, { recursive: true, force: true })
  }
})

test('workflow secrets are passed through action inputs or environment, never interpolated into run source', () => {
  const workflowPath = path.join(REPO_ROOT, '.github/workflows/deploy.yml')
  const lines = fs.readFileSync(workflowPath, 'utf8').split(/\r?\n/)
  const runSources = []
  for (let index = 0; index < lines.length; index += 1) {
    const match = /^(\s*)run:\s*(.*)$/.exec(lines[index])
    if (!match) continue
    const indentation = match[1].length
    const body = [match[2]]
    if (/^[|>]/.test(match[2].trim())) {
      for (let next = index + 1; next < lines.length; next += 1) {
        const line = lines[next]
        const leading = (line.match(/^\s*/) || [''])[0].length
        if (line.trim() && leading <= indentation) break
        body.push(line)
      }
    }
    runSources.push(body.join('\n'))
  }
  assert.equal(runSources.length > 0, true, 'The deploy workflow must retain an executable run step')
  assert.equal(
    runSources.some((source) => /\$\{\{\s*secrets\./i.test(source)),
    false,
    'Secret values must not be interpolated into GitHub Actions run source',
  )
})

test('container build context excludes root and nested private secret directories', () => {
  const ignorePath = path.join(REPO_ROOT, '.containerignore')
  const patterns = new Set(
    fs.readFileSync(ignorePath, 'utf8')
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith('#')),
  )
  const requiredPatterns = [
    { pattern: '.secrets', description: 'the repository-root private secret directory' },
    { pattern: '**/.secrets', description: 'nested private secret directories' },
    { pattern: 'secrets', description: 'the repository-root secret directory' },
    { pattern: '**/secrets', description: 'nested secret directories' },
    { pattern: '*.secrets', description: 'repository-root private secret files' },
    { pattern: '**/*.secrets', description: 'nested private secret files' },
    { pattern: '.env', description: 'the repository-root environment file' },
    { pattern: '.env.*', description: 'the repository-root environment variants' },
    { pattern: '**/.env', description: 'nested environment files' },
    { pattern: '**/.env.*', description: 'nested environment variants' },
  ]
  for (const { pattern, description } of requiredPatterns) {
    assert.equal(patterns.has(pattern), true,
      'The container build context must exclude ' + description)
  }
})

test('runtime secrets allow direct values only in development and resolve private files', () => {
  const developmentValue = 'synthetic-development-value-' + crypto.randomBytes(12).toString('hex')
  assert.equal(
    readRuntimeSecret('NUXT_SECRET', { env: { APP_ENV: 'development', NUXT_SECRET: developmentValue } }) === developmentValue,
    true,
    'Development may continue to use a direct environment value',
  )
  assert.equal(
    readRuntimeSecret('NUXT_WEB_DB_URL', { env: { NODE_ENV: 'development', NUXT_WEB_DB_URL: developmentValue } }) === developmentValue,
    true,
    'NODE_ENV development may enable the local direct-value path',
  )
  assert.equal(
    readRuntimeSecret('NUXT_SECRET', { env: { NUXT_APP_ENV: 'development', NUXT_SECRET: developmentValue } }) === developmentValue,
    true,
    'NUXT_APP_ENV development may enable the local direct-value path',
  )
  assert.equal(
    readRuntimeSecret('WEB_DATABASE_URL', { env: { APP_ENV: 'development', WEB_DATABASE_URL: developmentValue } }) === developmentValue,
    true,
    'The legacy Web database value may remain available in development',
  )

  const file = makeRuntimeSecretFixture({ content: developmentValue + '\n', mode: 0o400 })
  try {
    assert.equal(
      readRuntimeSecret('NUXT_SECRET', {
        env: { APP_ENV: 'production', NUXT_SECRET_FILE: file.filePath },
      }) === developmentValue,
      true,
      'Production must resolve the configured private secret file',
    )
  } finally {
    fs.rmSync(file.root, { recursive: true, force: true })
  }

  const webDatabaseFile = makeRuntimeSecretFixture({ content: developmentValue, mode: 0o600 })
  try {
    assert.equal(
      readRuntimeSecret('NUXT_WEB_DB_URL', {
        env: { APP_ENV: 'production', NUXT_WEB_DB_URL_FILE: webDatabaseFile.filePath },
      }) === developmentValue,
      true,
      'Production Web database configuration must resolve its file variable',
    )
  } finally {
    fs.rmSync(webDatabaseFile.root, { recursive: true, force: true })
  }
})

test('runtime secrets reject direct production values, selector conflicts, conflicts, and missing required values', () => {
  const value = 'synthetic-production-value-' + crypto.randomBytes(12).toString('hex')
  for (const [name, env] of [
    ['NUXT_SECRET', { APP_ENV: 'production', NUXT_SECRET: value }],
    ['NUXT_SECRET', { APP_ENV: 'staging', NUXT_SECRET: value }],
    ['NUXT_SECRET', { NUXT_APP_ENV: 'production', NUXT_SECRET: value }],
    ['NUXT_SECRET', { NUXT_SECRET: value }],
    ['WEB_DATABASE_URL', { APP_ENV: 'production', WEB_DATABASE_URL: value }],
    ['NUXT_SECRET', { APP_ENV: 'development', NODE_ENV: 'production', NUXT_SECRET: value }],
    ['NUXT_SECRET', { APP_ENV: 'production', NODE_ENV: 'development', NUXT_SECRET: value }],
    ['NUXT_SECRET', { APP_ENV: 'production', NUXT_APP_ENV: 'development', NUXT_SECRET: value }],
  ]) {
    assertRuntimeSecretError(
      () => readRuntimeSecret(name, { env }),
      name,
      [value],
    )
  }

  const file = makeRuntimeSecretFixture({ content: value, mode: 0o600 })
  try {
    assertRuntimeSecretError(
      () => readRuntimeSecret('NUXT_SECRET', {
        env: { APP_ENV: 'development', NUXT_SECRET: value, NUXT_SECRET_FILE: file.filePath },
      }),
      'NUXT_SECRET',
      [value, file.filePath],
    )
  } finally {
    fs.rmSync(file.root, { recursive: true, force: true })
  }

  assert.equal(
    readRuntimeSecret('NUXT_SECRET', { env: { APP_ENV: 'production' } }) === undefined,
    true,
    'Missing optional values must remain absent',
  )
  assertRuntimeSecretError(
    () => readRuntimeSecret('NUXT_SECRET', { env: { APP_ENV: 'production' }, required: true }),
    'NUXT_SECRET',
    [],
  )
  assertRuntimeSecretError(
    () => readRuntimeSecret('UNAPPROVED_SECRET', { env: { APP_ENV: 'development', UNAPPROVED_SECRET: value } }),
    'UNAPPROVED_SECRET',
    [value],
  )
  const hostileName = 'SECRET;$(touch ' + value + ')'
  assertRuntimeSecretError(
    () => readRuntimeSecret(hostileName, { env: { APP_ENV: 'development' } }),
    'unknown',
    [hostileName, value],
  )
})

test('runtime secret files enforce exact permissions, regular-file ownership, and link safety', () => {
  const value = 'synthetic-file-value-' + crypto.randomBytes(12).toString('hex')
  for (const mode of [0o640, 0o644, 0o700]) {
    const file = makeRuntimeSecretFixture({ content: value, mode })
    try {
      assertRuntimeSecretError(
        () => readRuntimeSecret('NUXT_SECRET', {
          env: { APP_ENV: 'production', NUXT_SECRET_FILE: file.filePath },
        }),
        'NUXT_SECRET',
        [value, file.filePath],
      )
    } finally {
      fs.rmSync(file.root, { recursive: true, force: true })
    }
  }

  const linked = makeRuntimeSecretFixture({ content: value, mode: 0o600, symlink: true })
  try {
    assertRuntimeSecretError(
      () => readRuntimeSecret('NUXT_SECRET', {
        env: { APP_ENV: 'production', NUXT_SECRET_FILE: linked.filePath },
      }),
      'NUXT_SECRET',
      [value, linked.filePath],
    )
  } finally {
    fs.rmSync(linked.root, { recursive: true, force: true })
  }

  const directory = makeRuntimeSecretFixture()
  try {
    fs.mkdirSync(directory.filePath, { mode: 0o700 })
    assertRuntimeSecretError(
      () => readRuntimeSecret('NUXT_SECRET', {
        env: { APP_ENV: 'production', NUXT_SECRET_FILE: directory.filePath },
      }),
      'NUXT_SECRET',
      [directory.filePath],
    )
  } finally {
    fs.rmSync(directory.root, { recursive: true, force: true })
  }
})

test('runtime secret files reject a different owner when a disposable owner fixture is available', (context) => {
  const value = 'synthetic-owner-value-' + crypto.randomBytes(12).toString('hex')
  const file = makeRuntimeSecretFixture({ content: value, mode: 0o400 })
  try {
    const otherUid = process.getuid() === 0 ? 65534 : 0
    try {
      fs.chownSync(file.filePath, otherUid, -1)
    } catch (error) {
      if (['EPERM', 'EACCES', 'ENOSYS', 'EINVAL'].includes(error.code)) {
        context.skip('The current user cannot change ownership of a disposable file')
        return
      }
      throw error
    }

    assertRuntimeSecretError(
      () => readRuntimeSecret('NUXT_SECRET', {
        env: { APP_ENV: 'production', NUXT_SECRET_FILE: file.filePath },
      }),
      'NUXT_SECRET',
      [value, file.filePath],
    )
  } finally {
    fs.rmSync(file.root, { recursive: true, force: true })
  }
})

test('runtime secret files accept one final line ending and reject malformed or oversized contents', () => {
  const baseValue = 'synthetic-secret-file-value-' + crypto.randomBytes(12).toString('hex')
  for (const content of [baseValue + '\n', baseValue + '\r\n']) {
    const file = makeRuntimeSecretFixture({ content, mode: 0o600 })
    try {
      assert.equal(
        readRuntimeSecret('NUXT_SECRET', {
          env: { APP_ENV: 'production', NUXT_SECRET_FILE: file.filePath },
        }) === baseValue,
        true,
        'One final LF or CRLF must be stripped from a secret file',
      )
    } finally {
      fs.rmSync(file.root, { recursive: true, force: true })
    }
  }

  for (const content of [
    baseValue + '\n\n',
    baseValue + '\r\nother',
    '',
    '\n',
    'first\0second',
    'first\nsecond',
    'first\rsecond',
  ]) {
    const file = makeRuntimeSecretFixture({ content, mode: 0o600 })
    try {
      assertRuntimeSecretError(
        () => readRuntimeSecret('NUXT_SECRET', {
          env: { APP_ENV: 'production', NUXT_SECRET_FILE: file.filePath },
        }),
        'NUXT_SECRET',
        [content, file.filePath],
      )
    } finally {
      fs.rmSync(file.root, { recursive: true, force: true })
    }
  }

  const invalidUtf8 = makeRuntimeSecretFixture({ content: Buffer.from([0xff, 0xfe]), mode: 0o600 })
  try {
    assertRuntimeSecretError(
      () => readRuntimeSecret('NUXT_SECRET', {
        env: { APP_ENV: 'production', NUXT_SECRET_FILE: invalidUtf8.filePath },
      }),
      'NUXT_SECRET',
      [invalidUtf8.filePath],
    )
  } finally {
    fs.rmSync(invalidUtf8.root, { recursive: true, force: true })
  }

  const maximum = makeRuntimeSecretFixture({ content: 'x'.repeat(64 * 1024), mode: 0o400 })
  try {
    const maximumValue = 'x'.repeat(64 * 1024)
    assert.equal(
      readRuntimeSecret('NUXT_SECRET', {
        env: { APP_ENV: 'production', NUXT_SECRET_FILE: maximum.filePath },
      }) === maximumValue,
      true,
      'The maximum supported file size must be accepted',
    )
  } finally {
    fs.rmSync(maximum.root, { recursive: true, force: true })
  }

  const oversized = makeRuntimeSecretFixture({ content: 'x'.repeat(64 * 1024 + 1), mode: 0o400 })
  try {
    assertRuntimeSecretError(
      () => readRuntimeSecret('NUXT_SECRET', {
        env: { APP_ENV: 'production', NUXT_SECRET_FILE: oversized.filePath },
      }),
      'NUXT_SECRET',
      [oversized.filePath, 'x'.repeat(64 * 1024 + 1)],
    )
  } finally {
    fs.rmSync(oversized.root, { recursive: true, force: true })
  }
})

test('runtime secret errors never include configured values or file paths', () => {
  const value = 'synthetic-error-value-' + crypto.randomBytes(12).toString('hex')
  const file = makeRuntimeSecretFixture({ content: value, mode: 0o644 })
  try {
    assertRuntimeSecretError(
      () => readRuntimeSecret('NUXT_WEB_DB_URL', {
        env: { APP_ENV: 'production', NUXT_WEB_DB_URL_FILE: file.filePath },
      }),
      'NUXT_WEB_DB_URL',
      [value, file.filePath],
    )
  } finally {
    fs.rmSync(file.root, { recursive: true, force: true })
  }
})
