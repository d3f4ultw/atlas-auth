import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'

import { parseComposeConfig, validateDeployment } from './deployment-preflight.mjs'

const JWT_SECRET = 'j'.repeat(32)
const TOTP_KEY = '0'.repeat(64)

function validCompose() {
  return {
    name: 'atlas-auth',
    services: {
      web: {
        ports: [{ host_ip: '127.0.0.1', published: '3101', target: 3001 }],
        networks: ['private'],
        environment: {
          APP_ENV: 'production',
          AUTH_ORIGIN: 'https://app.example.com/api/auth',
          NUXT_PUBLIC_WEB_URL: 'https://app.example.com',
          NUXT_AUTH_SERVER_BASE_URL: 'http://api:3000',
          NUXT_SECRET: 'web-secret-fixture',
          NUXT_WEB_DB_URL: 'postgresql://web:password@web-postgres:5432/web',
          NUXT_CLIENT_IP_MODE: 'trusted-header',
          NUXT_TRUSTED_INGRESS_CIDRS: '10.0.0.0/8',
        },
      },
      api: {
        networks: ['private'],
        deploy: { replicas: 1 },
        environment: {
          APP_ENV: 'production',
          REDIS_ENABLED: 'false',
          OPENAPI_ENABLED: 'false',
          OPENAPI_SWAGGER_UI_ENABLED: 'false',
          AUTH_CLIENT_IP_MODE: 'trusted-header',
          AUTH_TRUSTED_BFF_CIDRS: '10.0.0.0/8',
          DATABASE_URL: 'postgresql://api:password@auth-postgres:5432/auth',
          JWT_ACCESS_SECRET: JWT_SECRET,
          TOTP_ENCRYPTION_KEY: TOTP_KEY,
          EMAIL_VERIFICATION_HEX_CUTOVER_AT: '2030-01-01T00:00:00Z',
          CORS_ALLOWED_ORIGINS: 'https://app.example.com',
          EMAIL_PROVIDER: 'disabled',
          GOOGLE_OAUTH_ENABLED: 'false',
          TURNSTILE_ENABLED: 'false',
        },
      },
      'auth-postgres': { image: 'postgres:16', networks: ['private'], ports: [] },
      'web-postgres': { image: 'postgres:16', networks: ['private'], ports: [] },
    },
    networks: { private: { external: true } },
  }
}

function fixtureFiles() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'atlas-deployment-preflight-'))
  const apiEnvFile = path.join(directory, '.env.api.production')
  const webEnvFile = path.join(directory, '.env.web.production')
  fs.writeFileSync(apiEnvFile, '# controlled fixture\n')
  fs.writeFileSync(webEnvFile, '# controlled fixture\n')
  return { directory, apiEnvFile, webEnvFile }
}

function runValidation(composeConfig, files = fixtureFiles()) {
  try {
    return validateDeployment({
      composeConfig,
      apiEnvFile: files.apiEnvFile,
      webEnvFile: files.webEnvFile,
      expectedWebPort: '3101',
      apiReplicas: '1',
    })
  }
  finally {
    fs.rmSync(files.directory, { recursive: true, force: true })
  }
}

test('production preflight accepts a private single-AuthServer fixture', () => {
  const result = runValidation(validCompose())

  assert.deepEqual(result.errors, [])
})

test('production preflight rejects public ports and unsafe effective flags', () => {
  const compose = validCompose()
  compose.services.api.ports = [{ published: '3000', target: 3000 }]
  compose.services['auth-postgres'].ports = [{ published: '5432', target: 5432 }]
  compose.services.api.environment.REDIS_ENABLED = 'true'
  compose.services.api.environment.OPENAPI_ENABLED = 'true'
  compose.services.api.environment.APP_ENV = 'production '
  compose.services.api.deploy.replicas = 2

  const result = runValidation(compose)
  const messages = result.errors.join('\n')

  assert.match(messages, /api must not publish a host port/)
  assert.match(messages, /auth-postgres must not publish a host port/)
  assert.match(messages, /api\.REDIS_ENABLED must be exactly false/)
  assert.match(messages, /api\.OPENAPI_ENABLED must be exactly false/)
  assert.match(messages, /api\.APP_ENV must be exactly production/)
  assert.match(messages, /exactly one replica/)
  assert.doesNotMatch(messages, /j{32}|0{64}|password/)
})

test('production preflight rejects host-networked application services', () => {
  const compose = validCompose()
  compose.services.api.network_mode = 'host'

  const result = runValidation(compose)

  assert.match(result.errors.join('\n'), /api must not use host networking/)
})

test('production preflight rejects public router metadata in deploy labels', () => {
  const compose = validCompose()
  compose.services.api.deploy.labels = {
    'traefik.http.routers.api.rule': 'Host(`api.example.com`)',
  }

  const result = runValidation(compose)

  assert.match(result.errors.join('\n'), /api service contains public ingress\/routing metadata/)
})

test('preflight parses the canonical YAML shape used by Compose config', () => {
  const parsed = parseComposeConfig(`
services:
  web:
    ports:
      - target: 3001
        published: "3101"
  api:
    environment:
      APP_ENV: production
`)

  assert.equal(parsed.services.web.ports[0].target, '3001')
  assert.equal(parsed.services.web.ports[0].published, '3101')
  assert.equal(parsed.services.api.environment.APP_ENV, 'production')
})

test('deploy entry point runs the preflight before image preservation or recreation', () => {
  const deployScript = fs.readFileSync(new URL('./deploy-atlas-auth', import.meta.url), 'utf8')
  const preflightIndex = deployScript.lastIndexOf('\nrun_production_preflight\n')
  const preserveIndex = deployScript.indexOf('preserve_web_rollback()')
  const recreateIndex = deployScript.indexOf('force-recreate')

  assert.ok(preflightIndex > 0)
  assert.ok(preflightIndex < preserveIndex)
  assert.ok(preflightIndex < recreateIndex)
  assert.match(deployScript, /--compose-config/)
  assert.match(deployScript, /--api-env/)
  assert.match(deployScript, /--web-env/)
})
