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
          NUXT_AUTH_CHALLENGE_COOKIE_NAME: 'application.challenge-token',
          NUXT_SENSITIVE_REAUTH_COOKIE_NAME: 'application.sensitive-reauth',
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

test('preflight parses indentless sequences emitted by podman-compose 1.3.0', () => {
  const parsed = parseComposeConfig(`
networks:
  app_network:
    external: true
    name: atlas-auth-network
services:
  api:
    container_name: atlas-auth-api
    env_file:
    - .env.api.production
    expose:
    - '3000'
    healthcheck:
      test:
      - CMD-SHELL
      - curl --fail http://127.0.0.1:\${APP_PORT}/api/health
    networks:
    - app_network
  web:
    env_file:
    - .env.web.production
    environment:
      NODE_ENV: production
    networks:
    - app_network
    ports:
    - 127.0.0.1:3001:3001
`)

  assert.deepEqual(parsed.services.api.env_file, ['.env.api.production'])
  assert.deepEqual(parsed.services.api.expose, ['3000'])
  assert.deepEqual(parsed.services.api.healthcheck.test, [
    'CMD-SHELL',
    'curl --fail http://127.0.0.1:${APP_PORT}/api/health',
  ])
  assert.deepEqual(parsed.services.web.networks, ['app_network'])
  assert.equal(parsed.services.web.ports[0], '127.0.0.1:3001:3001')
})

test('production preflight rejects missing or colliding sensitive re-auth cookie names', () => {
  const missing = validCompose()
  delete missing.services.web.environment.NUXT_SENSITIVE_REAUTH_COOKIE_NAME
  assert.match(
    runValidation(missing).errors.join('\n'),
    /web\.NUXT_SENSITIVE_REAUTH_COOKIE_NAME is required/,
  )

  const colliding = validCompose()
  colliding.services.web.environment.NUXT_SENSITIVE_REAUTH_COOKIE_NAME =
    colliding.services.web.environment.NUXT_AUTH_CHALLENGE_COOKIE_NAME
  assert.match(
    runValidation(colliding).errors.join('\n'),
    /web\.NUXT_SENSITIVE_REAUTH_COOKIE_NAME must differ/,
  )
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

test('deployment records and verifies immutable Web/API image parity independently', () => {
  const deployScript = fs.readFileSync(new URL('./deploy-atlas-auth', import.meta.url), 'utf8')

  assert.match(deployScript, /WEB_SOURCE_FINGERPRINT/)
  assert.match(deployScript, /API_SOURCE_FINGERPRINT/)
  assert.match(deployScript, /WEB_EXPECTED_IMAGE_ID/)
  assert.match(deployScript, /API_EXPECTED_IMAGE_ID/)
  assert.match(deployScript, /deployment-runtime-parity.*record/s)
  assert.match(deployScript, /verify_web_runtime_parity/)
  assert.match(deployScript, /verify_api_container_parity/)

  const webBuild = deployScript.indexOf('build_web()')
  const webRecreate = deployScript.indexOf('force-recreate web')
  const webVerify = deployScript.indexOf('  verify_web_runtime_parity\n', webRecreate)
  const apiBuild = deployScript.indexOf('build_api()')
  const apiRecreate = deployScript.indexOf('force-recreate api')
  const apiVerify = deployScript.indexOf('  verify_api_container_parity\n', apiRecreate)

  assert.ok(webBuild < webRecreate)
  assert.ok(webRecreate < webVerify)
  assert.ok(apiBuild < apiRecreate)
  assert.ok(apiRecreate < apiVerify)
})
