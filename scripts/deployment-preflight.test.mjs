import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'

import { parseComposeConfig, resolveCaMount, validateDeployment } from './deployment-preflight.mjs'

function validCompose() {
  return {
    name: 'atlas-auth',
    services: {
      web: {
        volumes: ['/operator/auth-ca.pem:/run/authserver-trust/ca-bundle.pem:ro'],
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
        volumes: ['/operator/api-chain.pem:/run/authserver-tls/server-chain.pem:ro', '/operator/api-key.pem:/run/authserver-tls/server-key.pem:ro'],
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

function fixtureFiles() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'atlas deployment preflight-'))
  const apiEnvFile = path.join(directory, '.env.api.production')
  const webEnvFile = path.join(directory, '.env.web.production')
  const composeFile = path.join(directory, 'compose.yaml')
  fs.writeFileSync(apiEnvFile, '# controlled fixture\n')
  fs.writeFileSync(webEnvFile, 'NUXT_AUTH_SERVER_CA_FILE="/run/authserver-trust/ca-bundle.pem"\n')
  fs.writeFileSync(composeFile, 'services: {}\n')
  fs.writeFileSync(path.join(directory, 'api-chain.pem'), 'synthetic cert')
  fs.writeFileSync(path.join(directory, 'api-key.pem'), 'synthetic key')
  fs.writeFileSync(path.join(directory, 'auth-ca.pem'), 'synthetic ca')
  return { directory, apiEnvFile, webEnvFile, composeFile }
}

test('transient probe CA mount is derived from effective Compose target and remains read-only', () => {
  const files = fixtureFiles()
  try {
    const compose = validCompose()
    compose.services.api.env_file = [files.apiEnvFile]
    compose.services.web.env_file = [files.webEnvFile]
    compose.services.web.volumes[0] = `${path.join(files.directory, 'auth-ca.pem')}:/run/authserver-trust/ca-bundle.pem:ro`
    compose.services.api.volumes = compose.services.api.volumes.map(value => value.replace('/operator/', `${files.directory}/`))
    const mount = resolveCaMount({ composeConfig: compose, composeFile: files.composeFile, apiEnvFile: files.apiEnvFile, webEnvFile: files.webEnvFile, expectedWebPort: '3101', apiReplicas: '1' })
    assert.deepEqual(mount, { source: path.join(files.directory, 'auth-ca.pem'), target: '/run/authserver-trust/ca-bundle.pem' })
    const invalidCompose = validCompose()
    invalidCompose.services.api.env_file = [files.apiEnvFile]
    invalidCompose.services.web.env_file = [files.webEnvFile]
    invalidCompose.services.web.volumes[0] = '/operator/auth-ca.pem:/run/authserver-trust/ca-bundle.pem:rw'
    assert.throws(() => resolveCaMount({ composeConfig: invalidCompose, composeFile: files.composeFile, apiEnvFile: files.apiEnvFile, webEnvFile: files.webEnvFile, expectedWebPort: '3101', apiReplicas: '1' }), /configuration is invalid/)
  } finally {
    fs.rmSync(files.directory, { recursive: true, force: true })
  }
})

function runValidation(composeConfig, files = fixtureFiles()) {
  try {
    for (const service of ['api', 'web']) {
      composeConfig.services[service].volumes = composeConfig.services[service].volumes.map(value => value.replace('/operator/', `${files.directory}/`))
    }
    if (composeConfig.services?.api?.env_file === undefined) {
      composeConfig.services.api.env_file = [files.apiEnvFile]
    }
    if (composeConfig.services?.web?.env_file === undefined) {
      composeConfig.services.web.env_file = [files.webEnvFile]
    }
    return validateDeployment({
      composeConfig,
      composeFile: files.composeFile,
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

test('production preflight rejects unsupported origins, conflicting effective selectors, and legacy aliases', () => {
  const config = validCompose()
  config.services.web.environment.NUXT_AUTH_SERVER_BASE_URL = 'https://api:3000/'
  let messages = runValidation(config).errors.join('\n')
  assert.match(messages, /exact canonical production origin/)

  const selector = validCompose()
  selector.services.web.environment.APP_ENV = 'development'
  messages = runValidation(selector).errors.join('\n')
  assert.match(messages, /APP_ENV must be exactly production/)

  const alias = validCompose()
  alias.services.web.environment.NUXT_AUTHSERVER_BASE_URL = 'http://api:3000'
  messages = runValidation(alias).errors.join('\n')
  assert.match(messages, /legacy|alias|NUXT_AUTHSERVER_BASE_URL/i)

  const nuxtSelector = validCompose()
  nuxtSelector.services.web.environment.NUXT_APP_ENV = 'development'
  messages = runValidation(nuxtSelector).errors.join('\n')
  assert.match(messages, /NUXT_APP_ENV conflicts/)
})

test('production preflight rejects API key source mounted into Web and directory or symlink certificate sources', () => {
  const sharedKey = validCompose()
  sharedKey.services.web.volumes.push('/operator/api-key.pem:/run/other/key.pem:ro')
  let messages = runValidation(sharedKey).errors.join('\n')
  assert.match(messages, /private key must not be mounted into the web service/)

  for (const kind of ['directory', 'symlink']) {
    const files = fixtureFiles()
    try {
      const source = path.join(files.directory, 'bad-source')
      if (kind === 'directory') fs.mkdirSync(source)
      else fs.symlinkSync(path.join(files.directory, 'auth-ca.pem'), source)
      const config = validCompose()
      config.services.web.volumes[0] = `${source}:/run/authserver-trust/ca-bundle.pem:ro`
      const errors = runValidation(config, files).errors.join('\n')
      assert.match(errors, /regular non-symlink file/)
    } finally {
      fs.rmSync(files.directory, { recursive: true, force: true })
    }
  }
})

test('production preflight rejects plaintext API health checks on service and loopback authorities', () => {
  for (const url of ['http://api:3000/api/health', 'http://localhost:3000/api/health', 'http://127.0.0.1:3000/api/health']) {
    const compose = validCompose()
    compose.services.api.healthcheck = { test: ['CMD', 'curl', '--fail', url] }
    const message = runValidation(compose).errors.join('\n')
    assert.match(message, /healthcheck must not use plaintext HTTP/)
  }
})

test('production preflight rejects missing, additional, and mismatched service env files', () => {
  const missing = validCompose()
  const missingFiles = fixtureFiles()
  missing.services.api.env_file = []
  const missingMessage = runValidation(missing, missingFiles).errors.join('\n')
  assert.match(missingMessage, /api service must reference exactly its configured production environment file/)

  const additional = validCompose()
  const additionalFiles = fixtureFiles()
  additional.services.web.env_file = [additionalFiles.webEnvFile, path.join(additionalFiles.directory, 'extra.env')]
  const additionalMessage = runValidation(additional, additionalFiles).errors.join('\n')
  assert.match(additionalMessage, /web service must reference exactly its configured production environment file/)

  const mismatched = validCompose()
  const mismatchedFiles = fixtureFiles()
  mismatched.services.api.env_file = [path.join(mismatchedFiles.directory, 'different-api.env')]
  const mismatchedMessage = runValidation(mismatched, mismatchedFiles).errors.join('\n')
  assert.match(mismatchedMessage, /api service must reference exactly its configured production environment file/)
})

test('production preflight resolves relative service env files from the Compose directory', () => {
  const compose = validCompose()
  const files = fixtureFiles()
  compose.services.api.env_file = ['./.env.api.production']
  compose.services.web.env_file = ['./.env.web.production']

  assert.deepEqual(runValidation(compose, files).errors, [])
})

test('production preflight loads file-backed secrets from the supplied service env files', () => {
  const compose = validCompose()
  for (const key of [
    'DATABASE_URL_FILE',
    'JWT_ACCESS_SECRET_FILE',
    'TOTP_ENCRYPTION_KEY_FILE',
    'EMAIL_OUTBOX_ENCRYPTION_KEY_FILE',
  ]) {
    delete compose.services.api.environment[key]
  }
  for (const key of ['NUXT_SECRET_FILE', 'NUXT_WEB_DB_URL_FILE']) {
    delete compose.services.web.environment[key]
  }

  const files = fixtureFiles()
  fs.writeFileSync(files.apiEnvFile, [
    'DATABASE_URL_FILE=/run/secrets/api-database-url',
    'JWT_ACCESS_SECRET_FILE=/run/secrets/api-jwt-access-secret',
    'TOTP_ENCRYPTION_KEY_FILE=/run/secrets/api-totp-encryption-key',
    'EMAIL_OUTBOX_ENCRYPTION_KEY_FILE=/run/secrets/api-email-outbox-encryption-key',
  ].join('\n') + '\n')
  fs.writeFileSync(files.webEnvFile, [
    'NUXT_SECRET_FILE=/run/secrets/web-nuxt-secret',
    'NUXT_WEB_DB_URL_FILE=/run/secrets/web-database-url',
  ].join('\n') + '\n')
  compose.services.api.env_file = [files.apiEnvFile]
  compose.services.web.env_file = [files.webEnvFile]

  assert.deepEqual(runValidation(compose, files).errors, [])
})

test('production preflight rejects direct secrets loaded from service env files', () => {
  const compose = validCompose()
  const files = fixtureFiles()
  fs.writeFileSync(files.apiEnvFile, [
    'DATABASE_URL=synthetic-api-secret',
    'DATABASE_URL_FILE=/run/secrets/api-database-url',
  ].join('\n') + '\n')
  fs.writeFileSync(files.webEnvFile, [
    'NUXT_SECRET=synthetic-web-secret',
    'NUXT_SECRET_FILE=/run/secrets/web-nuxt-secret',
  ].join('\n') + '\n')
  compose.services.api.env_file = [files.apiEnvFile]
  compose.services.web.env_file = [files.webEnvFile]
  const messages = runValidation(compose, files).errors.join('\n')

  assert.match(messages, /api\.DATABASE_URL must not be set directly in production/)
  assert.match(messages, /web\.NUXT_SECRET must not be set directly in production/)
  assert.doesNotMatch(messages, /synthetic-api-secret|synthetic-web-secret/)
})

test('production preflight requires file-backed runtime secrets and rejects direct values', () => {
  const direct = validCompose()
  direct.services.api.environment.DATABASE_URL = 'synthetic-database-secret'
  direct.services.web.environment.NUXT_SECRET = 'synthetic-web-secret'
  const messages = runValidation(direct).errors.join('\n')

  assert.match(messages, /api\.DATABASE_URL must not be set directly in production/)
  assert.match(messages, /web\.NUXT_SECRET must not be set directly in production/)
  assert.doesNotMatch(messages, /synthetic-database-secret|synthetic-web-secret/)

  const missingFile = validCompose()
  delete missingFile.services.api.environment.EMAIL_OUTBOX_ENCRYPTION_KEY_FILE
  assert.match(
    runValidation(missingFile).errors.join('\n'),
    /api\.EMAIL_OUTBOX_ENCRYPTION_KEY_FILE is required/,
  )
})

test('conditional OAuth and Turnstile secrets require private file sources', () => {
  const compose = validCompose()
  compose.services.api.environment.GOOGLE_OAUTH_ENABLED = 'true'
  compose.services.api.environment.GOOGLE_CLIENT_ID = 'synthetic-client-id'
  compose.services.api.environment.GOOGLE_CLIENT_SECRET_FILE = '/run/secrets/api-google-client-secret'
  compose.services.api.environment.GOOGLE_OAUTH_REDIRECT_URL =
    'https://app.example.com/api/bff/auth/oauth/google/callback'
  compose.services.api.environment.GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL =
    'https://app.example.com/api/bff/auth/2fa/sensitive/google/callback'
  compose.services.api.environment.TURNSTILE_ENABLED = 'true'
  compose.services.api.environment.TURNSTILE_SECRET_KEY_FILE = '/run/secrets/api-turnstile-secret'
  compose.services.api.environment.TURNSTILE_VERIFY_URL =
    'https://challenges.cloudflare.com/turnstile/v0/siteverify'

  assert.deepEqual(runValidation(compose).errors, [])

  compose.services.api.environment.GOOGLE_CLIENT_SECRET = 'synthetic-google-secret'
  compose.services.api.environment.TURNSTILE_SECRET_KEY = 'synthetic-turnstile-secret'
  const messages = runValidation(compose).errors.join('\n')

  assert.match(messages, /api\.GOOGLE_CLIENT_SECRET must not be set directly in production/)
  assert.match(messages, /api\.TURNSTILE_SECRET_KEY must not be set directly in production/)
  assert.doesNotMatch(messages, /synthetic-google-secret|synthetic-turnstile-secret/)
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
  const recreateIndex = deployScript.indexOf('up -d --no-build --no-deps --force-recreate web')

  assert.ok(preflightIndex > 0)
  assert.ok(preflightIndex < preserveIndex)
  assert.ok(preflightIndex < recreateIndex)
  assert.match(deployScript, /--compose-config/)
  assert.match(deployScript, /--compose-file/)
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
