import assert from 'node:assert/strict'
import { test } from 'node:test'
import { hasValidChallengeCookieConfiguration } from '../../server/utils/auth-challenge-cookie'
import { extractFunctionBody, readWebSource, transpileTs } from '../logout-session-sync/helpers'

const source = readWebSource('server/api/health.ts')

test('Web health exposes the neutral service identity without changing its payload shape', () => {
  assert.match(source, /const SERVICE_NAME\s*=\s*['"]web['"]/)
  assert.match(source, /status:\s*'ok'/)
  assert.match(source, /service:\s*SERVICE_NAME/)
  assert.doesNotMatch(source, /advanced-auth-web/)
})

test('Web readiness validates request-scoped cookie configuration and uses a neutral error', () => {
  const route = readWebSource('server/api/health/ready.get.ts')
  const expression = transpileTs(extractFunctionBody(route, 'defineEventHandler')).trim().replace(/;$/, '')
  type Event = { config: { authChallengeCookieName?: string, sensitiveReauthCookieName?: string } }
  const scope = {
    defineEventHandler: (handler: (event: Event) => unknown) => handler,
    useRuntimeConfig: (event: Event) => event.config,
    hasValidChallengeCookieConfiguration,
    createError: (error: { statusCode: number, statusMessage: string }) =>
      Object.assign(new Error(error.statusMessage), error),
  }
  const factory = new Function(...Object.keys(scope), `return (${expression})`)
  const handler = factory(...Object.values(scope)) as (event: Event) => unknown

  assert.deepEqual(handler({
    config: { authChallengeCookieName: 'challenge', sensitiveReauthCookieName: 'reauth' },
  }), { status: 'ready', service: 'web' })
  assert.throws(() => handler({
    config: { authChallengeCookieName: 'challenge', sensitiveReauthCookieName: 'test invalid' },
  }), { statusCode: 503, message: 'Challenge cookie configuration is missing or invalid' })
})
