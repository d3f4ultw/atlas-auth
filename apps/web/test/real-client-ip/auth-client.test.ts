import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  extractCanonicalClientIp,
  type ClientIpRequestEvent,
  parseBffClientIpConfig,
} from '../../server/utils/client-ip-request'
import { buildAuthServerHeaders } from '../../server/utils/auth-client-headers'
import { readWebSource } from '../logout-session-sync/helpers'

const SHARED_AUTH_ROUTES = [
  ['server/api/bff/auth/register.post.ts', '/auth/register'],
  ['server/api/bff/auth/login.post.ts', '/auth/login'],
  ['server/api/bff/auth/logout.post.ts', '/auth/logout'],
  ['server/api/bff/auth/change-password.post.ts', '/auth/change-password'],
  ['server/api/bff/auth/me.get.ts', '/auth/me'],
  ['server/api/bff/auth/challenge/index.get.ts', '/auth/challenge/status'],
  ['server/api/bff/auth/password-reset/request.post.ts', '/auth/password-reset/request'],
  ['server/api/bff/auth/password-reset/verify.post.ts', '/auth/password-reset/verify'],
  ['server/api/bff/auth/password-reset/confirm.post.ts', '/auth/password-reset/confirm'],
  ['server/api/bff/auth/email-verification/challenge-resend.post.ts', '/auth/email-verification/challenge/resend'],
  ['server/api/bff/auth/email-verification/challenge-verify.post.ts', '/auth/email-verification/challenge/verify'],
  ['server/api/bff/auth/2fa/challenge.post.ts', '/auth/2fa/challenge/verify'],
  ['server/api/bff/auth/2fa/confirm.post.ts', '/auth/2fa/confirm'],
  ['server/api/bff/auth/2fa/enroll.post.ts', '/auth/2fa/enroll'],
  ['server/api/bff/auth/2fa/sensitive/start.post.ts', '/auth/2fa/sensitive/start'],
  ['server/api/bff/auth/2fa/sensitive/password.post.ts', '/auth/2fa/sensitive/password'],
  ['server/api/bff/auth/2fa/sensitive/finalize.post.ts', '/auth/2fa/sensitive/finalize'],
  ['server/api/bff/auth/2fa/sensitive/cancel.post.ts', '/auth/2fa/sensitive/cancel'],
  ['server/api/bff/auth/oauth/capabilities.get.ts', '/auth/oauth/capabilities'],
] as const

const SHARED_SESSION_ROUTES = [
  ['server/api/bff/security/2fa-status.get.ts', "callAuthServer(event, '/auth/2fa/status'"],
  ['server/api/bff/sessions/index.get.ts', "callAuthServer(event, '/auth/sessions'"],
  ['server/api/bff/sessions/[id].delete.ts', 'callAuthServer(event, `/auth/sessions/'],
  ['server/api/bff/sessions/logout-others.post.ts', "callAuthServer(event, '/auth/sessions/logout-others'"],
] as const

function makeRequestEvent(
  peer: string | undefined,
  headers: Readonly<Record<string, string | readonly string[] | undefined>> = {},
): ClientIpRequestEvent {
  return {
    node: {
      req: {
        headers,
        socket: { remoteAddress: peer },
      },
    },
  }
}

test('trusted ingress extracts one canonical CF client IP from a synthetic H3 request event', () => {
  // Given: a trusted direct peer and an IPv4-mapped IPv6 client header.
  const config = parseBffClientIpConfig(
    { clientIpMode: 'trusted-header', trustedIngressCidrs: '198.51.100.0/24' },
    'production',
  )

  // When: the request-boundary extractor reads the event.
  const clientIp = extractCanonicalClientIp(
    makeRequestEvent('198.51.100.7', { 'cf-connecting-ip': '::ffff:192.0.2.7' }),
    config,
  )

  // Then: the mapped address is normalized before outbound forwarding.
  assert.deepEqual(clientIp, { family: 4, value: '192.0.2.7', bits: 3221225991n })
})

test('local development uses only the direct peer despite forged proxy headers', () => {
  // Given: explicit local-development mode and every public/internal IP header forged.
  const config = parseBffClientIpConfig(
    { clientIpMode: 'local-development', trustedIngressCidrs: '' },
    'development',
  )

  // When: the request-boundary extractor reads the event.
  const clientIp = extractCanonicalClientIp(
    makeRequestEvent('192.0.2.9', {
      'cf-connecting-ip': '203.0.113.9',
      'x-forwarded-for': '203.0.113.10',
      'x-real-ip': '203.0.113.11',
      forwarded: 'for=203.0.113.12',
      'x-auth-client-ip': '203.0.113.13',
    }),
    config,
  )

  // Then: only the direct peer controls the local-development value.
  assert.equal(clientIp.value, '192.0.2.9')
})

test('trusted ingress rejects missing, multi-value, and untrusted identity before fetch', () => {
  // Given: a production trusted-header configuration.
  const config = parseBffClientIpConfig(
    { clientIpMode: 'trusted-header', trustedIngressCidrs: '198.51.100.0/24' },
    'production',
  )

  // When/Then: each trust-boundary failure is rejected without selecting a value.
  assert.throws(() => extractCanonicalClientIp(makeRequestEvent(undefined), config))
  assert.throws(() => extractCanonicalClientIp(makeRequestEvent('198.51.100.7'), config))
  assert.throws(() => extractCanonicalClientIp(
    makeRequestEvent('198.51.100.7', { 'cf-connecting-ip': ['192.0.2.7', '192.0.2.8'] }),
    config,
  ))
  assert.throws(() => extractCanonicalClientIp(
    makeRequestEvent('198.51.100.7', { 'cf-connecting-ip': '192.0.2.7,198.51.100.8' }),
    config,
  ))
  assert.throws(() => extractCanonicalClientIp(
    makeRequestEvent('198.51.100.7', { 'cf-connecting-ip': 'not-an-ip' }),
    config,
  ))
  assert.throws(() => extractCanonicalClientIp(
    makeRequestEvent('203.0.113.7', { 'cf-connecting-ip': '192.0.2.7' }),
    config,
  ))
})

test('outbound headers preserve user-agent and authorization while forwarding exactly one canonical IP', () => {
  // Given: caller headers containing every forbidden client-IP variant.
  const headers = buildAuthServerHeaders({
    headers: {
      'User-Agent': 'test-agent',
      'CF-Connecting-IP': '203.0.113.1',
      'X-Forwarded-For': '203.0.113.2, 203.0.113.3',
      'X-Real-IP': '203.0.113.4',
      Forwarded: 'for=203.0.113.5',
      'X-Auth-Client-IP': '203.0.113.6',
    },
    body: { email: 'user@example.com' },
    token: 'access-token',
  }, '192.0.2.7')

  // When/Then: the outbound boundary overwrites only its dedicated header.
  assert.equal(headers.get('user-agent'), 'test-agent')
  assert.equal(headers.get('authorization'), 'Bearer access-token')
  assert.equal(headers.get('content-type'), 'application/json')
  assert.equal(headers.get('x-auth-client-ip'), '192.0.2.7')
  for (const name of ['cf-connecting-ip', 'x-forwarded-for', 'x-real-ip', 'forwarded'] as const) {
    assert.equal(headers.has(name), false, name)
  }
})

test('every Todo 2 shared AuthServer route passes its H3 event to the client boundary', () => {
  // Given: the exact shared-helper route inventory from Todo 2.
  for (const [relativePath, authPath] of SHARED_AUTH_ROUTES) {
    const source = readWebSource(relativePath)

    // When/Then: the route calls the mandatory event-aware boundary exactly once.
    assert.equal(source.match(/callAuthServer\(/g)?.length, 1, relativePath)
    assert.match(source, new RegExp(`callAuthServer\\(event,\\s*['"]${authPath}['"]`), relativePath)
  }
})

test('token refresh retries use the coordinator and retain the event-aware shared boundary', () => {
  // Given: refresh ownership is centralized so concurrent requests share one rotation.
  const wrapperSource = readWebSource('server/utils/withTokenRefresh.ts')
  const coordinatorSource = readWebSource('server/utils/refresh-coordinator.ts')

  // When/Then: the wrapper delegates to the coordinator, whose AuthServer
  // upstream call still receives the request event and canonical-IP boundary.
  assert.match(wrapperSource, /coordinateRefresh\(event,\s*session\)/)
  assert.match(coordinatorSource, /callAuthServer\(event,\s*['"]\/auth\/refresh['"]/)
})

test('every other BFF shared AuthServer route also passes its H3 event', () => {
  // Given: shared-helper routes outside the Todo 2 auth directory.
  for (const [relativePath, callMarker] of SHARED_SESSION_ROUTES) {
    const source = readWebSource(relativePath)

    // When/Then: these shared calls cannot bypass canonical-IP extraction either.
    assert.equal(source.match(/callAuthServer\(/g)?.length, 1, relativePath)
    assert.ok(source.includes(callMarker), relativePath)
  }
})

test('shared boundary sanitizes public and caller-supplied client-IP headers', () => {
  // Given: the shared outbound client source.
  const source = readWebSource('server/utils/auth-client.ts')
  const headersSource = readWebSource('server/utils/auth-client-headers.ts')

  // When/Then: only the canonical internal header is written at the boundary.
  assert.match(source, /event:\s*H3Event/)
  assert.match(headersSource, /CF-Connecting-IP/i)
  assert.match(headersSource, /X-Forwarded-For/i)
  assert.match(headersSource, /X-Real-IP/i)
  assert.match(headersSource, /Forwarded/i)
  assert.match(headersSource, /X-Auth-Client-IP/i)
  assert.match(headersSource, /headers\.set\(['"]X-Auth-Client-IP['"]/i)
  assert.match(source, /isClientIpBoundaryError\(err\)[\s\S]*statusCode: 500[\s\S]*AuthErrorCode\.SERVER_ERROR/)
  assert.ok(source.indexOf('getCanonicalClientIp(event)') < source.indexOf('fetchAuthServer(url,'))
})

test('manual OAuth initiation and callback remain outside the shared-helper matrix', () => {
  // Given: Todo 3 owns the two manual OAuth fetch paths.
  const initiation = readWebSource('server/api/bff/auth/oauth/google.get.ts')
  const callback = readWebSource('server/api/bff/auth/oauth/google/callback.get.ts')

  // When/Then: Todo 2 does not change either manual fetch implementation.
  assert.doesNotMatch(initiation, /callAuthServer\(/)
  assert.doesNotMatch(callback, /callAuthServer\(/)
})
