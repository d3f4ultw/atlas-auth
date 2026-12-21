import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  CLIENT_IP_MODE,
  ClientIpCidrParseError,
  ClientIpConfigError,
  ClientIpParseError,
  parseCanonicalIp,
  parseClientIpConfig,
  parseTrustedCidr,
  parseTrustedCidrs,
  trustedCidrContains,
} from '../../server/utils/client-ip'
import {
  getCanonicalClientIp,
  parseBffClientIpConfig,
  ClientIpBoundaryError,
  createDevIngressPeerProof,
  DEV_INGRESS_PEER_HEADER,
  DEV_INGRESS_PEER_PROOF_HEADER,
  isClientIpBoundaryError,
  INTERNAL_CANONICAL_CLIENT_IP_HEADER,
  INTERNAL_CANONICAL_CLIENT_IP_PROOF_HEADER,
  stageCanonicalClientIpForInternalFetch,
} from '../../server/utils/client-ip-request'
import { readWebSource } from '../logout-session-sync/helpers'

type RuntimeConfig = {
  readonly clientIpMode?: string
  readonly trustedIngressCidrs?: string
  readonly appEnv?: string
}

type RuntimeGlobal = typeof globalThis & {
  __atlasTestRuntimeConfig?: RuntimeConfig
}

const runtimeGlobal = globalThis as RuntimeGlobal
let activeRuntimeConfig: RuntimeConfig = {
  clientIpMode: CLIENT_IP_MODE.LOCAL_DEVELOPMENT,
  trustedIngressCidrs: '',
  appEnv: 'development',
}

runtimeGlobal.__atlasTestRuntimeConfig = activeRuntimeConfig

test.after(() => {
  delete runtimeGlobal.__atlasTestRuntimeConfig
})

function makeRequestEvent(
  remoteAddress: string | undefined,
  headers: Record<string, string | readonly string[] | undefined> = {},
  context: Record<string, unknown> = {},
): Parameters<typeof getCanonicalClientIp>[0] {
  return {
    context,
    node: {
      req: {
        headers,
        socket: { remoteAddress },
      },
    },
  }
}

function useRuntimeConfig(config: RuntimeConfig): void {
  activeRuntimeConfig = config
  runtimeGlobal.__atlasTestRuntimeConfig = config
}

test('client-IP helper binds Nuxt runtime config through a runtime import', () => {
  // Given: the server utility source that owns the client-IP boundary.
  const source = readWebSource('server/utils/client-ip-request.ts')

  // When/Then: runtime config is imported as executable Nuxt code, not merely declared for TypeScript.
  assert.match(source, /import\s+\{\s*useRuntimeConfig\s*\}\s+from\s+['"]#imports['"]\s*;?\s*$/m)
  assert.doesNotMatch(source, /declare\s+function\s+useRuntimeConfig/)
})

test('canonical IP parser accepts IPv4 and canonical IPv6 while normalizing mapped IPv6', () => {
  // Given: native IPv4, expanded IPv6, and an IPv4-mapped IPv6 literal.
  const ipv4 = parseCanonicalIp('192.0.2.7')
  const ipv6 = parseCanonicalIp('2001:0db8:0:0:0:0:0:7')
  const mapped = parseCanonicalIp('::ffff:192.0.2.7')

  // When/Then: typed results preserve family and use canonical text.
  assert.deepEqual(ipv4, { family: 4, value: '192.0.2.7', bits: 3221225991n })
  assert.equal(ipv6.value, '2001:db8::7')
  assert.deepEqual(mapped, ipv4)
})

test('canonical IP parser rejects empty, padded, multi-value, malformed, and unspecified input', () => {
  // Given: values that cannot identify exactly one usable address.
  const invalidValues = [
    '',
    ' 192.0.2.7',
    '192.0.2.7 ',
    '192.0.2.7,198.51.100.8',
    'not-an-ip',
    '0.0.0.0',
    '::',
    '::ffff:0.0.0.0',
  ]

  // When/Then: every ambiguous or unusable literal throws the typed parser error.
  for (const value of invalidValues) {
    assert.throws(() => parseCanonicalIp(value), ClientIpParseError)
  }
})

test('trusted CIDR membership handles IPv4, IPv6, and mapped IPv4 input', () => {
  // Given: one IPv4 and one IPv6 trusted network.
  const ipv4Cidr = parseTrustedCidr('192.0.2.0/24')
  const ipv6Cidr = parseTrustedCidr('2001:db8::/32')

  // When/Then: hits, misses, and mapped input use the canonical address value.
  assert.equal(trustedCidrContains(ipv4Cidr, parseCanonicalIp('192.0.2.7')), true)
  assert.equal(trustedCidrContains(ipv4Cidr, parseCanonicalIp('::ffff:192.0.2.7')), true)
  assert.equal(trustedCidrContains(ipv4Cidr, parseCanonicalIp('198.51.100.7')), false)
  assert.equal(trustedCidrContains(ipv6Cidr, parseCanonicalIp('2001:db8:1::7')), true)
  assert.equal(trustedCidrContains(ipv6Cidr, parseCanonicalIp('2001:db9::7')), false)
})

test('trusted CIDR parser trims list separators but rejects blank entries and malformed values', () => {
  // Given: comma-separated configuration with outer whitespace.
  const parsed = parseTrustedCidrs(' 192.0.2.0/24, 2001:db8::/32 ')

  // When/Then: valid entries are typed, while ambiguity is rejected.
  assert.equal(parsed.length, 2)
  assert.equal(parsed[0]?.network.value, '192.0.2.0')
  assert.equal(parsed[1]?.network.value, '2001:db8::')
  assert.throws(() => parseTrustedCidrs('192.0.2.0/24,'), ClientIpCidrParseError)
  assert.throws(() => parseTrustedCidrs('192.0.2.0/24, ,2001:db8::/32'), ClientIpCidrParseError)
  assert.throws(() => parseTrustedCidr('192.0.2.0/99'), ClientIpCidrParseError)
})

test('client IP config accepts only explicit local development fallback and requires trusted CIDRs otherwise', () => {
  // Given: development fallback and non-development trusted-header inputs.
  const local = parseClientIpConfig({
    mode: CLIENT_IP_MODE.LOCAL_DEVELOPMENT,
    trustedCidrs: '',
    appEnv: 'development',
  })
  const trusted = parseClientIpConfig({
    mode: CLIENT_IP_MODE.TRUSTED_HEADER,
    trustedCidrs: '10.0.0.0/8,2001:db8::/32',
    appEnv: 'production',
  })

  // When/Then: only the explicit development mode may omit trusted CIDRs.
  assert.equal(local.mode, CLIENT_IP_MODE.LOCAL_DEVELOPMENT)
  assert.equal(trusted.mode, CLIENT_IP_MODE.TRUSTED_HEADER)
  assert.throws(
    () => parseClientIpConfig({ mode: CLIENT_IP_MODE.TRUSTED_HEADER, trustedCidrs: '', appEnv: 'production' }),
    (error: unknown) => error instanceof ClientIpConfigError && error.reason === 'empty-trusted-cidrs',
  )
  assert.throws(
    () => parseClientIpConfig({ mode: CLIENT_IP_MODE.LOCAL_DEVELOPMENT, trustedCidrs: '', appEnv: 'staging' }),
    (error: unknown) => error instanceof ClientIpConfigError && error.reason === 'local-development-environment',
  )
  assert.throws(
    () => parseClientIpConfig({ mode: 'unexpected', trustedCidrs: '', appEnv: 'development' }),
    (error: unknown) => error instanceof ClientIpConfigError && error.reason === 'invalid-mode',
  )
})

test('Nuxt runtime config declares the server-only client-IP environment boundary', () => {
  // Given: the existing Nuxt runtime configuration source.
  const source = readWebSource('nuxt.config.ts')

  // When/Then: exact environment names map to server-only runtime keys.
  assert.match(source, /clientIpMode:\s*process\.env\.NUXT_CLIENT_IP_MODE/)
  assert.match(source, /trustedIngressCidrs:\s*process\.env\.NUXT_TRUSTED_INGRESS_CIDRS/)
  assert.match(source, /appEnv:\s*process\.env\.APP_ENV/)
  assert.doesNotMatch(source, /public:\s*\{[\s\S]*clientIpMode/)
  assert.doesNotMatch(source, /public:\s*\{[\s\S]*appEnv/)
})

test('rejects_zero_prefix_trusted_cidr', () => {
  // Given: native IPv4 /0, native IPv6 /0, unspecified IPv4 /0, and unspecified IPv6 /0.
  // When: parseTrustedCidr evaluates each.
  // Then: all are rejected with ClientIpCidrParseError — zero prefix and unspecified independently.
  assert.throws(() => parseTrustedCidr('192.0.2.1/0'), ClientIpCidrParseError)
  assert.throws(() => parseTrustedCidr('2001:db8::1/0'), ClientIpCidrParseError)
  assert.throws(() => parseTrustedCidr('0.0.0.0/0'), ClientIpCidrParseError)
  assert.throws(() => parseTrustedCidr('::/0'), ClientIpCidrParseError)
})

test('accepts_normal_trusted_cidr', () => {
  // Given: a typical IPv4 /24 CIDR.
  // When: parseTrustedCidr processes it.
  // Then: it parses without throwing.
  assert.doesNotThrow(() => parseTrustedCidr('203.0.113.5/24'))
})

test('parseBffClientIpConfig rejects local-development with empty or non-development appEnv', () => {
  // Given: local-development mode with appEnv that is not 'development'.
  // When/Then: each missing or non-development environment value fails closed.
  assert.throws(
    () => parseBffClientIpConfig(
      { clientIpMode: CLIENT_IP_MODE.LOCAL_DEVELOPMENT, trustedIngressCidrs: '' },
      '',
    ),
    (error: unknown) => error instanceof ClientIpConfigError && error.reason === 'local-development-environment',
  )
  assert.throws(
    () => parseBffClientIpConfig(
      { clientIpMode: CLIENT_IP_MODE.LOCAL_DEVELOPMENT, trustedIngressCidrs: '' },
      'staging',
    ),
    (error: unknown) => error instanceof ClientIpConfigError && error.reason === 'local-development-environment',
  )
  assert.throws(
    () => parseBffClientIpConfig(
      { clientIpMode: CLIENT_IP_MODE.LOCAL_DEVELOPMENT, trustedIngressCidrs: '' },
      'production',
    ),
    (error: unknown) => error instanceof ClientIpConfigError && error.reason === 'local-development-environment',
  )
})

test('parseBffClientIpConfig accepts local-development with appEnv=development', () => {
  // Given: the local-development mode with the runtime config shape used by getCanonicalClientIp.
  const config = parseBffClientIpConfig(
    { clientIpMode: CLIENT_IP_MODE.LOCAL_DEVELOPMENT, trustedIngressCidrs: '' },
    'development',
  )

  // When/Then: only explicit development environment unlocks the mode.
  assert.equal(config.mode, CLIENT_IP_MODE.LOCAL_DEVELOPMENT)
  assert.equal(config.trustedCidrs.length, 0)
})

test('getCanonicalClientIp uses the local-development loopback fallback for synthetic empty and missing peers', () => {
  // Given: the explicit development-only mode and the two synthetic SSR peer shapes.
  useRuntimeConfig({
    clientIpMode: CLIENT_IP_MODE.LOCAL_DEVELOPMENT,
    trustedIngressCidrs: '',
    appEnv: 'development',
  })

  // When/Then: both representations are classified as a missing peer and use loopback.
  for (const remoteAddress of ['', undefined]) {
    assert.equal(getCanonicalClientIp(makeRequestEvent(remoteAddress)).value, '127.0.0.1')
  }
})

test('getCanonicalClientIp preserves valid real peers in local development', () => {
  // Given: a real canonical peer in local-development mode.
  useRuntimeConfig({
    clientIpMode: CLIENT_IP_MODE.LOCAL_DEVELOPMENT,
    trustedIngressCidrs: '',
    appEnv: 'development',
  })

  // When/Then: the real peer is returned instead of the synthetic fallback.
  assert.equal(getCanonicalClientIp(makeRequestEvent('192.0.2.7')).value, '192.0.2.7')
})

test('getCanonicalClientIp uses H3 context clientAddress when the Node socket peer is unavailable', () => {
  // Given: Nitro/H3 has retained the direct peer in its supported request context,
  // while the development adapter leaves the legacy Node socket address empty.
  useRuntimeConfig({
    clientIpMode: CLIENT_IP_MODE.TRUSTED_HEADER,
    trustedIngressCidrs: '198.51.100.0/24',
    appEnv: 'production',
  })

  // When: the trusted-header boundary resolves the request peer.
  const clientIp = getCanonicalClientIp(
    makeRequestEvent(undefined, { 'cf-connecting-ip': '192.0.2.7' }, {
      clientAddress: '198.51.100.7',
    }),
  )

  // Then: the H3-provided peer is trusted and the forwarded client IP is normalized.
  assert.equal(clientIp.value, '192.0.2.7')
})

test('development ingress peer bridge requires a valid proof and is ignored outside development', () => {
  // Given: the Nuxt development worker has no socket peer, but the parent
  // listener has supplied its signed ingress peer.
  const environment = process.env as Record<string, string | undefined>
  const previousNodeEnv = environment.NODE_ENV
  const previousSecret = environment.NUXT_SECRET
  environment.NODE_ENV = 'development'
  environment.NUXT_SECRET = 'test-only-server-secret'
  useRuntimeConfig({
    clientIpMode: CLIENT_IP_MODE.TRUSTED_HEADER,
    trustedIngressCidrs: '10.99.0.0/24',
    appEnv: 'production',
  })

  try {
    const peer = '10.99.0.119'
    const headers = {
      [DEV_INGRESS_PEER_HEADER]: peer,
      [DEV_INGRESS_PEER_PROOF_HEADER]: createDevIngressPeerProof(peer),
      'cf-connecting-ip': '192.0.2.7',
    }

    // When: the signed bridge header is present and the worker socket is empty.
    // Then: the existing trusted-CIDR boundary accepts the parent peer.
    assert.equal(getCanonicalClientIp(makeRequestEvent(undefined, headers)).value, '192.0.2.7')

    // A forged bridge header must fail closed rather than become an identity.
    assert.throws(
      () => getCanonicalClientIp(makeRequestEvent(undefined, {
        ...headers,
        [DEV_INGRESS_PEER_PROOF_HEADER]: '0'.repeat(64),
      })),
      (error: unknown) => error instanceof ClientIpBoundaryError && error.reason === 'missing-peer',
    )

    // The development-only bridge must not be honored by production requests.
    environment.NODE_ENV = 'production'
    assert.throws(
      () => getCanonicalClientIp(makeRequestEvent(undefined, headers)),
      (error: unknown) => error instanceof ClientIpBoundaryError && error.reason === 'missing-peer',
    )
  }
  finally {
    if (previousNodeEnv === undefined) delete environment.NODE_ENV
    else environment.NODE_ENV = previousNodeEnv
    if (previousSecret === undefined) delete environment.NUXT_SECRET
    else environment.NUXT_SECRET = previousSecret
  }
})

test('getCanonicalClientIp still rejects malformed, padded, and multi-value real peers', () => {
  // Given: non-empty peer values that cannot identify one usable IP address.
  useRuntimeConfig({
    clientIpMode: CLIENT_IP_MODE.LOCAL_DEVELOPMENT,
    trustedIngressCidrs: '',
    appEnv: 'development',
  })
  const invalidPeers = [
    'not-an-ip',
    ' 192.0.2.7',
    '192.0.2.7 ',
    '192.0.2.7,198.51.100.8',
  ]

  // When/Then: only the empty synthetic representation is fallback-eligible; these remain parser errors.
  for (const peer of invalidPeers) {
    assert.throws(
      () => getCanonicalClientIp(makeRequestEvent(peer)),
      (error: unknown) => error instanceof ClientIpParseError,
      peer,
    )
  }
})

test('getCanonicalClientIp fails closed for an empty peer outside local development', () => {
  // Given: production trusted-header mode with a configured trusted ingress network.
  useRuntimeConfig({
    clientIpMode: CLIENT_IP_MODE.TRUSTED_HEADER,
    trustedIngressCidrs: '10.0.0.0/8',
    appEnv: 'production',
  })

  // When/Then: an empty peer is still a boundary error and never receives loopback fallback.
  assert.throws(
    () => getCanonicalClientIp(makeRequestEvent('', { 'cf-connecting-ip': '198.51.100.77' })),
    (error: unknown) => error instanceof ClientIpBoundaryError && error.reason === 'missing-peer',
  )

  // The local-development mode itself is also invalid outside development,
  // so an empty peer cannot unlock the fallback through an environment mismatch.
  useRuntimeConfig({
    clientIpMode: CLIENT_IP_MODE.LOCAL_DEVELOPMENT,
    trustedIngressCidrs: '',
    appEnv: 'production',
  })
  assert.throws(
    () => getCanonicalClientIp(makeRequestEvent('')),
    (error: unknown) => error instanceof ClientIpConfigError && error.reason === 'local-development-environment',
  )
})

test('validated outer IP crosses Nitro in-process fetch through a sealed request header', () => {
  // Given: a production request that passed the trusted ingress boundary.
  const previousSecret = process.env.NUXT_SECRET
  process.env.NUXT_SECRET = 'test-only-server-secret'
  useRuntimeConfig({
    clientIpMode: CLIENT_IP_MODE.TRUSTED_HEADER,
    trustedIngressCidrs: '198.51.100.0/24',
    appEnv: 'production',
  })

  try {
    const outer = makeRequestEvent('198.51.100.7', { 'cf-connecting-ip': '192.0.2.7' })
    const canonicalClientIp = getCanonicalClientIp(outer)

    // When: the renderer stages that already-validated identity for an
    // in-process BFF event with no real socket peer.
    stageCanonicalClientIpForInternalFetch(outer, canonicalClientIp.value)
    const nested = makeRequestEvent(undefined, {
      [INTERNAL_CANONICAL_CLIENT_IP_HEADER]: outer.node.req.headers[INTERNAL_CANONICAL_CLIENT_IP_HEADER],
      [INTERNAL_CANONICAL_CLIENT_IP_PROOF_HEADER]: outer.node.req.headers[INTERNAL_CANONICAL_CLIENT_IP_PROOF_HEADER],
    })

    // Then: the nested request recovers the same identity, while a forged
    // browser-supplied value still fails closed.
    assert.deepEqual(getCanonicalClientIp(nested), canonicalClientIp)
    assert.throws(() => getCanonicalClientIp(makeRequestEvent(undefined, {
      [INTERNAL_CANONICAL_CLIENT_IP_HEADER]: '192.0.2.7',
      [INTERNAL_CANONICAL_CLIENT_IP_PROOF_HEADER]: 'forged',
    })), ClientIpBoundaryError)
  }
  finally {
    if (previousSecret === undefined) delete process.env.NUXT_SECRET
    else process.env.NUXT_SECRET = previousSecret
  }
})

test('renderer middleware does not promote a forwarded IP after boundary failure', () => {
  // Given: the production middleware source and its fail-closed resolver.
  const source = readWebSource('server/middleware/client-ip-context.ts')

  // When/Then: renderer context can only come from getCanonicalClientIp; the
  // middleware has no direct Cloudflare-header fallback of its own.
  assert.match(source, /getCanonicalClientIp/)
  assert.doesNotMatch(source, /cf-connecting-ip/)
  assert.doesNotMatch(source, /parseCanonicalIp/)
})

test('parseBffClientIpConfig passes trusted-header with valid CIDRs and any appEnv', () => {
  // Given: trusted-header mode with valid CIDRs — works regardless of appEnv.
  const prod = parseBffClientIpConfig(
    { clientIpMode: CLIENT_IP_MODE.TRUSTED_HEADER, trustedIngressCidrs: '10.0.0.0/8' },
    'production',
  )
  const staging = parseBffClientIpConfig(
    { clientIpMode: CLIENT_IP_MODE.TRUSTED_HEADER, trustedIngressCidrs: '10.0.0.0/8' },
    'staging',
  )

  // When/Then: trusted-header does not gate on appEnv; only CIDRs matter.
  assert.equal(prod.mode, CLIENT_IP_MODE.TRUSTED_HEADER)
  assert.equal(staging.mode, CLIENT_IP_MODE.TRUSTED_HEADER)
  assert.equal(prod.trustedCidrs.length, 1)
  assert.equal(staging.trustedCidrs.length, 1)
})

test('isClientIpBoundaryError walks the cause chain to detect wrapped h3 errors', () => {
  // Given: a ClientIpBoundaryError wrapped in an h3-style createError chain.
  const original = new ClientIpBoundaryError('missing-peer')
  const wrapped = new Error('SERVER_ERROR')
  Object.defineProperty(wrapped, 'statusCode', { value: 500 })
  Object.defineProperty(wrapped, 'statusMessage', { value: 'SERVER_ERROR' })
  Object.defineProperty(wrapped, 'cause', { value: original })

  // When/Then: isClientIpBoundaryError reaches through the cause to the original.
  assert.equal(isClientIpBoundaryError(wrapped), true)
  assert.equal(isClientIpBoundaryError(original), true)
  assert.equal(isClientIpBoundaryError(new Error('unrelated')), false)
  assert.equal(isClientIpBoundaryError('not an error'), false)
  assert.equal(isClientIpBoundaryError(null), false)
})
