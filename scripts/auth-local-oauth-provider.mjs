import { createHash, createPublicKey, createSign, generateKeyPairSync, randomBytes } from 'node:crypto'
import { createServer } from 'node:http'

const port = Number(process.env.AUTH_TEST_LOCAL_PROVIDER_PORT || process.argv[2] || 3900)
const bindAddress = process.env.AUTH_TEST_LOCAL_PROVIDER_BIND_ADDRESS || '0.0.0.0'
const browserOrigin = process.env.AUTH_TEST_LOCAL_PROVIDER_BROWSER_ORIGIN || 'http://localhost:' + port
const apiOrigin = process.env.AUTH_TEST_LOCAL_PROVIDER_API_ORIGIN || browserOrigin
const issuer = process.env.AUTH_TEST_LOCAL_PROVIDER_ISSUER || apiOrigin
const clientId = process.env.AUTH_TEST_LOCAL_PROVIDER_CLIENT_ID || 'atlas-auth-local-test-client'
const clientSecret = process.env.AUTH_TEST_LOCAL_PROVIDER_CLIENT_SECRET || 'atlas-auth-local-test-secret'
const userEmail = process.env.AUTH_TEST_LOCAL_OAUTH_EMAIL || 'atlas-oauth-test@example.test'
const userSubject = process.env.AUTH_TEST_LOCAL_OAUTH_SUBJECT || 'atlas-local-oauth-subject'

const { privateKey, publicKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
})
const kid = 'atlas-local-oauth-key'
const publicJwk = {
  ...publicKeyToJwk(publicKey),
  kid,
  alg: 'RS256',
  use: 'sig',
}
const authorizationCodes = new Map()
const accessTokens = new Map()

function publicKeyToJwk(pem) {
  const key = createPublicKey(pem)
  return key.export({ format: 'jwk' })
}

function base64Url(value) {
  return Buffer.from(value).toString('base64url')
}

function jsonResponse(response, status, payload) {
  const body = JSON.stringify(payload)
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(body),
  })
  response.end(body)
}

function signIdToken(accessToken, nonce) {
  const now = Math.floor(Date.now() / 1000)
  const header = base64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid }))
  const payload = base64Url(JSON.stringify({
    iss: issuer,
    sub: userSubject,
    aud: clientId,
    azp: clientId,
    nonce,
    iat: now,
    exp: now + 300,
    at_hash: createHash('sha256').update(accessToken).digest().subarray(0, 16).toString('base64url'),
    email: userEmail,
    email_verified: true,
  }))
  const signer = createSign('RSA-SHA256')
  signer.update(header + '.' + payload)
  signer.end()
  return header + '.' + payload + '.' + signer.sign(privateKey, 'base64url')
}

function readRequestBody(request) {
  return new Promise((resolveBody, reject) => {
    const chunks = []
    request.on('data', chunk => chunks.push(chunk))
    request.on('end', () => resolveBody(Buffer.concat(chunks).toString('utf8')))
    request.on('error', reject)
  })
}

const server = createServer(async (request, response) => {
  const url = new URL(request.url || '/', browserOrigin)

  if (request.method === 'GET' && url.pathname === '/health') {
    jsonResponse(response, 200, { status: 'ok', provider: 'local' })
    return
  }

  if (request.method === 'GET' && url.pathname === '/.well-known/openid-configuration') {
    jsonResponse(response, 200, {
      issuer,
      authorization_endpoint: browserOrigin + '/oauth/authorize',
      token_endpoint: apiOrigin + '/oauth/token',
      userinfo_endpoint: apiOrigin + '/userinfo',
      jwks_uri: apiOrigin + '/oauth/jwks',
      response_types_supported: ['code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      scopes_supported: ['openid', 'email', 'profile'],
      token_endpoint_auth_methods_supported: ['client_secret_post'],
    })
    return
  }

  if (request.method === 'GET' && url.pathname === '/oauth/jwks') {
    jsonResponse(response, 200, { keys: [publicJwk] })
    return
  }

  if (request.method === 'GET' && url.pathname === '/oauth/authorize') {
    if (url.searchParams.get('client_id') !== clientId
      || url.searchParams.get('response_type') !== 'code'
      || url.searchParams.get('code_challenge_method') !== 'S256') {
      jsonResponse(response, 400, { error: 'invalid_request' })
      return
    }

    const redirectUri = url.searchParams.get('redirect_uri')
    const state = url.searchParams.get('state')
    const nonce = url.searchParams.get('nonce')
    const codeChallenge = url.searchParams.get('code_challenge')
    if (!redirectUri || !state || !nonce || !codeChallenge) {
      jsonResponse(response, 400, { error: 'invalid_request' })
      return
    }

    const isSensitiveConfirmation = redirectUri.includes('/api/bff/auth/2fa/sensitive/google/callback')
    if (isSensitiveConfirmation
      && (url.searchParams.get('prompt') !== 'select_account' || url.searchParams.has('login_hint'))) {
      jsonResponse(response, 400, { error: 'invalid_request' })
      return
    }

    const code = randomBytes(24).toString('base64url')
    authorizationCodes.set(code, {
      redirectUri,
      nonce,
      codeChallenge,
      clientId,
      createdAt: Date.now(),
    })
    const callback = new URL(redirectUri)
    callback.searchParams.set('code', code)
    callback.searchParams.set('state', state)
    response.writeHead(302, {
      location: callback.toString(),
      'cache-control': 'no-store',
    })
    response.end()
    return
  }

  if (request.method === 'POST' && url.pathname === '/oauth/token') {
    const rawBody = await readRequestBody(request)
    const form = new URLSearchParams(rawBody)
    const code = form.get('code')
    const verifier = form.get('code_verifier')
    const basicCredentials = request.headers.authorization?.startsWith('Basic ')
      ? Buffer.from(request.headers.authorization.slice(6), 'base64').toString('utf8').split(':')
      : []
    const submittedClientId = form.get('client_id') || basicCredentials[0]
    const submittedClientSecret = form.get('client_secret') || basicCredentials[1]
    const redirectUri = form.get('redirect_uri')
    const record = code ? authorizationCodes.get(code) : undefined

    if (!record || record.createdAt < Date.now() - 300000
      || submittedClientId !== clientId
      || submittedClientSecret !== clientSecret
      || redirectUri !== record.redirectUri
      || !verifier) {
      jsonResponse(response, 400, { error: 'invalid_grant' })
      return
    }

    const expectedChallenge = createHash('sha256').update(verifier).digest().toString('base64url')
    if (expectedChallenge !== record.codeChallenge) {
      jsonResponse(response, 400, { error: 'invalid_grant' })
      return
    }

    authorizationCodes.delete(code)
    const accessToken = randomBytes(32).toString('base64url')
    accessTokens.set(accessToken, { createdAt: Date.now() })
    jsonResponse(response, 200, {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: 300,
      id_token: signIdToken(accessToken, record.nonce),
    })
    return
  }

  if (request.method === 'GET' && url.pathname === '/userinfo') {
    const authorization = request.headers.authorization || ''
    const accessToken = authorization.startsWith('Bearer ') ? authorization.slice(7) : ''
    const tokenRecord = accessTokens.get(accessToken)
    if (!tokenRecord || tokenRecord.createdAt < Date.now() - 300000) {
      jsonResponse(response, 401, { error: 'invalid_token' })
      return
    }
    jsonResponse(response, 200, {
      sub: userSubject,
      email: userEmail,
      verified_email: true,
      name: 'Atlas Local OAuth',
      given_name: 'Atlas',
      family_name: 'Local OAuth',
    })
    return
  }

  jsonResponse(response, 404, { error: 'not_found' })
})

server.on('error', error => {
  console.error('local OAuth provider failed to start:', error.message)
  process.exitCode = 1
})

server.listen(port, bindAddress, () => {
  console.log('local OAuth provider ready on ' + bindAddress + ':' + port)
})

function shutdown() {
  server.close(() => process.exit(0))
}
process.on('SIGINT', shutdown)
process.on('SIGTERM', shutdown)
