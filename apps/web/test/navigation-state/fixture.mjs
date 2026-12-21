import { randomBytes } from 'node:crypto'
import { mkdtemp, rm, writeFile, chmod } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'
import { spawn } from 'node:child_process'
import { setTimeout as delay } from 'node:timers/promises'
import nextAuthJwt from 'next-auth/jwt'

const { encode } = nextAuthJwt
const actorId = '11111111-1111-4111-8111-111111111111'
const capabilities = ['access_administrative_panel', 'list_users', 'view_administrative_audit']

function adminContext() {
  return {
    actor_user_id: actorId,
    assigned_role: 'admin',
    effective_role: 'admin',
    account_eligible: true,
    session_assurance: 'local_password_totp_current_epoch',
    capabilities,
    available_operations: [],
  }
}

function supportContext() {
  return {
    actor_user_id: actorId,
    assigned_role: 'support',
    effective_role: 'support',
    account_eligible: true,
    session_assurance: 'local_password_totp_current_epoch',
    capabilities: ['access_administrative_panel', 'list_users'],
    available_operations: [],
  }
}

async function waitForServer(url, child) {
  for (let attempt = 0; attempt < 100; attempt++) {
    if (child.exitCode !== null) throw new Error('Nuxt production server exited before becoming ready')
    try {
      await fetch(url)
      return
    } catch {
      await delay(100)
    }
  }
  throw new Error('Nuxt production server did not become ready')
}

export async function startNavigationFixture() {
  let currentContext = adminContext()
  let contextReads = 0
  const users = Array.from({ length: 30 }, (_, index) => ({
    user_id: `22222222-2222-4222-8222-${String(index + 1).padStart(12, '0')}`,
    email: `${index < 25 ? 'h16-account' : 'navigation-account'}-${String(index + 1).padStart(2, '0')}@example.test`,
    assigned_role: 'user',
    status: 'active',
    email_verified: true,
  }))
  const upstream = createServer((request, response) => {
    const url = new URL(request.url, 'http://127.0.0.1')
    const path = url.pathname
    if (path === '/admin/context') {
      contextReads++
      response.writeHead(200, { 'content-type': 'application/json' })
      response.end(JSON.stringify({ status: 'ok', data: currentContext }))
      return
    }
    if (path === '/auth/me') {
      response.writeHead(200, { 'content-type': 'application/json' })
      response.end(JSON.stringify({
        status: 'ok',
        data: { id: actorId, email: 'navigation-fixture@example.test', has_password: true },
      }))
      return
    }
    if (path === '/admin/users') {
      const search = url.searchParams.get('search')?.toLowerCase() ?? ''
      const matches = users.filter(user => user.email.toLowerCase().includes(search))
      const limit = Number(url.searchParams.get('limit') ?? 20)
      const offset = Number(url.searchParams.get('offset') ?? 0)
      response.writeHead(200, { 'content-type': 'application/json' })
      response.end(JSON.stringify({
        status: 'ok',
        data: { items: matches.slice(offset, offset + limit), total: matches.length, limit, offset },
      }))
      return
    }
    const userMatch = path.match(/^\/admin\/users\/([0-9a-f-]+)$/)
    if (userMatch) {
      const user = users.find(item => item.user_id === userMatch[1])
      response.writeHead(user ? 200 : 404, { 'content-type': 'application/json' })
      response.end(user
        ? JSON.stringify({ status: 'ok', data: { ...user, available_actions: [] } })
        : JSON.stringify({ status: 'error', error: { code: 'ADMIN_TARGET_NOT_FOUND' } }))
      return
    }
    response.writeHead(404)
    response.end()
  })
  upstream.listen(0, '127.0.0.1')
  await new Promise(resolveListening => upstream.once('listening', resolveListening))
  const upstreamPort = upstream.address().port
  const runtimeDirectory = await mkdtemp(resolve(tmpdir(), 'aa-navigation-state-'))
  const secretPath = resolve(runtimeDirectory, 'secret')
  const secret = randomBytes(32).toString('hex')
  await writeFile(secretPath, secret, { mode: 0o600 })
  await chmod(runtimeDirectory, 0o700)
  const originServer = createServer()
  originServer.listen(0, '127.0.0.1')
  await new Promise(resolveListening => originServer.once('listening', resolveListening))
  const appPort = originServer.address().port
  await new Promise(resolveListening => originServer.close(resolveListening))
  const origin = `http://127.0.0.1:${appPort}`
  const child = spawn(process.execPath, [resolve(process.cwd(), '.output/server/index.mjs')], {
    cwd: process.cwd(),
    env: {
      PATH: process.env.PATH,
      NODE_ENV: 'production',
      NITRO_HOST: '127.0.0.1',
      NITRO_PORT: String(appPort),
      NUXT_AUTH_SERVER_BASE_URL: `http://127.0.0.1:${upstreamPort}`,
      AUTH_ORIGIN: `${origin}/api/auth`,
      NUXT_PUBLIC_WEB_URL: origin,
      NUXT_APP_ENV: 'development',
      NUXT_CLIENT_IP_MODE: 'local-development',
      NUXT_SECRET_FILE: secretPath,
      NUXT_SENSITIVE_REAUTH_COOKIE_NAME: 'aa-navigation.sensitive-reauth',
      NUXT_AUTH_CHALLENGE_COOKIE_NAME: 'aa-navigation.challenge-token',
    },
    stdio: 'ignore',
  })
  try {
    await waitForServer(origin, child)
  } catch (error) {
    child.kill('SIGTERM')
    upstream.close()
    await rm(runtimeDirectory, { recursive: true, force: true })
    throw error
  }

  return {
    origin,
    get contextReads() { return contextReads },
    setSupportRole() { currentContext = supportContext() },
    users: users.map(user => ({ ...user })),
    async addAuthenticatedCookie(context) {
      const value = await encode({
        secret,
        token: {
          user: { id: actorId, email: 'navigation-fixture@example.test' },
          tokens: { accessToken: 'synthetic-access-token', refreshToken: 'synthetic-refresh-token' },
        },
        maxAge: 3600,
      })
      await context.addCookies([{
        name: 'next-auth.session-token',
        value,
        url: origin,
        httpOnly: true,
        sameSite: 'Lax',
      }])
    },
    async close() {
      child.kill('SIGTERM')
      upstream.close()
      await rm(runtimeDirectory, { recursive: true, force: true })
    },
  }
}
