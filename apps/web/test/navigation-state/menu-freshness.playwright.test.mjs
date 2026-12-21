import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium } from '@playwright/test'
import { startNavigationFixture } from './fixture.mjs'

let fixture
let browser

before(async () => {
  fixture = await startNavigationFixture()
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
})

after(async () => {
  await browser?.close()
  await fixture?.close()
})

test('administrative menu reflects an in-place role change after browser focus', async () => {
  const context = await browser.newContext({ viewport: { width: 1440, height: 960 } })
  try {
    await fixture.addAuthenticatedCookie(context)
    const sessionResponse = await context.request.get(new URL('/api/auth/session', fixture.origin).href)
    const session = await sessionResponse.json()
    assert.equal(sessionResponse.status(), 200, 'the Auth.js session endpoint should accept the test cookie')
    assert.ok(Boolean(session?.user), 'the Auth.js session should contain an authenticated user')
    const authMeResponse = await context.request.get(new URL('/api/bff/auth/me', fixture.origin).href)
    const adminContextResponse = await context.request.get(new URL('/api/bff/admin/context', fixture.origin).href)
    assert.equal(authMeResponse.status(), 200, 'the authenticated user BFF should resolve the test identity')
    assert.equal(adminContextResponse.status(), 200, 'the administrative context BFF should resolve the fixture role')
    const page = await context.newPage()
    page.setDefaultTimeout(12_000)
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    const navigation = await page.goto(new URL('/dashboard', fixture.origin).href)
    assert.equal(navigation?.status(), 200, 'the ordinary authenticated page should load')

    const usersLink = page.getByRole('link', { name: 'Users' })
    const auditLink = page.getByRole('link', { name: 'Audit log' })
    await usersLink.waitFor({ state: 'visible' })
    await auditLink.waitFor({ state: 'visible' })
    const contextReadCount = fixture.contextReads

    fixture.setSupportRole()
    const responsePromise = page.waitForResponse(response =>
      response.url().includes('/api/bff/admin/context') && response.status() === 200)
    await page.evaluate(() => window.dispatchEvent(new Event('focus')))
    await responsePromise
    await auditLink.waitFor({ state: 'detached' })
    await usersLink.waitFor({ state: 'visible' })

    assert.ok(fixture.contextReads > contextReadCount, 'focus should fetch a fresh administrative context')
    assert.deepEqual(errors, [], 'the browser should not throw while refreshing navigation')
  } finally {
    await context.close()
  }
})
