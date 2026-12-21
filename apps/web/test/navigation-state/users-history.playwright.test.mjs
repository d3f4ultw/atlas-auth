import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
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

test('H16 preserves applied search and pagination through browser Back and Forward', { timeout: 90_000 }, async () => {
  const context = await browser.newContext({ viewport: { width: 1440, height: 960 } })
  await fixture.addAuthenticatedCookie(context)
  const page = await context.newPage()
  const pageErrors = []
  const hydrationErrors = []
  const clientErrors = []
  page.on('pageerror', error => pageErrors.push(error.message))
  page.on('console', message => {
    if (message.type() === 'error') clientErrors.push(message.text())
    if (message.type() === 'error' && /hydration|hydrated|server rendered/i.test(message.text())) {
      hydrationErrors.push(message.text())
    }
  })

  try {
    const response = await page.goto(`${fixture.origin}/admin/users`, { waitUntil: 'domcontentloaded' })
    assert.equal(response?.status(), 200)
    await page.getByTestId('admin-users-table').waitFor()
    await page.locator('body[data-admin-theme]').waitFor({ state: 'attached' })
    await page.waitForFunction(() => {
      const button = document.querySelector('.nav-sidebar .nav-footer-button')
      return button instanceof HTMLButtonElement && !button.disabled
    })
    await page.evaluate(() => new Promise(resolveFrames => requestAnimationFrame(() => requestAnimationFrame(resolveFrames))))

    const search = page.getByTestId('admin-users-search')
    await search.fill('h16-account-')
    await page.getByRole('button', { name: 'Search', exact: true }).click()
    await page.waitForFunction(() => new URL(location.href).searchParams.get('search') === 'h16-account-', null, { timeout: 10_000 })
    await page.getByTestId('admin-users-table').waitFor()
    assert.equal(await search.inputValue(), 'h16-account-')
    assert.match(await page.getByTestId('admin-users-pagination').innerText(), /1\s*(?:–|-|to)\s*20/)

    await page.getByTestId('admin-users-next').click()
    await page.waitForURL(url => url.searchParams.get('search') === 'h16-account-' && url.searchParams.get('offset') === '20')
    await page.getByTestId('admin-users-table').waitFor()
    assert.match(await page.getByTestId('admin-users-pagination').innerText(), /21\s*(?:–|-|to)\s*25/)
    const currentRows = await page.getByTestId('admin-users-table').locator('tbody tr').count()
    assert.equal(currentRows, 5)

    await page.getByRole('link', { name: 'h16-account-21@example.test' }).click()
    await page.waitForURL(url => url.pathname.startsWith('/admin/users/')
      && url.searchParams.get('search') === 'h16-account-' && url.searchParams.get('offset') === '20')
    assert.equal(await page.getByTestId('admin-user-detail-email').innerText(), 'h16-account-21@example.test')
    await page.goBack()
    await page.waitForURL(url => url.pathname === '/admin/users'
      && url.searchParams.get('search') === 'h16-account-' && url.searchParams.get('offset') === '20')
    await expect(page.getByTestId('admin-users-search')).toHaveValue('h16-account-')
    await expect(page.getByTestId('admin-users-table').locator('tbody tr')).toHaveCount(5)
    await expect(page.getByTestId('admin-users-pagination')).toHaveText(/21\s*(?:–|-|to)\s*25/)

    await page.goForward()
    await page.waitForURL(url => url.pathname.startsWith('/admin/users/')
      && url.searchParams.get('search') === 'h16-account-' && url.searchParams.get('offset') === '20')
    await expect(page.getByTestId('admin-user-detail-email')).toHaveText('h16-account-21@example.test')
    await page.goBack()
    await page.waitForURL(url => url.pathname === '/admin/users'
      && url.searchParams.get('search') === 'h16-account-' && url.searchParams.get('offset') === '20')
    assert.deepEqual(pageErrors, [])
    assert.deepEqual(hydrationErrors, [])
    assert.deepEqual(clientErrors, [])
  } finally {
    await context.close()
  }
})
