import assert from 'node:assert/strict'
import { test } from 'node:test'
import { normalizeAdminSearch } from '../../utils/admin-search'
import { synchronizeRequestCookies } from '../../utils/admin-cookie-propagation'
import type { H3Event } from 'h3'

test('admin search trimming matches Rust whitespace and preserves U+FEFF', () => {
  assert.equal(normalizeAdminSearch('\u00a0\taccount\u3000'), 'account')
  assert.equal(normalizeAdminSearch('\uFEFF'), '\uFEFF')
  assert.equal(normalizeAdminSearch('left\u00a0middle\u3000right'), 'left\u00a0middle\u3000right')
  assert.equal([...normalizeAdminSearch('\uFEFF' + 'a'.repeat(254))].length, 255)
})

test('admin search normalization handles long interior whitespace without altering it', () => {
  const value = 'a' + ' '.repeat(8000) + 'b'
  assert.equal(normalizeAdminSearch(value), value)
})

test('rotated SSR cookies update both Node request headers and Nuxt request headers', () => {
  const nodeHeaders: Record<string, string> = { cookie: 'session=old; theme=dark' }
  const headers = new Headers(nodeHeaders)
  const event = {
    node: { req: { headers: nodeHeaders } },
    headers,
  } as unknown as H3Event

  synchronizeRequestCookies(event, 'session=new; theme=dark')

  assert.equal(nodeHeaders.cookie, 'session=new; theme=dark')
  assert.equal(headers.get('cookie'), 'session=new; theme=dark')

  synchronizeRequestCookies(event, '')

  assert.equal(nodeHeaders.cookie, '')
  assert.equal(headers.has('cookie'), false)
})
