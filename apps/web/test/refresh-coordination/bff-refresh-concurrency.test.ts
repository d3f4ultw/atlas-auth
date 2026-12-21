import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

const WEB_ROOT = resolve(import.meta.dirname, '..', '..')

function readWebSource(relativePath: string): string {
  return readFileSync(resolve(WEB_ROOT, relativePath), 'utf8')
}

test('withTokenRefresh uses the shared coordinator and keeps per-request session/retry ownership', () => {
  const source = readWebSource('server/utils/withTokenRefresh.ts')

  assert.match(source, /import\s*\{\s*coordinateRefresh\s*\}\s*from\s*'\.\/refresh-coordinator'/)
  assert.match(source, /const tokens = await refreshSessionAndFinalize\(event, session\)/)
  assert.match(source, /await finalizeBffSession\(/)
  assert.match(source, /return operation\(tokens\.accessToken\)/)
  assert.doesNotMatch(source, /callAuthServer\(event, '\/auth\/refresh'/)
  assert.match(source, /callAuthServer\(event, '\/auth\/me'/)
})

test('explicit auth refresh uses the same coordinator and emits its own BFF session', () => {
  const source = readWebSource('server/api/bff/auth/refresh.post.ts')

  assert.match(source, /import\s*\{\s*refreshSessionAndFinalize\s*\}\s*from\s*'~\/server\/utils\/withTokenRefresh'/)
  assert.match(source, /await refreshSessionAndFinalize\(event, session\)/)
  assert.doesNotMatch(source, /callAuthServer\(event, '\/auth\/refresh'/)
})

test('both integration paths retain session-loss mapping without moving cookie ownership into the coordinator', () => {
  const withRefresh = readWebSource('server/utils/withTokenRefresh.ts')
  const explicitRefresh = readWebSource('server/api/bff/auth/refresh.post.ts')

  assert.match(withRefresh, /clearBffSession\(event\)/)
  assert.match(explicitRefresh, /clearBffSession\(event\)/)
  assert.doesNotMatch(withRefresh, /H3Event.*RefreshEntry|RefreshEntry.*H3Event/)
  assert.doesNotMatch(explicitRefresh, /RefreshEntry/)
})
