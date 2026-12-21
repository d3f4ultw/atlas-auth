import assert from 'node:assert/strict'
import { test } from 'node:test'
import { extractFunctionBody, readWebSource, transpileTs } from '../logout-session-sync/helpers'

const source = readWebSource('server/utils/web-db.ts')
const implementation = transpileTs(extractFunctionBody(source, 'async function ensurePreferences('))

function loadEnsurePreferences(query: (sql: string, params?: unknown[]) => Promise<{ rows: unknown[] }>) {
  const factory = new Function('query', 'createError', 'BffErrorCode', `${implementation}\nreturn ensurePreferences`)
  return factory(
    query,
    (error: { statusCode: number, statusMessage: string }) => Object.assign(new Error(error.statusMessage), error),
    { WEB_DB_ERROR: 'WEB_DB_ERROR' },
  ) as (authUserId: string) => Promise<unknown>
}

const userId = '8e512784-bdca-4aec-8e58-12f5840cc607'

test('ensurePreferences returns a newly inserted row without a follow-up read', async () => {
  const calls: Array<{ sql: string; params?: unknown[] }> = []
  const row = { auth_user_id: userId, theme: 'system', timezone: 'auto' }
  const ensure = loadEnsurePreferences(async (sql, params) => {
    calls.push({ sql, params })
    return { rows: [row] }
  })

  assert.equal(await ensure(userId), row)
  assert.equal(calls.length, 1)
  assert.match(calls[0]!.sql, /ON CONFLICT \(auth_user_id\) DO NOTHING\s+RETURNING \*/)
  assert.deepEqual(calls[0]!.params, [userId, 'system', 'auto'])
})

test('ensurePreferences reads the committed winner after a concurrent insert conflict', async () => {
  const calls: string[] = []
  const winner = { auth_user_id: userId, theme: 'dark', locale: 'es', timezone: 'America/Mexico_City' }
  const ensure = loadEnsurePreferences(async (sql) => {
    calls.push(sql)
    return calls.length === 1 ? { rows: [] } : { rows: [winner] }
  })

  assert.equal(await ensure(userId), winner)
  assert.equal(calls.length, 2)
  assert.match(calls[1]!, /^\s*SELECT \* FROM user_preferences WHERE auth_user_id = \$1\s*$/)
})

test('ensurePreferences fails closed if the conflict winner cannot be read', async () => {
  let calls = 0
  const ensure = loadEnsurePreferences(async () => {
    calls++
    return { rows: [] }
  })

  await assert.rejects(ensure(userId), { statusCode: 503, message: 'WEB_DB_ERROR' })
  assert.equal(calls, 2)
})
