import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'

const ICO_SIGNATURE = Buffer.from([0x00, 0x00, 0x01, 0x00])

test('contains a non-empty public ICO asset with a valid signature', async () => {
  const favicon = await readFile(new URL('../../public/favicon.ico', import.meta.url))

  assert.ok(favicon.length > 0)
  assert.deepEqual(favicon.subarray(0, ICO_SIGNATURE.length), ICO_SIGNATURE)
})

test('defines one global static favicon link in Nuxt configuration', async () => {
  const source = await readFile(new URL('../../nuxt.config.ts', import.meta.url), 'utf8')

  assert.match(source, /app:\s*\{[\s\S]*?head:\s*\{[\s\S]*?link:\s*\[[\s\S]*?rel:\s*['"]icon['"][\s\S]*?href:\s*['"]\/favicon\.ico['"] /)
  assert.equal((source.match(/href:\s*['"]\/favicon\.ico['"]/g) ?? []).length, 1)
})
