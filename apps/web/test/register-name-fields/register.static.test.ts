import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readWebSource } from '../logout-session-sync/helpers'

const source = readWebSource('pages/register.vue')

test('register presents required first and last name fields without the legacy combined name', () => {
  assert.match(source, /const firstName = ref\(''\)/)
  assert.match(source, /const lastName = ref\(''\)/)
  assert.match(source, /id="register-first-name"[\s\S]*?name="firstName"[\s\S]*?autocomplete="given-name"[\s\S]*?required/)
  assert.match(source, /id="register-last-name"[\s\S]*?name="lastName"[\s\S]*?autocomplete="family-name"[\s\S]*?required/)
  assert.doesNotMatch(source, /register-name|v-model="name"|name\.value/)
  assert.match(source, /firstName\.value,\n\s+lastName\.value,\n\s+email\.value/)
})

test('register keeps the name fields in an equal responsive row without changing email/password width', () => {
  assert.match(source, /<div class="grid grid-cols-1 gap-5 sm:grid-cols-2">/)

  const nameRowStart = source.indexOf('<div class="grid grid-cols-1 gap-5 sm:grid-cols-2">')
  const firstNameStart = source.indexOf('id="register-first-name"')
  const lastNameStart = source.indexOf('id="register-last-name"')
  const emailStart = source.indexOf('id="register-email"')
  const passwordStart = source.indexOf('id="register-password"')
  assert.ok(nameRowStart >= 0)
  assert.ok(nameRowStart < firstNameStart)
  assert.ok(firstNameStart < lastNameStart)
  assert.ok(lastNameStart < emailStart)
  assert.ok(emailStart < passwordStart)
})
