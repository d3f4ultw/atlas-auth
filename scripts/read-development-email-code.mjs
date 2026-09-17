import { hashRecipient, runCommand } from './auth-profile-common.mjs'

function fail(message, code = 1) {
  process.stderr.write(message + '\n')
  process.exit(code)
}

function readArgument(name) {
  const index = process.argv.indexOf(name)
  return index >= 0 ? process.argv[index + 1] : undefined
}

const recipient = readArgument('--recipient')
const template = readArgument('--template')
const sinceSeconds = Number(readArgument('--since-seconds') || process.env.AUTH_TEST_LOCAL_LOG_WINDOW_SECONDS || 180)
const container = readArgument('--container')
  || process.env.AUTH_TEST_LOCAL_API_CONTAINER
  || 'atlas-auth-development-api-1'

if (process.env.AUTH_TEST_PROFILE === 'production-provider'
  || process.env.AUTH_TEST_PROFILE === 'production-smoke') {
  fail('development email log access is disabled for production profiles')
}
if (process.env.AUTH_TEST_LOCAL_EMAIL_PROVIDER
  && process.env.AUTH_TEST_LOCAL_EMAIL_PROVIDER !== 'log') {
  fail('local email-code helper requires EMAIL_PROVIDER=log')
}
if (!recipient || !template) {
  fail('usage: read-development-email-code.mjs --recipient <local address> --template <template kind>')
}
if (!Number.isInteger(sinceSeconds) || sinceSeconds < 1 || sinceSeconds > 3600) {
  fail('local email log window must be between 1 and 3600 seconds')
}

const result = await runCommand('podman', [
  'logs',
  '--timestamps',
  '--since=' + sinceSeconds + 's',
  container,
], { timeoutMs: 15000 })

if (result.code !== 0) {
  fail('API logs are unavailable for the local email-code helper')
}

const expectedRecipientHash = hashRecipient(recipient)
const matches = []
for (const line of result.stdout.split(/\r?\n/)) {
  // tracing_subscriber decorates structured fields with ANSI styles even
  // when the output is captured from `podman logs`; normalize those escape
  // sequences before parsing the allowlisted fields.
  const normalizedLine = stripAnsi(line)
  const templateValue = fieldValue(normalizedLine, 'template_kind')
  const recipientHash = fieldValue(normalizedLine, 'recipient_hash')
  const sensitiveCode = fieldValue(normalizedLine, 'sensitive_code')
  if (templateValue !== template || recipientHash !== expectedRecipientHash || !sensitiveCode) continue
  if (!isValidCode(template, sensitiveCode)) continue
  matches.push(sensitiveCode)
}

if (matches.length === 0) {
  fail('no fresh matching local email event was found')
}
if (matches.length !== 1) {
  fail('local email event is ambiguous; expected exactly one fresh matching event')
}

process.stdout.write(matches[0])

function stripAnsi(value) {
  return value.replace(/\u001B\[[0-?]*[ -/]*[@-~]/g, '')
}

function fieldValue(line, key) {
  const expression = new RegExp('(?:^|\\s)' + key + '=(?:"([^"]*)"|([^\\s]+))')
  const match = line.match(expression)
  return match?.[1] ?? match?.[2]
}

function isValidCode(templateKind, code) {
  if (templateKind === 'password_reset') return /^\d{8}$/.test(code)
  if (templateKind === 'email_verification') return /^[A-Za-z0-9]{8}$/.test(code)
  return /^[A-Za-z0-9]{6,128}$/.test(code)
}
