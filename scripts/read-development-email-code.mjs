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
const sinceSeconds = Number(readArgument('--since-seconds') || 180)
const profile = process.env.AUTH_TEST_PROFILE
const emailProvider = process.env.AUTH_TEST_LOCAL_EMAIL_PROVIDER
const localMailboxUrl = process.env.AUTH_TEST_LOCAL_MAILBOX_URL
const mailboxToken = process.env.AUTH_TEST_LOCAL_MAILBOX_TOKEN

if (profile !== 'local-essential') {
  fail('email-code access is restricted to the explicit local-essential browser profile')
}
if (emailProvider !== 'smtp' || !localMailboxUrl || !mailboxToken || mailboxToken.length < 32) {
  fail('the isolated authenticated SMTP mailbox is required')
}
if (!recipient || !template) {
  fail('usage: read-development-email-code.mjs --recipient <synthetic address> --template <template kind>')
}
if (recipient.length > 160
  || !/^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,126}@example\.test$/i.test(recipient)) {
  fail('local email-code access requires a synthetic @example.test recipient')
}
if (!['email_verification', 'password_reset'].includes(template)) {
  fail('the local mailbox does not support the requested template')
}
if (!Number.isInteger(sinceSeconds) || sinceSeconds < 1 || sinceSeconds > 3600) {
  fail('local mailbox freshness window must be between 1 and 3600 seconds')
}

let parsedMailboxUrl
try {
  parsedMailboxUrl = new URL(localMailboxUrl)
} catch {
  fail('local mailbox URL must be valid')
}
if (parsedMailboxUrl.protocol !== 'http:'
  || parsedMailboxUrl.hostname !== '127.0.0.1'
  || parsedMailboxUrl.port !== '3925'
  || parsedMailboxUrl.pathname !== '/code'
  || parsedMailboxUrl.username
  || parsedMailboxUrl.password
  || parsedMailboxUrl.search
  || parsedMailboxUrl.hash) {
  fail('local mailbox must use the task-owned authenticated loopback endpoint')
}

let response
try {
  response = await fetch(parsedMailboxUrl, {
    method: 'POST',
    headers: {
      accept: 'application/json',
      authorization: `Bearer ${mailboxToken}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ recipient, template, sinceSeconds }),
    redirect: 'error',
    signal: AbortSignal.timeout(12_000),
  })
} catch {
  fail('local mailbox is unavailable')
}
if (!response.ok) fail('local mailbox request failed')
if (!response.headers.get('content-type')?.toLowerCase().startsWith('application/json')) {
  fail('local mailbox returned an invalid response type')
}
const declaredLength = response.headers.get('content-length')
if (declaredLength !== null
  && (!/^\d+$/.test(declaredLength) || Number(declaredLength) < 1 || Number(declaredLength) > 1024)) {
  fail('local mailbox returned an invalid response size')
}

let payload
try {
  const reader = response.body?.getReader()
  if (!reader) throw new Error('missing response body')
  const chunks = []
  let totalBytes = 0
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    totalBytes += value.byteLength
    if (totalBytes > 1024) {
      await reader.cancel()
      throw new Error('response body exceeds the local limit')
    }
    chunks.push(value)
  }
  const bytes = new Uint8Array(totalBytes)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.byteLength
  }
  payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
} catch {
  fail('local mailbox returned an invalid response')
}
const code = payload && typeof payload.code === 'string' ? payload.code : ''
const responseRecipient = payload && typeof payload.recipient === 'string'
  ? payload.recipient.trim().toLowerCase()
  : ''
const responseTemplate = payload && typeof payload.template === 'string' ? payload.template : ''
const matchCount = payload && Number.isInteger(payload.matchCount) ? payload.matchCount : 0
const createdAtText = payload && typeof payload.createdAt === 'string' ? payload.createdAt : ''
const createdAtIsRfc3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(createdAtText)
const createdAt = createdAtIsRfc3339 ? Date.parse(createdAtText) : NaN
const now = Date.now()
if (responseRecipient !== recipient.trim().toLowerCase()
  || responseTemplate !== template
  || matchCount !== 1
  || !Number.isFinite(createdAt)
  || createdAt < now - sinceSeconds * 1000
  || createdAt > now + 5000
  || !isValidCode(template, code)) {
  fail('local mailbox response did not match the requested fresh unique event')
}

process.stdout.write(code)

function isValidCode(templateKind, value) {
  if (templateKind === 'password_reset') return /^\d{8}$/.test(value)
  if (templateKind === 'email_verification') return /^[A-Za-z0-9]{8}$/.test(value)
  return false
}
