type MailboxMessage = {
  recipient?: unknown
  template?: unknown
  receivedAt?: unknown
  code?: unknown
  body?: unknown
  text?: unknown
  html?: unknown
}

function isRecent(value: unknown, sinceMs: number): boolean {
  if (typeof value !== 'string' && typeof value !== 'number') return false
  const timestamp = typeof value === 'number' ? value : Date.parse(value)
  return Number.isFinite(timestamp) && timestamp >= sinceMs
}

function codeFromMessage(message: MailboxMessage, template: string): string | undefined {
  if (typeof message.code === 'string') return message.code
  const text = [message.body, message.text, message.html]
    .filter(value => typeof value === 'string')
    .join('\n')
  if (template === 'password_reset') return text.match(/\b\d{8}\b/)?.[0]
  return text.match(/\b[A-Za-z0-9]{8}\b/)?.[0]
}

/**
 * Dedicated synthetic-mailbox contract for production-provider acceptance.
 * The mailbox service must expose GET ?recipient=&template=&since= and return
 * { messages: [{ recipient, template, receivedAt, code|body }] }. It is
 * intentionally provider-agnostic and never writes message content to logs.
 */
export class SyntheticMailboxAdapter {
  readonly endpoint: string
  private readonly token: string

  constructor(endpoint = process.env.AUTH_TEST_MAILBOX_API_URL, token = process.env.AUTH_TEST_MAILBOX_TOKEN) {
    if (!endpoint || !token) {
      throw new Error('synthetic mailbox adapter requires AUTH_TEST_MAILBOX_API_URL and AUTH_TEST_MAILBOX_TOKEN')
    }
    this.endpoint = endpoint
    this.token = token
  }

  async waitForCode(
    recipient: string,
    template: 'email_verification' | 'password_reset',
    sinceMs = Date.now() - 180_000,
  ): Promise<string> {
    const deadline = Date.now() + 120_000
    let lastError = 'no matching message'
    while (Date.now() < deadline) {
      try {
        const url = new URL(this.endpoint)
        url.searchParams.set('recipient', recipient)
        url.searchParams.set('template', template)
        url.searchParams.set('since', new Date(sinceMs).toISOString())
        const response = await fetch(url, {
          headers: { Accept: 'application/json', Authorization: `Bearer ${this.token}` },
          signal: AbortSignal.timeout(10_000),
        })
        if (!response.ok) {
          lastError = `mailbox HTTP ${response.status}`
        } else {
          const payload = await response.json() as { messages?: unknown }
          const messages = Array.isArray(payload.messages) ? payload.messages : []
          const matches = messages.filter((value): value is MailboxMessage => {
            if (!value || typeof value !== 'object') return false
            const message = value as MailboxMessage
            return (message.recipient === undefined || message.recipient === recipient)
              && (message.template === undefined || message.template === template)
              && isRecent(message.receivedAt, sinceMs)
              && Boolean(codeFromMessage(message, template))
          })
          if (matches.length === 1) return codeFromMessage(matches[0], template)!
          if (matches.length > 1) lastError = 'mailbox returned multiple fresh matching messages'
        }
      } catch (error) {
        lastError = error instanceof Error ? error.message : String(error)
      }
      await new Promise(resolve => setTimeout(resolve, 2_000))
    }
    throw new Error('synthetic mailbox code was unavailable: ' + lastError)
  }
}
