import type { H3Event } from 'h3'

export function synchronizeRequestCookies(event: H3Event, cookieHeader: string): void {
  event.node.req.headers.cookie = cookieHeader
  if (cookieHeader) event.headers.set('cookie', cookieHeader)
  else event.headers.delete('cookie')
}
