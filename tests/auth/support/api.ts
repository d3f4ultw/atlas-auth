import type { APIRequestContext, BrowserContext, Page } from '@playwright/test'

export type JsonResponse = {
  response: Awaited<ReturnType<APIRequestContext['fetch']>>
  status: number
  body: unknown
  text: string
}

export function webOrigin(): string {
  return (process.env.AUTH_TEST_TARGET_ORIGIN || process.env.AUTH_TEST_LOCAL_WEB_URL || 'http://localhost:3101').replace(/\/$/, '')
}

/**
 * Auth pages use an async client-side OAuth-capabilities fetch during setup.
 * Waiting for that browser response gives Vue time to hydrate before the test
 * fills controlled UInput components; DOM presence alone can still be SSR.
 */
export async function gotoHydratedAuthPage(page: Page, path: string): Promise<void> {
  const capabilitiesResponse = page.waitForResponse((response) => {
    try {
      return new URL(response.url()).pathname === '/api/bff/auth/oauth/capabilities'
        && response.request().method() === 'GET'
    } catch {
      return false
    }
  }, { timeout: 120_000 })

  await page.goto(path)
  await capabilitiesResponse
}

export async function requestJson(
  context: BrowserContext,
  path: string,
  options: {
    method?: string
    body?: unknown
    headers?: Record<string, string>
    origin?: string
  } = {},
): Promise<JsonResponse> {
  const url = new URL(path, webOrigin()).toString()
  const method = options.method ?? 'GET'
  const response = await context.request.fetch(url, {
    method,
    data: options.body,
    headers: {
      Accept: 'application/json',
      ...(method !== 'GET' ? { Origin: options.origin ?? webOrigin() } : {}),
      ...(options.body === undefined ? {} : { 'content-type': 'application/json' }),
      ...(options.headers ?? {}),
    },
    maxRedirects: 0,
  })
  const text = await response.text()
  let body: unknown
  try {
    body = text ? JSON.parse(text) : undefined
  } catch {
    body = undefined
  }
  return { response, status: response.status(), body, text }
}

export function hasProperty(body: unknown, property: string): body is Record<string, unknown> {
  return typeof body === 'object' && body !== null && property in body
}

export function bodyString(body: unknown, property: string): string | undefined {
  return hasProperty(body, property) && typeof body[property] === 'string'
    ? body[property]
    : undefined
}
