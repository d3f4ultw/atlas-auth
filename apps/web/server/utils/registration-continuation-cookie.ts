import { deleteCookie, getCookie, setCookie, type H3Event } from 'h3'

const COOKIE_NAME = '__Host-atlas-registration-continuation'
const MAX_AGE_SECONDS = 24 * 60 * 60

export function setRegistrationContinuationCookie(event: H3Event, secret: string): void {
  setCookie(event, COOKIE_NAME, secret, {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    path: '/',
    maxAge: MAX_AGE_SECONDS,
  })
}

export function getRegistrationContinuationCookie(event: H3Event): string | undefined {
  return getCookie(event, COOKIE_NAME)
}

export function clearRegistrationContinuationCookie(event: H3Event): void {
  deleteCookie(event, COOKIE_NAME, {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    path: '/',
  })
}
