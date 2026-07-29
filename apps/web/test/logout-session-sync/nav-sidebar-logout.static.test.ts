/**
 * Static regression assertions for the `NavSidebar.onLogout` sequence.
 *
 * Runtime mounting of the Nuxt/Vue component is impractical without a
 * Nuxt harness (forbidden in this phase), so the approved logout sequence
 * (plan §4) is locked with source-level assertions:
 *
 *   BFF logout → signOut({ redirect: false }) → cache invalidation
 *   → navigateTo('/login', { replace: true })
 *
 * The current component calls `useAuth().refresh()` after the BFF logout,
 * gates on `status.value !== 'unauthenticated'`, navigates without
 * `replace: true`, and never calls `signOut` — so the signOut / no-refresh
 * / no-status-gate / replace assertions are RED until the production fix.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readWebSource } from './helpers'

const source = readWebSource('components/NavSidebar.vue')

test('onLogout terminates the Auth.js session via signOut({ redirect: false })', () => {
  // Given: the approved sequence requires Auth.js cookie/state termination by Sidebase.
  // When: the component source is inspected.
  // Then: signOut is invoked with redirect disabled so the caller owns navigation.
  assert.match(
    source,
    /signOut\(\s*\{\s*redirect:\s*false\s*\}\s*\)/,
    'NavSidebar must call signOut({ redirect: false }) after the BFF logout',
  )
})

test('onLogout does not call useAuth().refresh() around signOut', () => {
  // Given: signOut({ redirect: false }) already refreshes local state via getSession().
  // When: the component source is inspected.
  // Then: no redundant refresh() call remains in the logout flow.
  assert.doesNotMatch(
    source,
    /refreshAuth\(\)/,
    'NavSidebar must not call the destructured refreshAuth() after signOut',
  )
  assert.doesNotMatch(
    source,
    /\.refresh\(\)/,
    'NavSidebar must not call useAuth().refresh() after signOut',
  )
})

test('onLogout no longer gates navigation on status becoming unauthenticated', () => {
  // Given: the status gate produced false "logout failed" reports while the cookie survived.
  // When: the component source is inspected.
  // Then: the unauthenticated status gate is removed.
  assert.doesNotMatch(
    source,
    /status\.value !== 'unauthenticated'/,
    'NavSidebar must drop the status.value !== unauthenticated gate after logout',
  )
})

test('onLogout navigates to /login exactly once with { replace: true }', () => {
  // Given: the approved sequence ends with a single replace-navigation to /login.
  // When: the component source is inspected.
  // Then: navigateTo carries the replace option so /login replaces the protected route.
  assert.match(
    source,
    /navigateTo\(\s*'\/login'\s*,\s*\{\s*replace:\s*true\s*\}\s*\)/,
    "NavSidebar must navigate with navigateTo('/login', { replace: true })",
  )
})

test('onLogout keeps the duplicate-click isLoggingOut guard', () => {
  // Given: double-submitting logout must not fire the sequence twice.
  // When: the component source is inspected.
  // Then: the early-return guard on isLoggingOut is preserved.
  assert.match(
    source,
    /if \(isLoggingOut\.value\) return/,
    'NavSidebar must preserve the isLoggingOut duplicate-click guard',
  )
})

test('onLogout uses the cache-only clearProfile import and never invokes useProfile() at the top level', () => {
  // Given: useProfile() spawns a useFetch('/api/bff/profile') call as part of
  // its setup, so invoking it from the sidebar solely to clear cache would
  // trigger an extra /api/bff/profile fetch the user never asked for.
  // When: the component source is inspected.
  // Then: useProfile() must not appear (anywhere in the source) and the
  // named clearProfile import must be present so the cache-only invalidator
  // is the only path used.
  assert.doesNotMatch(
    source,
    /\buseProfile\s*\(/,
    'NavSidebar must not invoke useProfile() at any level — use the named clearProfile import instead',
  )
  assert.match(
    source,
    /import\s*\{\s*clearProfile\s*\}\s*from\s*['"]~[\\/]composables[\\/]useProfile['"]/,
    'NavSidebar must import the named clearProfile helper from ~/composables/useProfile',
  )
})
