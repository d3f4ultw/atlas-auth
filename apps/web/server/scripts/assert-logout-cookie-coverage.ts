/**
 * Static coverage assertion for the logout cookie-cleanup contract.
 *
 * Mirrors the `assert-rate-limited-bff.ts` precedent, but scoped to the
 * `clearBffSession` function body (the file-level comments mention the
 * prefixes, so whole-file matching would be toothless). Fails until the
 * implementation covers the NextAuth v4 production cookie surface (plan §5):
 *
 * - `__Secure-` prefixed names (session-token, callback-url,
 *   pkce.code_verifier, state, nonce)
 * - `__Host-` prefix reserved exclusively for csrf-token
 * - session-token chunk (`.N` suffix) handling
 * - prefix/security derivation from `AUTH_ORIGIN`
 *
 * Run: `pnpm --filter web exec tsx server/scripts/assert-logout-cookie-coverage.ts`
 */
import assert from 'node:assert/strict'
import { extractFunctionBody, readWebSource } from '../../test/logout-session-sync/helpers'

const source = extractFunctionBody(readWebSource('server/utils/authserver.ts'), 'function clearBffSession')

function assertSecurePrefixCoverage(): void {
  // Given: NextAuth v4 issues __Secure- prefixed cookies under an HTTPS origin.
  // When: clearBffSession's body is inspected.
  // Then: the __Secure- prefix is part of the deletion surface.
  assert.match(
    source,
    /__Secure-/,
    'clearBffSession must expire __Secure- prefixed NextAuth cookies (HTTPS origins)',
  )
}

function assertHostPrefixCoverage(): void {
  // Given: NextAuth v4 issues __Host-next-auth.csrf-token under an HTTPS origin.
  // When: clearBffSession's body is inspected.
  // Then: the __Host- prefix is handled (and only valid for csrf-token).
  assert.match(
    source,
    /__Host-/,
    'clearBffSession must expire __Host-next-auth.csrf-token (HTTPS origins)',
  )
}

function assertOriginDerivation(): void {
  // Given: the prefix set and Secure flag depend on the origin scheme.
  // When: clearBffSession's body is inspected.
  // Then: the implementation derives its matrix from AUTH_ORIGIN instead of
  // assuming the local http development origin.
  assert.match(
    source,
    /AUTH_ORIGIN/,
    'clearBffSession must derive cookie prefixes/Secure from AUTH_ORIGIN',
  )
}

function assertChunkCoverage(): void {
  // Given: oversized session tokens are split into `<name>.0`, `.1`, ... chunks.
  // When: clearBffSession's body is inspected.
  // Then: chunk enumeration is part of the deletion surface (suffix
  // interpolation, an explicit chunk concept, or prefix scanning).
  assert.match(
    source,
    /(\.\$\{|chunk|startsWith\()/i,
    'clearBffSession must expire chunked session-token cookies (.N suffixes)',
  )
}

assertSecurePrefixCoverage()
assertHostPrefixCoverage()
assertOriginDerivation()
assertChunkCoverage()

console.log('assert-logout-cookie-coverage: all logout cookie-coverage invariants hold')
