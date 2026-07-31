//! Keyed digest providers for rate-limit identity keys.
//!
//! The [`DigestProvider`] trait allows production code to use a keyed
//! HMAC-SHA256 construction while tests inject deterministic behavior.
//! The provider is given a normalized email (already trimmed and lowercased
//! by [`validate_email`](crate::common::validation::validate_email)) and
//! returns an opaque hex digest suitable for use as a [`RateLimitKey::AccountDigest`](super::RateLimitKey::AccountDigest).

use sha2::{Digest, Sha256};

/// Produces opaque keyed digests for sensitive identity material.
///
/// Implementations must be `Debug + Send + Sync` so they can be stored
/// inside `Arc<VolatileRateLimiter>` and logged safely.
pub trait DigestProvider: std::fmt::Debug + Send + Sync {
    /// Returns an opaque hex digest for the given normalized email.
    ///
    /// The caller is responsible for normalizing the email (trim + lowercase)
    /// before calling this method. The returned digest must be deterministic
    /// for equivalent inputs and distinct for different inputs.
    fn digest_normalized_email(&self, normalized_email: &str) -> String;
}

// ── Production: HMAC-SHA256 with domain separation ────────────────────────

/// HMAC-SHA256 digest provider keyed on the JWT access secret.
///
/// Uses a domain-separated construction:
/// `HMAC-SHA256(jwt_access_secret, "rate-limit:account-digest:v1" || normalized_email)`
///
/// The domain prefix prevents cross-context key reuse (this HMAC is not
/// interchangeable with JWT signing or any other secret consumer).
///
/// The secret is never logged: [`Debug`] prints only a structural label.
#[derive(Clone)]
pub struct HmacSha256Digest {
    key: Box<[u8]>,
}

impl HmacSha256Digest {
    /// Creates a new digest provider keyed on `secret`.
    pub fn new(secret: &str) -> Self {
        Self {
            key: secret.as_bytes().to_vec().into_boxed_slice(),
        }
    }
}

impl std::fmt::Debug for HmacSha256Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HmacSha256Digest")
            .field("key_len", &self.key.len())
            .finish()
    }
}

impl DigestProvider for HmacSha256Digest {
    fn digest_normalized_email(&self, normalized_email: &str) -> String {
        const DOMAIN_PREFIX: &[u8] = b"rate-limit:account-digest:v1:";

        let mut message = Vec::with_capacity(DOMAIN_PREFIX.len() + normalized_email.len());
        message.extend_from_slice(DOMAIN_PREFIX);
        message.extend_from_slice(normalized_email.as_bytes());

        let hash = hmac_sha256(&self.key, &message);
        hex::encode(hash)
    }
}

// ── Test: deterministic opaque digest ────────────────────────────────────

/// A deterministic, opaque digest provider for tests.
///
/// Uses `SHA-256(prefix || normalized_email)` so output is always a 64-char
/// hex string — never raw email. Distinct prefixes produce distinct digest
/// spaces.
#[derive(Debug, Clone)]
pub struct TestDigest {
    prefix: &'static str,
}

impl TestDigest {
    pub fn new(prefix: &'static str) -> Self {
        Self { prefix }
    }
}

impl DigestProvider for TestDigest {
    fn digest_normalized_email(&self, normalized_email: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.prefix.as_bytes());
        hasher.update(normalized_email.as_bytes());
        hex::encode(hasher.finalize())
    }
}

// ── HMAC-SHA256 (manual, no `hmac` crate dependency) ──────────────────────

/// Computes `HMAC-SHA256(key, message)`.
///
/// Implemented manually from RFC 2104 because the `hmac` crate is not in
/// scope. The implementation uses only `sha2::Sha256` which is already a
/// direct dependency.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;

    let mut key_block = [0u8; BLOCK_SIZE];

    if key.len() > BLOCK_SIZE {
        // Hash the key down to 32 bytes, then pad the rest with zeros.
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];

    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    // Inner hash: SHA-256(ipad || message)
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    // Outer hash: SHA-256(opad || inner_hash)
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);

    let mut result = [0u8; 32];
    result.copy_from_slice(&outer.finalize());
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── HMAC-SHA256 correctness ──────────────────────────────────────────

    #[test]
    fn hmac_sha256_is_deterministic() {
        let key = b"test-key-32-bytes-long!!!!!!!"; // 29 bytes < 64
        let msg = b"hello";

        let h1 = hmac_sha256(key, msg);
        let h2 = hmac_sha256(key, msg);

        assert_eq!(h1, h2);
    }

    #[test]
    fn hmac_sha256_different_key_different_output() {
        let k1 = b"key-1-aaaaaaaaaaaaaaaaaaaaaaaa";
        let k2 = b"key-2-bbbbbbbbbbbbbbbbbbbbbbbb";
        let msg = b"hello";

        let h1 = hmac_sha256(k1, msg);
        let h2 = hmac_sha256(k2, msg);

        assert_ne!(h1, h2);
    }

    #[test]
    fn hmac_sha256_different_message_different_output() {
        let key = b"test-key-32-bytes-long!!!!!!!";
        let h1 = hmac_sha256(key, b"hello");
        let h2 = hmac_sha256(key, b"world");

        assert_ne!(h1, h2);
    }

    #[test]
    fn hmac_sha256_long_key_is_hashed_first() {
        // Key longer than 64 bytes triggers hash-before-use in HMAC.
        let long_key = [0x42u8; 80];
        let result = hmac_sha256(&long_key, b"data");
        assert_eq!(result.len(), 32);
        // The result must be deterministic (call twice).
        let r2 = hmac_sha256(&long_key, b"data");
        assert_eq!(result, r2);
    }

    #[test]
    fn hmac_sha256_empty_key_and_message() {
        let result = hmac_sha256(b"", b"");
        assert_eq!(result.len(), 32);
    }

    #[test]
    fn hmac_sha256_rfc4231_test_case_1() {
        // RFC 4231 Test Case 1
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let expected_hex = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
        let result = hmac_sha256(&key, data);
        assert_eq!(hex::encode(result), expected_hex);
    }

    #[test]
    fn hmac_sha256_rfc4231_test_case_2() {
        // RFC 4231 Test Case 2 — key = "Jefe", data = "what do ya want for nothing?"
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        let expected_hex = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        let result = hmac_sha256(key, data);
        assert_eq!(hex::encode(result), expected_hex);
    }

    #[test]
    fn hmac_sha256_rfc4231_test_case_3() {
        // RFC 4231 Test Case 3 — key and data are both 0xaa/0xdd repeated
        let key = [0xaau8; 20];
        let data = [0xddu8; 50];
        let expected_hex = "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe";
        let result = hmac_sha256(&key, &data);
        assert_eq!(hex::encode(result), expected_hex);
    }

    // ── Production digest provider ────────────────────────────────────────

    #[test]
    fn hmac_digest_is_deterministic() {
        let provider = HmacSha256Digest::new("secret");
        let d1 = provider.digest_normalized_email("identity-alpha");
        let d2 = provider.digest_normalized_email("identity-alpha");
        assert_eq!(d1, d2);
    }

    #[test]
    fn hmac_digest_different_normalization_produces_different_output() {
        let provider = HmacSha256Digest::new("secret");
        let d1 = provider.digest_normalized_email("IDENTITY-BRAVO");
        let d2 = provider.digest_normalized_email("identity-bravo");
        assert_ne!(d1, d2, "different casing must produce different digests");
    }

    #[test]
    fn hmac_digest_different_emails_are_different() {
        let provider = HmacSha256Digest::new("secret");
        let d1 = provider.digest_normalized_email("identity-one");
        let d2 = provider.digest_normalized_email("identity-two");
        assert_ne!(d1, d2);
    }

    #[test]
    fn hmac_digest_debug_does_not_leak_secret() {
        let provider = HmacSha256Digest::new("super-secret-key-material");
        let debugged = format!("{provider:?}");
        assert!(!debugged.contains("super-secret"));
        assert!(debugged.contains("HmacSha256Digest"));
    }

    // ── Test digest provider ──────────────────────────────────────────────

    #[test]
    fn test_digest_is_deterministic() {
        let provider = TestDigest::new("t");
        let d1 = provider.digest_normalized_email("ident-a");
        let d2 = provider.digest_normalized_email("ident-a");
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);
    }

    #[test]
    fn test_digest_different_prefixes_are_independent() {
        let p1 = TestDigest::new("red");
        let p2 = TestDigest::new("blue");
        assert_ne!(
            p1.digest_normalized_email("ident-x"),
            p2.digest_normalized_email("ident-x"),
        );
    }

    #[test]
    fn test_digest_is_opaque_no_raw_email_in_output() {
        let provider = TestDigest::new("t");
        let digest = provider.digest_normalized_email("identity-charlie");
        // Output must be 64 hex chars, no raw identity text.
        assert_eq!(digest.len(), 64);
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!digest.contains("charlie"));
    }
}
