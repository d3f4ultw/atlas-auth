use rand::distributions::Alphanumeric;
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};

pub const RAW_REFRESH_TOKEN_LEN: usize = 64;

/// Length of the emailed email-verification code (8 lowercase hexadecimal
/// chars, 16⁸ = 2³² combinations).
pub const VERIFICATION_CODE_LEN: usize = 8;

pub fn generate_refresh_token() -> String {
    OsRng
        .sample_iter(&Alphanumeric)
        .take(RAW_REFRESH_TOKEN_LEN)
        .map(char::from)
        .collect()
}

pub fn hash_refresh_token(token: &str) -> String {
    let hash = Sha256::digest(token.as_bytes());
    hex::encode(hash)
}

pub fn verify_refresh_token(token: &str, hash: &str) -> bool {
    hash_refresh_token(token) == hash
}

/// Generates the raw email-verification code sent to the user.
/// Only its SHA-256 hash is ever stored.
pub fn generate_verification_code() -> String {
    let mut bytes = [0u8; VERIFICATION_CODE_LEN / 2];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// SHA-256 hex digest of an arbitrary string. Used for verification
/// codes so the raw value never touches the database.
pub fn sha256_hex(input: &str) -> String {
    let hash = Sha256::digest(input.as_bytes());
    hex::encode(hash)
}

/// Constant-time string comparison (byte-wise fold, length-checked).
/// Used to compare token hashes without a timing side channel and
/// without pulling in an extra dependency.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_token_has_correct_length() {
        let token = generate_refresh_token();
        assert_eq!(token.len(), RAW_REFRESH_TOKEN_LEN);
    }

    #[test]
    fn hash_and_verify_round_trip() {
        let token = generate_refresh_token();
        let hash = hash_refresh_token(&token);
        assert!(verify_refresh_token(&token, &hash));
    }

    #[test]
    fn wrong_token_rejected() {
        let token = generate_refresh_token();
        let hash = hash_refresh_token(&token);
        let wrong_token = generate_refresh_token();
        assert!(!verify_refresh_token(&wrong_token, &hash));
    }

    #[test]
    fn each_generated_token_is_unique() {
        let token1 = generate_refresh_token();
        let token2 = generate_refresh_token();
        assert_ne!(token1, token2);
    }

    #[test]
    fn verification_code_is_8_lowercase_hex_chars() {
        let code = generate_verification_code();
        assert_eq!(code.len(), VERIFICATION_CODE_LEN);
        assert!(code
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character)));
    }

    #[test]
    fn verification_codes_are_unique() {
        let mut codes = std::collections::HashSet::new();
        for _ in 0..20 {
            codes.insert(generate_verification_code());
        }
        assert!(codes.len() > 1, "should generate different codes");
    }

    #[test]
    fn sha256_hex_is_deterministic() {
        assert_eq!(sha256_hex("ABCD1234"), sha256_hex("ABCD1234"));
        assert_ne!(sha256_hex("ABCD1234"), sha256_hex("ABCD1235"));
        assert_eq!(sha256_hex("ABCD1234").len(), 64);
    }

    #[test]
    fn constant_time_eq_compares_bytes() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
        assert!(constant_time_eq("", ""));
    }

    #[test]
    fn constant_time_eq_on_real_hashes() {
        let code = generate_verification_code();
        let hash = sha256_hex(&code);
        assert!(constant_time_eq(&hash, &sha256_hex(&code)));
        assert!(!constant_time_eq(&hash, &sha256_hex("WRONG000")));
    }
}
