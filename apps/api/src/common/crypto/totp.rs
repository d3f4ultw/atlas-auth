//! AES-256-GCM encryption and decryption for TOTP secrets.
//!
//! TOTP secrets are stored encrypted at rest. This module provides
//! the encrypt/decrypt primitives using a 32-byte key, a random
//! 12-byte nonce per operation, and hex encoding for storage.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use rand::RngCore;

use crate::common::errors::{AppError, AppResult};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Encrypts `plain` with `key` using AES-256-GCM and a fresh random
/// 12-byte nonce. Returns the hex-encoded `nonce || ciphertext` string.
pub fn encrypt_totp_secret(key: &[u8], plain: &[u8]) -> AppResult<String> {
    if key.len() != KEY_LEN {
        return Err(AppError::Config(format!(
            "encryption key must be {KEY_LEN} bytes, got {}",
            key.len()
        )));
    }

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| AppError::Internal(format!("crypto init: {e}")))?;

    let ciphertext = cipher
        .encrypt(nonce, plain)
        .map_err(|e| AppError::Internal(format!("encryption: {e}")))?;

    let mut output = nonce_bytes.to_vec();
    output.extend_from_slice(&ciphertext);
    Ok(hex::encode(output))
}

/// Decrypts a hex-encoded `nonce (12) || ciphertext` string produced by
/// [`encrypt_totp_secret`] back into the original plaintext.
pub fn decrypt_totp_secret(key: &[u8], encrypted_hex: &str) -> AppResult<Vec<u8>> {
    if key.len() != KEY_LEN {
        return Err(AppError::Config(format!(
            "encryption key must be {KEY_LEN} bytes, got {}",
            key.len()
        )));
    }

    let encrypted = hex::decode(encrypted_hex)
        .map_err(|e| AppError::Validation(format!("invalid hex: {e}")))?;

    if encrypted.len() <= NONCE_LEN {
        return Err(AppError::Validation("ciphertext too short".into()));
    }

    let (nonce_bytes, ciphertext) = encrypted.split_at(NONCE_LEN);
    let nonce = Nonce::from_slice(nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| AppError::Internal(format!("crypto init: {e}")))?;

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| AppError::Internal(format!("decryption: {e}")))
}

/// Parses a 64-character hex string into a 32-byte encryption key.
///
/// Returns `AppError::Config` if the input is not exactly 64 hex
/// characters or decodes to fewer than 32 bytes.
pub fn parse_totp_key_hex(hex_str: &str) -> AppResult<Vec<u8>> {
    if hex_str.len() != 64 {
        return Err(AppError::Config(format!(
            "TOTP encryption key must be 64 hex characters (32 bytes), got {}",
            hex_str.len()
        )));
    }

    let key =
        hex::decode(hex_str).map_err(|e| AppError::Config(format!("invalid hex TOTP key: {e}")))?;

    debug_assert_eq!(key.len(), KEY_LEN, "64 hex chars must decode to 32 bytes");

    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> [u8; 32] {
        // Deterministic key for tests — never used in production.
        let mut key = [0u8; 32];
        key.copy_from_slice(b"0123456789abcdef0123456789abcdef");
        key
    }

    fn other_key() -> [u8; 32] {
        let mut key = [0u8; 32];
        key.copy_from_slice(b"zyxwvutsrqponmlkzyxwvutsrqponmlk");
        key
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let key = test_key();
        let plain = b"JBSWY3DPEHPK3PXP"; // typical Base32 TOTP secret

        let encrypted =
            encrypt_totp_secret(&key, plain).expect("encrypt should succeed with 32-byte key");
        let decrypted = decrypt_totp_secret(&key, &encrypted).expect("decrypt should succeed");

        assert_eq!(decrypted, plain, "round-trip must preserve plaintext");
        assert!(encrypted.len() >= 64, "hex output should be substantial");
    }

    #[test]
    fn encrypt_decrypt_wrong_key_fails() {
        let key = test_key();
        let plain = b"JBSWY3DPEHPK3PXP";

        let encrypted = encrypt_totp_secret(&key, plain).unwrap();
        let result = decrypt_totp_secret(&other_key(), &encrypted);

        assert!(result.is_err(), "decrypting with wrong key must fail");
        assert!(
            matches!(result.unwrap_err(), AppError::Internal(_)),
            "wrong-key error should be Internal"
        );
    }

    #[test]
    fn decrypt_modified_ciphertext_fails_authentication() {
        let key = test_key();
        let encrypted =
            encrypt_totp_secret(&key, b"synthetic TOTP seed").expect("encrypt synthetic TOTP seed");
        let mut bytes = hex::decode(encrypted).expect("decode encrypted fixture");
        let last = bytes.last_mut().expect("encrypted output is non-empty");
        *last ^= 1;

        let result = decrypt_totp_secret(&key, &hex::encode(bytes));

        assert!(matches!(result, Err(AppError::Internal(_))));
    }

    #[test]
    fn decrypt_bad_hex_fails() {
        let result = decrypt_totp_secret(&test_key(), "not-hex!!");
        assert!(
            matches!(result, Err(AppError::Validation(_))),
            "non-hex input should be a Validation error"
        );
    }

    #[test]
    fn decrypt_short_ciphertext_fails() {
        let result = decrypt_totp_secret(&test_key(), "aabb"); // < 12 bytes
        assert!(
            matches!(result, Err(AppError::Validation(_))),
            "short ciphertext should be a Validation error"
        );
    }

    #[test]
    fn key_not_32_bytes_fails() {
        let short_key = [0u8; 16];
        assert!(encrypt_totp_secret(&short_key, b"x").is_err());
        assert!(decrypt_totp_secret(&short_key, "aabbccddee").is_err());

        let long_key = [0u8; 64];
        assert!(encrypt_totp_secret(&long_key, b"x").is_err());
        assert!(decrypt_totp_secret(&long_key, "aabbccddee").is_err());
    }

    #[test]
    fn parse_key_accepts_valid_hex() {
        let hex_64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let key = parse_totp_key_hex(hex_64).expect("valid 64-char hex must parse");
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn parse_key_rejects_wrong_length() {
        assert!(parse_totp_key_hex("abc").is_err());
        assert!(parse_totp_key_hex(&"a".repeat(63)).is_err());
        assert!(parse_totp_key_hex(&"a".repeat(65)).is_err());
    }

    #[test]
    fn parse_key_rejects_non_hex() {
        let result = parse_totp_key_hex(&"z".repeat(64));
        assert!(matches!(result, Err(AppError::Config(_))));
    }

    #[test]
    fn each_encryption_produces_different_output() {
        let key = test_key();
        let plain = b"same secret";

        let enc1 = encrypt_totp_secret(&key, plain).unwrap();
        let enc2 = encrypt_totp_secret(&key, plain).unwrap();

        assert_ne!(enc1, enc2, "each encryption must use a fresh nonce");

        // Both must decrypt to the same plaintext.
        assert_eq!(decrypt_totp_secret(&key, &enc1).unwrap(), plain);
        assert_eq!(decrypt_totp_secret(&key, &enc2).unwrap(), plain);
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let key = test_key();
        let plain = b"";

        let encrypted = encrypt_totp_secret(&key, plain).unwrap();
        let decrypted = decrypt_totp_secret(&key, &encrypted).unwrap();

        assert_eq!(decrypted, plain);
    }
}
