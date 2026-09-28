//! Dedicated AES-256-GCM envelope encryption for queued email payloads.
//! This key is intentionally separate from TOTP encryption material.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use rand::RngCore;

use crate::common::errors::{AppError, AppResult};

pub const KEY_VERSION: i16 = 1;
const NONCE_LEN: usize = 12;

pub fn parse_key(hex_key: &str) -> AppResult<[u8; 32]> {
    let bytes = hex::decode(hex_key).map_err(|_| {
        AppError::Config("EMAIL_OUTBOX_ENCRYPTION_KEY must be 64 hex characters".into())
    })?;
    bytes.try_into().map_err(|_| {
        AppError::Config("EMAIL_OUTBOX_ENCRYPTION_KEY must be 64 hex characters".into())
    })
}

pub fn encrypt(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> AppResult<([u8; 12], Vec<u8>)> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| AppError::Internal("outbox encryption initialization failed".into()))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            aes_gcm::aead::Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AppError::Internal("outbox payload encryption failed".into()))?;
    Ok((nonce_bytes, ciphertext))
}

pub fn decrypt(key: &[u8; 32], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
    let nonce: &[u8; NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| AppError::Internal("invalid outbox payload nonce".into()))?;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| AppError::Internal("outbox decryption initialization failed".into()))?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            aes_gcm::aead::Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| AppError::Internal("outbox payload decryption failed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_payload_round_trips_and_authenticates_identity() {
        let key = [9u8; 32];
        let (nonce, ciphertext) = encrypt(&key, b"private message", b"job-1").unwrap();
        assert_eq!(
            decrypt(&key, &nonce, &ciphertext, b"job-1").unwrap(),
            b"private message"
        );
        assert!(decrypt(&key, &nonce, &ciphertext, b"job-2").is_err());
    }

    #[test]
    fn key_must_be_exactly_32_bytes() {
        assert!(parse_key(&"ab".repeat(32)).is_ok());
        assert!(parse_key(&"ab".repeat(31)).is_err());
        assert!(parse_key(&"zz".repeat(32)).is_err());
    }
}
