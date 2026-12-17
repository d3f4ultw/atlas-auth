//! Cryptographic utilities: password hashing and TOTP secret
//! encryption.
//!
//! Password hashing and verification via Argon2id, using the [`argon2`]
//! crate with default parameters (Argon2id variant, 19 MiB memory,
//! 2 iterations, 1 degree of parallelism). Every hash is stored as a PHC
//! string so future parameter upgrades can co-exist with older hashes —
//! the verifier reads the parameters from the stored string and applies
//! them on the fly.
//!
//! TOTP secret encryption uses AES-256-GCM with a 32-byte key and a random
//! 12-byte nonce per secret. The encrypted value is stored as hex-encoded
//! `nonce || ciphertext`.

pub mod outbox;
pub mod totp;

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};

/// Compute HMAC-SHA256 with the existing SHA-256 primitive
pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};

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

/// Hashes a plaintext password into a PHC string using Argon2id with
/// default parameters and a fresh random salt.
///
/// # Errors
///
/// Returns `argon2::password_hash::Error` if the hashing operation
/// fails (extremely unlikely with valid input — typically only if the
/// RNG is broken or the password bytes are malformed).
pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    Ok(argon2
        .hash_password(password.as_bytes(), &salt)?
        .to_string())
}

/// Verifies a plaintext password against a stored PHC hash string.
///
/// Returns `Ok(true)` when the password matches, `Ok(false)` when it
/// does not, and `Err(...)` when the stored hash string is malformed.
pub fn verify_password(password: &str, hash: &str) -> Result<bool, argon2::password_hash::Error> {
    let parsed_hash = PasswordHash::new(hash)?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_round_trip() {
        let password = "MySecretP@ss1";
        let hash = hash_password(password).expect("hashing should succeed");
        assert!(
            verify_password(password, &hash).expect("verification should succeed"),
            "correct password must verify as true"
        );
    }

    #[test]
    fn wrong_password_rejected() {
        let password = "MySecretP@ss1";
        let hash = hash_password(password).expect("hashing should succeed");
        assert!(
            !verify_password("WrongPassword1", &hash).expect("verification should succeed"),
            "wrong password must verify as false"
        );
    }

    #[test]
    fn empty_password_is_hashable() {
        let hash = hash_password("").expect("empty password should hash");
        assert!(verify_password("", &hash).expect("verification should succeed"));
    }

    #[test]
    fn each_hash_is_unique() {
        let hash1 = hash_password("test").unwrap();
        let hash2 = hash_password("test").unwrap();
        assert_ne!(hash1, hash2, "each call must produce a unique salt/hash");
    }

    #[test]
    fn malformed_hash_is_error() {
        let result = verify_password("anything", "not-a-valid-phc-string");
        assert!(result.is_err(), "malformed hash string must error");
    }
}
