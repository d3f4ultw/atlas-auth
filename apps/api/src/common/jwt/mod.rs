use chrono::Utc;
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub sub: Uuid,
    pub sid: Uuid,
    pub iat: i64,
    pub exp: i64,
}

pub fn encode_access_token(
    secret: &str,
    user_id: Uuid,
    session_id: Uuid,
    ttl_seconds: i64,
) -> Result<String, jsonwebtoken::errors::Error> {
    let now = Utc::now().timestamp();
    let claims = AccessTokenClaims {
        sub: user_id,
        sid: session_id,
        iat: now,
        exp: now + ttl_seconds,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
}

pub fn decode_access_token(
    token: &str,
    secret: &str,
) -> Result<AccessTokenClaims, jsonwebtoken::errors::Error> {
    let mut validation = Validation::default();
    validation.validate_exp = true;
    let token = decode::<AccessTokenClaims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )?;
    Ok(token.claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_round_trip() {
        let secret = "test-secret";
        let user_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let ttl = 900;

        let token = encode_access_token(secret, user_id, session_id, ttl).unwrap();
        let claims = decode_access_token(&token, secret).unwrap();

        assert_eq!(claims.sub, user_id);
        assert_eq!(claims.sid, session_id);
    }

    #[test]
    fn decode_with_wrong_secret_fails() {
        let secret = "test-secret";
        let user_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();

        let token = encode_access_token(secret, user_id, session_id, 900).unwrap();
        let result = decode_access_token(&token, "wrong-secret");

        assert!(result.is_err());
    }

    #[test]
    fn expired_token_rejected() {
        let secret = "test-secret";
        let user_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();

        let token = encode_access_token(secret, user_id, session_id, -3600).unwrap();
        let result = decode_access_token(&token, secret);

        assert!(result.is_err());
    }
}
