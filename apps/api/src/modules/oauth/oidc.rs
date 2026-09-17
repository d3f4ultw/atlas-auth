//! Trusted Google OpenID Connect provider state and ID-token verification.
//!
//! The provider is deliberately constructed from a hard-coded Google issuer
//! and endpoint policy.  Discovery and JWKS requests use a dedicated client
//! that never follows redirects, and the last-known-good key set is refreshed
//! under a single async lock so a callback cannot turn key rotation into an
//! unbounded fetch loop.

use chrono::{DateTime, Duration, Utc};
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreIdToken, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
    CoreProviderMetadata, CoreResponseType, CoreSubjectIdentifierType,
};
use openidconnect::{
    AccessToken, AccessTokenHash, Audience, AuthorizationCode, ClaimsVerificationError, ClientId,
    ClientSecret, CsrfToken, EmptyAdditionalProviderMetadata, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IdTokenVerifier, IssuerUrl, JsonWebKeySetUrl, Nonce, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, ResponseTypes, Scope, SignatureVerificationError,
};
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};
use tokio::sync::{Mutex, RwLock};

pub(crate) const GOOGLE_ISSUER: &str = "https://accounts.google.com";
pub(crate) const GOOGLE_DISCOVERY_URL: &str =
    "https://accounts.google.com/.well-known/openid-configuration";
pub(crate) const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub(crate) const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub(crate) const GOOGLE_USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";
pub(crate) const GOOGLE_JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";

const OIDC_HTTP_TIMEOUT: StdDuration = StdDuration::from_secs(5);
const JWKS_MAX_AGE: StdDuration = StdDuration::from_secs(60 * 60);
const JWKS_REFRESH_RETRY_INTERVAL: StdDuration = StdDuration::from_secs(60);
pub(crate) const OAUTH_STATE_TTL_MINUTES: i64 = 10;
pub(crate) const IAT_CLOCK_SKEW_SECONDS: i64 = 60;

type GoogleClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

#[derive(Debug, Clone)]
struct ProviderSnapshot {
    metadata: CoreProviderMetadata,
    refreshed_at: Instant,
    generation: u64,
    last_refresh_attempt: Option<Instant>,
    last_unknown_key_generation: Option<u64>,
}

impl ProviderSnapshot {
    fn new(metadata: CoreProviderMetadata) -> Self {
        Self {
            metadata,
            refreshed_at: Instant::now(),
            generation: 0,
            last_refresh_attempt: None,
            last_unknown_key_generation: None,
        }
    }
}

/// Server-side Google OIDC provider state.
#[derive(Debug, Clone)]
pub struct GoogleOidcProvider {
    http_client: reqwest::Client,
    client_id: ClientId,
    client_secret: ClientSecret,
    redirect_url: RedirectUrl,
    userinfo_url: String,
    cache: Arc<RwLock<ProviderSnapshot>>,
    refresh_lock: Arc<Mutex<()>>,
}

/// A generic validation category suitable for server-side logs.
#[derive(Debug)]
pub(crate) enum OidcValidationError {
    Claims(ClaimsVerificationError),
    InvalidAccessTokenHash,
    InvalidAuthorizedParty,
    InvalidSubject,
}

impl OidcValidationError {
    pub(crate) fn category(&self) -> &'static str {
        match self {
            Self::Claims(error) => match error {
                ClaimsVerificationError::Expired(_) => "claims_expired",
                ClaimsVerificationError::InvalidAudience(_) => "claims_audience",
                ClaimsVerificationError::InvalidAuthContext(_) => "claims_auth_context",
                ClaimsVerificationError::InvalidAuthTime(_) => "claims_auth_time",
                ClaimsVerificationError::InvalidIssuer(_) => "claims_issuer",
                ClaimsVerificationError::InvalidNonce(_) => "claims_nonce",
                ClaimsVerificationError::InvalidSubject(_) => "claims_subject",
                ClaimsVerificationError::SignatureVerification(_) => "claims_signature",
                ClaimsVerificationError::Unsupported(_) => "claims_unsupported",
                ClaimsVerificationError::Other(_) => "claims_other",
                _ => "claims_other",
            },
            Self::InvalidAccessTokenHash => "claims_at_hash",
            Self::InvalidAuthorizedParty => "claims_azp",
            Self::InvalidSubject => "claims_subject_shape",
        }
    }

    fn is_unknown_key(&self) -> bool {
        matches!(
            self,
            Self::Claims(ClaimsVerificationError::SignatureVerification(
                SignatureVerificationError::NoMatchingKey
            ))
        )
    }
}

impl GoogleOidcProvider {
    /// Discovers and initializes the trusted Google provider.
    ///
    /// This is called only when Google OAuth is enabled.  It intentionally
    /// validates discovery metadata before following the metadata's JWKS URI;
    /// the URI is then required to equal the pinned Google endpoint.
    pub async fn discover(
        client_id: String,
        client_secret: String,
        redirect_url: String,
    ) -> anyhow::Result<Self> {
        Self::discover_with_endpoints(
            client_id,
            client_secret,
            redirect_url,
            GOOGLE_DISCOVERY_URL.to_string(),
            GOOGLE_USERINFO_URL.to_string(),
        )
        .await
    }

    /// Discovers the provider from an explicit endpoint set. The application
    /// only calls this for the development-only local provider override;
    /// production configuration validation pins both values back to Google.
    pub async fn discover_with_endpoints(
        client_id: String,
        client_secret: String,
        redirect_url: String,
        discovery_url: String,
        userinfo_url: String,
    ) -> anyhow::Result<Self> {
        let http_client = build_http_client()?;
        let client_id = ClientId::new(client_id);
        let client_secret = ClientSecret::new(client_secret);
        let redirect_url = RedirectUrl::new(redirect_url)?;
        let metadata = discover_metadata(&http_client, &discovery_url).await?;

        Ok(Self::from_parts(
            http_client,
            client_id,
            client_secret,
            redirect_url,
            userinfo_url,
            metadata,
        ))
    }

    /// Creates a deterministic provider for the Rust provider seam.
    ///
    /// This constructor is not used by application startup.  It exists so
    /// unit and integration tests can supply local token/JWKS endpoints and a
    /// fixed key set without allowing those endpoints into runtime config.
    #[doc(hidden)]
    pub fn new_for_testing(
        client_id: String,
        client_secret: String,
        redirect_url: String,
        issuer: String,
        auth_url: String,
        token_url: String,
        jwks_url: String,
        jwks: CoreJsonWebKeySet,
    ) -> Result<Self, String> {
        let metadata = CoreProviderMetadata::new(
            IssuerUrl::new(issuer).map_err(|error| error.to_string())?,
            openidconnect::AuthUrl::new(auth_url).map_err(|error| error.to_string())?,
            JsonWebKeySetUrl::new(jwks_url).map_err(|error| error.to_string())?,
            vec![ResponseTypes::new(vec![CoreResponseType::Code])],
            vec![CoreSubjectIdentifierType::Public],
            vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
            EmptyAdditionalProviderMetadata {},
        )
        .set_token_endpoint(Some(
            openidconnect::TokenUrl::new(token_url).map_err(|error| error.to_string())?,
        ))
        .set_jwks(jwks);

        let http_client = build_http_client().map_err(|error| error.to_string())?;
        Ok(Self::from_parts(
            http_client,
            ClientId::new(client_id),
            ClientSecret::new(client_secret),
            RedirectUrl::new(redirect_url).map_err(|error| error.to_string())?,
            GOOGLE_USERINFO_URL.to_string(),
            metadata,
        ))
    }

    fn from_parts(
        http_client: reqwest::Client,
        client_id: ClientId,
        client_secret: ClientSecret,
        redirect_url: RedirectUrl,
        userinfo_url: String,
        metadata: CoreProviderMetadata,
    ) -> Self {
        Self {
            http_client,
            client_id,
            client_secret,
            redirect_url,
            userinfo_url,
            cache: Arc::new(RwLock::new(ProviderSnapshot::new(metadata))),
            refresh_lock: Arc::new(Mutex::new(())),
        }
    }

    pub(crate) async fn authorization_url(
        &self,
        raw_state: String,
        nonce: String,
        pkce_challenge: PkceCodeChallenge,
    ) -> crate::common::errors::AppResult<openidconnect::url::Url> {
        let snapshot = self.current_snapshot().await;
        let client = self.client_for(&snapshot);
        let (auth_url, _csrf, _nonce) = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || CsrfToken::new(raw_state),
                move || Nonce::new(nonce),
            )
            .set_pkce_challenge(pkce_challenge)
            .add_scope(Scope::new("email".to_string()))
            .add_scope(Scope::new("profile".to_string()))
            .url();

        Ok(auth_url)
    }

    pub(crate) async fn exchange_code(
        &self,
        code: AuthorizationCode,
        pkce_verifier: PkceCodeVerifier,
    ) -> crate::common::errors::AppResult<openidconnect::core::CoreTokenResponse> {
        let snapshot = self.current_snapshot().await;
        let client = self.client_for(&snapshot);
        client
            .exchange_code(code)
            .map_err(|_| {
                crate::common::errors::AppError::Internal(
                    "Google token endpoint is unavailable".into(),
                )
            })?
            .set_pkce_verifier(pkce_verifier)
            .request_async(&self.http_client)
            .await
            .map_err(|_| {
                crate::common::errors::AppError::Internal(
                    "failed to exchange Google authorization code".into(),
                )
            })
    }

    pub(crate) fn http_client(&self) -> &reqwest::Client {
        &self.http_client
    }

    pub(crate) fn userinfo_url(&self) -> &str {
        &self.userinfo_url
    }

    pub(crate) async fn verify_id_token(
        &self,
        id_token: &CoreIdToken,
        access_token: &AccessToken,
        expected_nonce: &str,
    ) -> Result<String, OidcValidationError> {
        let snapshot = self.current_snapshot().await;
        match self.verify_with_snapshot(&snapshot, id_token, access_token, expected_nonce) {
            Ok(subject) => Ok(subject),
            Err(error) if error.is_unknown_key() => {
                let refreshed = self.refresh_after_unknown_key(snapshot.generation).await;
                self.verify_with_snapshot(&refreshed, id_token, access_token, expected_nonce)
            }
            Err(error) => Err(error),
        }
    }

    fn client_for(&self, snapshot: &ProviderSnapshot) -> GoogleClient {
        CoreClient::from_provider_metadata(
            snapshot.metadata.clone(),
            self.client_id.clone(),
            Some(self.client_secret.clone()),
        )
        .set_redirect_uri(self.redirect_url.clone())
    }

    fn verify_with_snapshot(
        &self,
        snapshot: &ProviderSnapshot,
        id_token: &CoreIdToken,
        access_token: &AccessToken,
        expected_nonce: &str,
    ) -> Result<String, OidcValidationError> {
        let client = self.client_for(snapshot);
        let verification_time = Utc::now();
        let verifier: IdTokenVerifier<'_, openidconnect::core::CoreJsonWebKey> = client
            .id_token_verifier()
            .set_time_fn(move || verification_time)
            .set_issue_time_verifier_fn(move |issue_time| {
                validate_issue_time(issue_time, verification_time)
            });
        let nonce = Nonce::new(expected_nonce.to_owned());
        let claims = id_token
            .claims(&verifier, &nonce)
            .map_err(OidcValidationError::Claims)?;

        let subject = claims.subject().as_str();
        validate_subject(subject).map_err(|_| OidcValidationError::InvalidSubject)?;
        validate_authorized_party(
            claims.audiences(),
            claims.authorized_party(),
            &self.client_id,
        )
        .map_err(|_| OidcValidationError::InvalidAuthorizedParty)?;

        if let Some(expected_hash) = claims.access_token_hash() {
            let actual_hash = AccessTokenHash::from_token(
                access_token,
                id_token
                    .signing_alg()
                    .map_err(|_| OidcValidationError::InvalidAccessTokenHash)?,
                id_token
                    .signing_key(&verifier)
                    .map_err(|_| OidcValidationError::InvalidAccessTokenHash)?,
            )
            .map_err(|_| OidcValidationError::InvalidAccessTokenHash)?;
            if actual_hash != *expected_hash {
                return Err(OidcValidationError::InvalidAccessTokenHash);
            }
        }

        Ok(subject.to_owned())
    }

    async fn current_snapshot(&self) -> ProviderSnapshot {
        let snapshot = self.cache.read().await.clone();
        if snapshot.refreshed_at.elapsed() < JWKS_MAX_AGE {
            return snapshot;
        }

        self.refresh_if_stale(snapshot.generation).await
    }

    async fn refresh_if_stale(&self, expected_generation: u64) -> ProviderSnapshot {
        let _refresh_guard = self.refresh_lock.lock().await;
        let current = self.cache.read().await.clone();
        if current.generation != expected_generation
            || current.refreshed_at.elapsed() < JWKS_MAX_AGE
        {
            return current;
        }
        if current
            .last_refresh_attempt
            .is_some_and(|attempt| attempt.elapsed() < JWKS_REFRESH_RETRY_INTERVAL)
        {
            return current;
        }

        let jwks_uri = current.metadata.jwks_uri().clone();
        let attempted_at = Instant::now();
        let fetched = CoreJsonWebKeySet::fetch_async(&jwks_uri, &self.http_client).await;
        match fetched {
            Ok(jwks) => {
                let mut updated = current.clone();
                updated.metadata = current.metadata.clone().set_jwks(jwks);
                updated.refreshed_at = attempted_at;
                updated.generation = current.generation.saturating_add(1);
                updated.last_refresh_attempt = None;
                updated.last_unknown_key_generation = None;
                let mut cache = self.cache.write().await;
                if cache.generation == expected_generation {
                    *cache = updated.clone();
                    updated
                } else {
                    cache.clone()
                }
            }
            Err(_) => {
                let mut cache = self.cache.write().await;
                if cache.generation == expected_generation {
                    cache.last_refresh_attempt = Some(attempted_at);
                }
                cache.clone()
            }
        }
    }

    async fn refresh_after_unknown_key(&self, expected_generation: u64) -> ProviderSnapshot {
        let _refresh_guard = self.refresh_lock.lock().await;
        let current = self.cache.read().await.clone();
        if current.generation != expected_generation
            || current.last_unknown_key_generation == Some(current.generation)
        {
            return current;
        }

        {
            let mut cache = self.cache.write().await;
            if cache.generation != expected_generation
                || cache.last_unknown_key_generation == Some(cache.generation)
            {
                return cache.clone();
            }
            cache.last_unknown_key_generation = Some(expected_generation);
        }

        let jwks_uri = current.metadata.jwks_uri().clone();
        let fetched = CoreJsonWebKeySet::fetch_async(&jwks_uri, &self.http_client).await;
        match fetched {
            Ok(jwks) => {
                let mut updated = current.clone();
                updated.metadata = current.metadata.clone().set_jwks(jwks);
                updated.refreshed_at = Instant::now();
                updated.generation = current.generation.saturating_add(1);
                updated.last_refresh_attempt = None;
                // This refresh is the one bounded retry for the current
                // unknown key. Keep the marker on the new generation so a
                // repeated token cannot cause a fetch on every callback. The
                // normal age-based refresh clears it after the cache lifetime.
                updated.last_unknown_key_generation = Some(updated.generation);
                let mut cache = self.cache.write().await;
                if cache.generation == expected_generation {
                    *cache = updated.clone();
                    updated
                } else {
                    cache.clone()
                }
            }
            Err(_) => self.cache.read().await.clone(),
        }
    }
}

async fn discover_metadata(
    http_client: &reqwest::Client,
    discovery_url: &str,
) -> anyhow::Result<CoreProviderMetadata> {
    let response = http_client.get(discovery_url).send().await?;
    if response.status() != reqwest::StatusCode::OK {
        anyhow::bail!(
            "OIDC discovery returned HTTP status {}",
            response.status()
        );
    }

    let metadata = response.json::<CoreProviderMetadata>().await?;
    validate_metadata(&metadata, discovery_url == GOOGLE_DISCOVERY_URL)?;

    let jwks_uri = metadata.jwks_uri().clone();
    let jwks = CoreJsonWebKeySet::fetch_async(&jwks_uri, http_client)
        .await
        .map_err(|error| anyhow::anyhow!("Google OIDC JWKS fetch failed: {error}"))?;
    Ok(metadata.set_jwks(jwks))
}

fn validate_metadata(
    metadata: &CoreProviderMetadata,
    require_pinned_google: bool,
) -> anyhow::Result<()> {
    if require_pinned_google {
        if metadata.issuer().as_str() != GOOGLE_ISSUER {
            anyhow::bail!("Google OIDC discovery returned an unexpected issuer");
        }
        if metadata.authorization_endpoint().as_str() != GOOGLE_AUTH_URL {
            anyhow::bail!("Google OIDC discovery returned an unexpected authorization endpoint");
        }
        if metadata.token_endpoint().map(|url| url.as_str()) != Some(GOOGLE_TOKEN_URL) {
            anyhow::bail!("Google OIDC discovery returned an unexpected token endpoint");
        }
        if metadata.jwks_uri().as_str() != GOOGLE_JWKS_URL {
            anyhow::bail!("Google OIDC discovery returned an unexpected JWKS endpoint");
        }
    } else if metadata.token_endpoint().is_none() {
        anyhow::bail!("local OIDC discovery must advertise a token endpoint");
    }
    if !metadata
        .id_token_signing_alg_values_supported()
        .contains(&CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256)
    {
        anyhow::bail!("OIDC discovery does not advertise RS256");
    }
    Ok(())
}

fn build_http_client() -> anyhow::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(OIDC_HTTP_TIMEOUT)
        .build()
        .map_err(Into::into)
}

fn validate_issue_time(issue_time: DateTime<Utc>, now: DateTime<Utc>) -> Result<(), String> {
    let earliest = now
        - Duration::minutes(OAUTH_STATE_TTL_MINUTES)
        - Duration::seconds(IAT_CLOCK_SKEW_SECONDS);
    let latest = now + Duration::seconds(IAT_CLOCK_SKEW_SECONDS);
    if issue_time < earliest || issue_time > latest {
        return Err("issued-at outside the OAuth state acceptance window".into());
    }
    Ok(())
}

fn validate_subject(subject: &str) -> Result<(), ()> {
    if subject.is_empty() || !subject.is_ascii() || subject.len() > 255 {
        return Err(());
    }
    Ok(())
}

fn validate_authorized_party(
    audiences: &[Audience],
    authorized_party: Option<&ClientId>,
    client_id: &ClientId,
) -> Result<(), ()> {
    if audiences.len() > 1 && authorized_party.is_none() {
        return Err(());
    }
    if let Some(authorized_party) = authorized_party {
        if authorized_party.as_str() != client_id.as_str() {
            return Err(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_time_policy_accepts_only_the_state_window_with_skew() {
        let now = Utc::now();
        assert!(validate_issue_time(now, now).is_ok());
        assert!(
            validate_issue_time(
                now - Duration::minutes(OAUTH_STATE_TTL_MINUTES)
                    - Duration::seconds(IAT_CLOCK_SKEW_SECONDS),
                now,
            )
            .is_ok()
        );
        assert!(validate_issue_time(now + Duration::seconds(IAT_CLOCK_SKEW_SECONDS), now,).is_ok());
        assert!(
            validate_issue_time(
                now - Duration::minutes(OAUTH_STATE_TTL_MINUTES)
                    - Duration::seconds(IAT_CLOCK_SKEW_SECONDS + 1),
                now,
            )
            .is_err()
        );
        assert!(
            validate_issue_time(now + Duration::seconds(IAT_CLOCK_SKEW_SECONDS + 1), now,).is_err()
        );
    }

    #[test]
    fn subject_policy_rejects_empty_non_ascii_and_oversized_values() {
        assert!(validate_subject("google-sub").is_ok());
        assert!(validate_subject("").is_err());
        assert!(validate_subject("identidád").is_err());
        assert!(validate_subject(&"a".repeat(256)).is_err());
    }

    #[test]
    fn authorized_party_is_required_for_multiple_audiences_and_exact_when_present() {
        let client_id = ClientId::new("client".into());
        let audiences = vec![Audience::new("client".into())];
        assert!(validate_authorized_party(&audiences, None, &client_id).is_ok());
        assert!(validate_authorized_party(
            &audiences,
            Some(&ClientId::new("other".into())),
            &client_id,
        )
        .is_err());

        let multiple = vec![
            Audience::new("client".into()),
            Audience::new("trusted-other".into()),
        ];
        assert!(validate_authorized_party(&multiple, None, &client_id).is_err());
        assert!(validate_authorized_party(
            &multiple,
            Some(&ClientId::new("client".into())),
            &client_id,
        )
        .is_ok());
    }
}
