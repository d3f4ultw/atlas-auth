//! Application configuration loader.
//!
//! `AppConfig` is a typed, immutable view of the environment. The boot
//! sequence in `main.rs` loads it via [`AppConfig::from_env`] before the
//! router is built, so every layer (tracing, CORS, bind address) sees
//! the same source of truth.
//!
//! Values are read from `std::env` after `dotenvy` has populated the
//! process environment. Missing keys fall back to the documented
//! development defaults; malformed values (e.g. a non-numeric
//! `APP_PORT`) bubble up as [`ConfigError`].

use std::env;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::common::email::config::{EmailProvider, Sensitive, MAX_EMAIL_FROM_NAME_LEN};
use crate::common::errors::AppError;

pub mod client_ip;

pub use client_ip::{
    parse_canonical_ip, parse_trusted_cidrs, CanonicalIpError, ClientIpConfig, ClientIpConfigError,
    ClientIpMode, IpCidr, IpCidrParseError,
};

/// Default bind host used when `APP_HOST` is not set.
pub const DEFAULT_APP_HOST: &str = "127.0.0.1";
/// Default bind port used when `APP_PORT` is not set.
pub const DEFAULT_APP_PORT: u16 = 3000;
/// Default runtime environment used when `APP_ENV` is not set.
pub const DEFAULT_APP_ENV: &str = "development";
/// Environment names documented by the deployment and development guides.
const DOCUMENTED_APP_ENVS: &[&str] = &["development", "staging", "production"];
/// Neutral API identity used in OpenAPI metadata when `API_NAME` is not set.
pub const DEFAULT_API_NAME: &str = "Application";
/// Development fallback used when the API is launched outside its image.
pub const DEFAULT_API_SOURCE_FINGERPRINT: &str = "unknown";
/// Default CORS allow-list used when `CORS_ALLOWED_ORIGINS` is not set.
pub const DEFAULT_CORS_ALLOWED_ORIGINS: &str = "http://localhost:3001";

/// Default Postgres connection string used when `DATABASE_URL` is not set.
///
/// This is a development-only placeholder pointing at a local server
/// with the conventional `postgres`/`postgres` credentials. Production
/// deployments must override it via environment variables (or a real
/// `.env` file). An empty string is also accepted; the `db::create_pool`
/// call in `main.rs` will surface a clear `sqlx` error if the placeholder
/// is unreachable.
pub const DEFAULT_DATABASE_URL: &str = "postgres://postgres:postgres@localhost:5432/auth_db";

/// Environment variable names consumed by [`AppConfig::from_env`].
pub const ENV_APP_HOST: &str = "APP_HOST";
pub const ENV_APP_PORT: &str = "APP_PORT";
pub const ENV_APP_ENV: &str = "APP_ENV";
pub const ENV_API_NAME: &str = "API_NAME";
pub const ENV_API_SOURCE_FINGERPRINT: &str = "API_SOURCE_FINGERPRINT";
pub const ENV_CORS_ALLOWED_ORIGINS: &str = "CORS_ALLOWED_ORIGINS";
pub const ENV_DATABASE_URL: &str = "DATABASE_URL";
pub const ENV_JWT_ACCESS_SECRET: &str = "JWT_ACCESS_SECRET";
pub const ENV_ACCESS_TOKEN_TTL_SECONDS: &str = "ACCESS_TOKEN_TTL_SECONDS";
pub const ENV_REFRESH_TOKEN_TTL_DAYS: &str = "REFRESH_TOKEN_TTL_DAYS";
pub const ENV_REDIS_ENABLED: &str = "REDIS_ENABLED";
pub const ENV_REDIS_URL: &str = "REDIS_URL";
pub const ENV_REDIS_CONNECT_TIMEOUT_MS: &str = "REDIS_CONNECT_TIMEOUT_MS";
pub const ENV_PASSWORD_RESET_TOKEN_TTL_MINUTES: &str = "PASSWORD_RESET_TOKEN_TTL_MINUTES";
/// UTC instant after which newly issued email-verification codes use the
/// lowercase-hex representation. The value is server-only and is never
/// forwarded to the web application.
pub const ENV_EMAIL_VERIFICATION_HEX_CUTOVER_AT: &str = "EMAIL_VERIFICATION_HEX_CUTOVER_AT";

pub const ENV_TURNSTILE_ENABLED: &str = "TURNSTILE_ENABLED";
pub const ENV_TURNSTILE_SECRET_KEY: &str = "TURNSTILE_SECRET_KEY";
pub const ENV_TURNSTILE_VERIFY_URL: &str = "TURNSTILE_VERIFY_URL";
pub const ENV_GOOGLE_OAUTH_ENABLED: &str = "GOOGLE_OAUTH_ENABLED";
pub const ENV_GOOGLE_CLIENT_ID: &str = "GOOGLE_CLIENT_ID";
pub const ENV_GOOGLE_CLIENT_SECRET: &str = "GOOGLE_CLIENT_SECRET";
pub const ENV_GOOGLE_OAUTH_REDIRECT_URL: &str = "GOOGLE_OAUTH_REDIRECT_URL";
pub const ENV_GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL: &str = "GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL";
/// Development-only OIDC discovery override used by the local provider
/// fixture. Production must retain the pinned Google discovery document.
pub const ENV_GOOGLE_OIDC_DISCOVERY_URL: &str = "GOOGLE_OIDC_DISCOVERY_URL";
/// Development-only UserInfo endpoint override used by the local provider
/// fixture. Production must retain the pinned Google UserInfo endpoint.
pub const ENV_GOOGLE_OAUTH_USERINFO_URL: &str = "GOOGLE_OAUTH_USERINFO_URL";
pub const ENV_TOTP_ENCRYPTION_KEY: &str = "TOTP_ENCRYPTION_KEY";
pub const ENV_EMAIL_OUTBOX_ENCRYPTION_KEY: &str = "EMAIL_OUTBOX_ENCRYPTION_KEY";
pub const ENV_TOTP_CHALLENGE_TTL_SECONDS: &str = "TOTP_CHALLENGE_TTL_SECONDS";
pub const ENV_TOTP_ISSUER: &str = "TOTP_ISSUER";
pub const ENV_OPENAPI_ENABLED: &str = "OPENAPI_ENABLED";
pub const ENV_OPENAPI_SWAGGER_UI_ENABLED: &str = "OPENAPI_SWAGGER_UI_ENABLED";
pub const ENV_EMAIL_PROVIDER: &str = "EMAIL_PROVIDER";
pub const ENV_EMAIL_FROM: &str = "EMAIL_FROM";
pub const ENV_EMAIL_FROM_NAME: &str = "EMAIL_FROM_NAME";
pub const ENV_SMTP_HOST: &str = "SMTP_HOST";
pub const ENV_SMTP_PORT: &str = "SMTP_PORT";
pub const ENV_SMTP_USER: &str = "SMTP_USER";
pub const ENV_SMTP_PASS: &str = "SMTP_PASS";
pub const ENV_SMTP_SECURE: &str = "SMTP_SECURE";
pub const ENV_CLIENT_IP_MODE: &str = "AUTH_CLIENT_IP_MODE";
pub const ENV_TRUSTED_BFF_CIDRS: &str = "AUTH_TRUSTED_BFF_CIDRS";
pub const DEFAULT_CLIENT_IP_MODE: &str = client_ip::CLIENT_IP_MODE_LOCAL_DEVELOPMENT;
pub const DEFAULT_TRUSTED_BFF_CIDRS: &str = "";
pub const DEFAULT_JWT_ACCESS_SECRET: &str = "dev-jwt-secret-change-me-in-production";
pub const DEFAULT_ACCESS_TOKEN_TTL_SECONDS: i64 = 900; // 15 minutes
pub const DEFAULT_REFRESH_TOKEN_TTL_DAYS: i64 = 7;

/// Default Redis enabled flag — disabled by default so the API
/// starts without a Redis dependency in development.
pub const DEFAULT_REDIS_ENABLED: bool = false;
/// Default Redis connection URL pointing at a local server.
pub const DEFAULT_REDIS_URL: &str = "redis://127.0.0.1:6379";
/// Default Redis connection timeout in milliseconds.
pub const DEFAULT_REDIS_CONNECT_TIMEOUT_MS: u64 = 2000;

/// Default password reset token TTL in minutes.
pub const DEFAULT_PASSWORD_RESET_TOKEN_TTL_MINUTES: i64 = 15;

/// Default Turnstile enabled flag — disabled by default so register
/// works without a Turnstile secret in development.
pub const DEFAULT_TURNSTILE_ENABLED: bool = false;
/// Default Turnstile verify URL (Cloudflare Siteverify endpoint).
pub const DEFAULT_TURNSTILE_VERIFY_URL: &str =
    "https://challenges.cloudflare.com/turnstile/v0/siteverify";
/// Default Turnstile secret key — empty, so Cloudflare verification
/// is never attempted until explicitly configured.
pub const DEFAULT_TURNSTILE_SECRET_KEY: &str = "";

/// Default Google OAuth enabled flag — disabled by default so the API
/// starts without Google OAuth credentials in development.
pub const DEFAULT_GOOGLE_OAUTH_ENABLED: bool = false;
/// Default Google OAuth client ID — empty, required when OAuth is enabled.
/// Source: Google Cloud Console → APIs & Services → Credentials.
pub const DEFAULT_GOOGLE_CLIENT_ID: &str = "";
/// Default Google OAuth client secret — empty, required when OAuth is enabled.
/// Source: Google Cloud Console → APIs & Services → Credentials.
pub const DEFAULT_GOOGLE_CLIENT_SECRET: &str = "";
/// Default Google OAuth redirect URL — the callback endpoint that Google
/// redirects the user to after consent.
pub const DEFAULT_GOOGLE_OAUTH_REDIRECT_URL: &str =
    "http://localhost:3000/auth/oauth/google/callback";
pub const DEFAULT_GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL: &str =
    "http://localhost:3000/auth/2fa/sensitive/google/callback";
pub const DEFAULT_GOOGLE_OIDC_DISCOVERY_URL: &str =
    "https://accounts.google.com/.well-known/openid-configuration";
pub const DEFAULT_GOOGLE_OAUTH_USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";

/// Default TOTP encryption key — empty, so encryption is a no-op
/// until explicitly configured in production.
pub const DEFAULT_TOTP_ENCRYPTION_KEY: &str = "";
/// Development-only key for encrypted PostgreSQL email-outbox payloads.
pub const DEFAULT_EMAIL_OUTBOX_ENCRYPTION_KEY: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// Default TOTP challenge TTL in seconds (300 = 5 minutes).
pub const DEFAULT_TOTP_CHALLENGE_TTL_SECONDS: i64 = 300;
/// Default TOTP issuer shown in authenticator apps.
pub const DEFAULT_TOTP_ISSUER: &str = "Application";

/// Default OpenAPI enabled flag — enabled by default so /api-docs/openapi.json
/// and /docs are available in development and staging.
pub const DEFAULT_OPENAPI_ENABLED: bool = true;
/// Default Swagger UI enabled flag — enabled by default so the interactive
/// Swagger UI at /docs is available in development and staging.
pub const DEFAULT_OPENAPI_SWAGGER_UI_ENABLED: bool = true;

/// Default email delivery provider — `disabled` so the API boots safely
/// without any email configuration; verification endpoints then return
/// 503 `unavailable`.
pub const DEFAULT_EMAIL_PROVIDER: &str = "disabled";
/// Default sender address — empty; required when `EMAIL_PROVIDER` is
/// `log` or `smtp`.
pub const DEFAULT_EMAIL_FROM: &str = "";
/// Default sender display name — empty (unset).
pub const DEFAULT_EMAIL_FROM_NAME: &str = "";
/// Default SMTP host — empty; required when `EMAIL_PROVIDER=smtp`.
pub const DEFAULT_SMTP_HOST: &str = "";
/// Default SMTP port (587 = submission, used with STARTTLS).
pub const DEFAULT_SMTP_PORT: u16 = 587;
/// Default SMTP username — empty (no authentication).
pub const DEFAULT_SMTP_USER: &str = "";
/// Default SMTP password — empty (no authentication).
pub const DEFAULT_SMTP_PASS: &str = "";
/// Default SMTP TLS mode — `true` selects implicit TLS
/// (`AsyncSmtpTransport::relay`, typically port 465); `false` selects
/// STARTTLS (typically port 587).
pub const DEFAULT_SMTP_SECURE: bool = true;

/// Strongly-typed application configuration.
///
/// `Clone` is required because `AppState` (which embeds this struct)
/// must itself be `Clone` for Axum's `Router::with_state`.
#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    /// Host the TCP listener binds to (e.g. `127.0.0.1` or `0.0.0.0`).
    pub app_host: String,
    /// Port the TCP listener binds to.
    pub app_port: u16,
    /// Runtime environment name (`development` | `staging` | `production`).
    pub app_env: String,
    /// API identity used in generated OpenAPI metadata.
    pub api_name: String,
    /// SHA-256 fingerprint of the API source/build inputs embedded in the image.
    /// `unknown` is allowed for local development but rejected in production.
    pub api_source_fingerprint: String,
    /// Comma-separated CORS allow-list. Parsed in `build_app` and turned
    /// into a real `CorsLayer` so multiple origins can be configured
    /// without code changes.
    pub cors_allowed_origins: String,
    /// PostgreSQL connection string consumed by `sqlx::postgres::PgPoolOptions`
    /// in `db::create_pool`. Stored as a plain `String` so the lifetime
    /// matches the rest of the config (no `&'static str` borrowed from
    /// the environment).
    pub database_url: String,
    /// Secret key used to sign and verify JWT access tokens.
    pub jwt_access_secret: String,
    /// TTL for JWT access tokens in seconds (default: 900 = 15 minutes).
    pub access_token_ttl_seconds: i64,
    /// TTL for refresh tokens in days (default: 7).
    pub refresh_token_ttl_days: i64,
    /// Whether Redis is enabled. When `false`, the API starts without
    /// connecting to Redis and all Redis operations are no-ops.
    pub redis_enabled: bool,
    /// Redis connection URL (e.g. `redis://127.0.0.1:6379`).
    /// Ignored when `redis_enabled` is `false`.
    pub redis_url: String,
    /// Redis connection timeout in milliseconds.
    /// Ignored when `redis_enabled` is `false`.
    pub redis_connect_timeout_ms: u64,
    /// Whether Turnstile anti-bot verification is enabled on register.
    /// When `false` (default), `turnstile_token` is optional in
    /// `RegisterRequest` and no verification call is made.
    pub turnstile_enabled: bool,
    /// Cloudflare Turnstile secret key for server-side verification.
    /// Must be set when `turnstile_enabled` is `true`.
    /// Never logged or serialized.
    pub turnstile_secret_key: String,
    /// Cloudflare Turnstile Siteverify endpoint URL.
    /// Defaults to `https://challenges.cloudflare.com/turnstile/v0/siteverify`.
    pub turnstile_verify_url: String,
    /// TTL for password reset tokens in minutes (default: 15).
    pub password_reset_token_ttl_minutes: i64,
    /// Shared UTC instant used by both email-verification proof paths to
    /// decide when case-insensitive hex compatibility is allowed. `None` is
    /// accepted for local development and tests; production startup requires
    /// this value to be configured explicitly.
    pub email_verification_hex_cutover_at: Option<DateTime<Utc>>,
    /// Whether Google OAuth is enabled. When `false` (default), the
    /// OAuth endpoints return a controlled error and the API boots
    /// normally even without Google credentials.
    pub google_oauth_enabled: bool,
    /// Google OAuth 2.0 client ID from the Google Cloud Console.
    /// Must be set when `google_oauth_enabled` is `true`.
    pub google_client_id: String,
    /// Google OAuth 2.0 client secret from the Google Cloud Console.
    /// Must be set when `google_oauth_enabled` is `true`.
    /// Never logged or serialized.
    pub google_client_secret: String,
    /// Redirect URL registered with Google. Defaults to the local
    /// callback endpoint. Must be set when `google_oauth_enabled` is `true`.
    pub google_oauth_redirect_url: String,
    /// Dedicated callback URL for the session-bound sensitive Google
    /// reauthentication flow. It must not share ordinary login callback
    /// semantics in production.
    pub google_sensitive_reauth_redirect_url: String,
    /// OIDC discovery endpoint. The default is the pinned Google endpoint;
    /// a local HTTP endpoint is accepted only in development so the real
    /// Web/BFF flow can use the deterministic provider fixture.
    pub google_oidc_discovery_url: String,
    /// UserInfo endpoint paired with the configured OIDC discovery document.
    /// Local overrides are development-only and are rejected in production.
    pub google_oauth_userinfo_url: String,
    /// Key used to encrypt/decrypt TOTP secrets at rest.
    /// Defaults to an empty string (no encryption) in development;
    /// must be set to a strong random value in production.
    /// Never logged or serialized.
    pub totp_encryption_key: String,
    /// Dedicated AES-256-GCM key for durable email payloads; never shared with TOTP.
    pub email_outbox_encryption_key: Sensitive<String>,
    /// TTL for TOTP challenge tokens in seconds (default: 300 = 5 minutes).
    /// Determines how long a user has to complete 2FA after authenticating
    /// with their primary method.
    pub totp_challenge_ttl_seconds: i64,
    /// Issuer name displayed in authenticator apps (e.g. Google Authenticator).
    pub totp_issuer: String,
    /// Whether the OpenAPI JSON endpoint (/api-docs/openapi.json) is enabled.
    pub openapi_enabled: bool,
    /// Whether the Swagger UI at /docs is enabled.
    /// Ignored when `openapi_enabled` is `false`.
    pub openapi_swagger_ui_enabled: bool,
    /// Email delivery provider: `disabled` | `log` | `smtp` (normalized
    /// to lowercase at load time; unknown values are rejected with a
    /// [`ConfigError`]).
    pub email_provider: String,
    /// Sender address used in the `From` header. Required when
    /// `email_provider` is `log` or `smtp`.
    pub email_from: String,
    /// Optional display name for the `From` header. Trimmed at load
    /// time; empty/whitespace-only values become `None`.
    pub email_from_name: Option<String>,
    /// SMTP relay hostname. Required when `email_provider` is `smtp`.
    pub smtp_host: String,
    /// SMTP relay port (default 587).
    pub smtp_port: u16,
    /// SMTP username. Empty means no SMTP authentication.
    pub smtp_user: String,
    /// SMTP password, wrapped in [`Sensitive`] so the derived `Debug`
    /// on `AppConfig` never prints it. Never logged or serialized.
    pub smtp_pass: Sensitive<String>,
    /// TLS mode for SMTP: `true` = implicit TLS (port 465 style),
    /// `false` = STARTTLS (port 587 style).
    pub smtp_secure: bool,
    /// Trusted client-IP extraction policy for BFF-originated requests.
    pub client_ip: ClientIpConfig,
}

impl AppConfig {
    /// Loads configuration from the process environment, applying the
    /// documented defaults when a variable is absent.
    ///
    /// Call [`dotenvy::dotenv()`] (or its `.ok()` variant) **before**
    /// invoking this function so `.env` values are visible to `std::env`.
    pub fn from_env() -> Result<Self, ConfigError> {
        let app_env = read_app_env()?;
        let client_ip = read_client_ip_config(&app_env)?;

        Ok(Self {
            app_host: read_string(ENV_APP_HOST, DEFAULT_APP_HOST.to_string())?,
            app_port: read_u16(ENV_APP_PORT, DEFAULT_APP_PORT)?,
            app_env,
            api_name: read_string(ENV_API_NAME, DEFAULT_API_NAME.to_string())?,
            api_source_fingerprint: read_api_source_fingerprint()?,
            cors_allowed_origins: read_string(
                ENV_CORS_ALLOWED_ORIGINS,
                DEFAULT_CORS_ALLOWED_ORIGINS.to_string(),
            )?,
            database_url: read_string(ENV_DATABASE_URL, DEFAULT_DATABASE_URL.to_string())?,
            jwt_access_secret: read_string(
                ENV_JWT_ACCESS_SECRET,
                DEFAULT_JWT_ACCESS_SECRET.to_string(),
            )?,
            access_token_ttl_seconds: read_i64(
                ENV_ACCESS_TOKEN_TTL_SECONDS,
                DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
            )?,
            refresh_token_ttl_days: read_i64(
                ENV_REFRESH_TOKEN_TTL_DAYS,
                DEFAULT_REFRESH_TOKEN_TTL_DAYS,
            )?,
            redis_enabled: read_bool(ENV_REDIS_ENABLED, DEFAULT_REDIS_ENABLED)?,
            redis_url: read_string(ENV_REDIS_URL, DEFAULT_REDIS_URL.to_string())?,
            redis_connect_timeout_ms: read_u64(
                ENV_REDIS_CONNECT_TIMEOUT_MS,
                DEFAULT_REDIS_CONNECT_TIMEOUT_MS,
            )?,
            turnstile_enabled: read_bool(ENV_TURNSTILE_ENABLED, DEFAULT_TURNSTILE_ENABLED)?,
            turnstile_secret_key: read_string(
                ENV_TURNSTILE_SECRET_KEY,
                DEFAULT_TURNSTILE_SECRET_KEY.to_string(),
            )?,
            turnstile_verify_url: read_string(
                ENV_TURNSTILE_VERIFY_URL,
                DEFAULT_TURNSTILE_VERIFY_URL.to_string(),
            )?,
            password_reset_token_ttl_minutes: read_i64(
                ENV_PASSWORD_RESET_TOKEN_TTL_MINUTES,
                DEFAULT_PASSWORD_RESET_TOKEN_TTL_MINUTES,
            )?,
            email_verification_hex_cutover_at: read_optional_utc_datetime(
                ENV_EMAIL_VERIFICATION_HEX_CUTOVER_AT,
            )?,
            google_oauth_enabled: read_bool(
                ENV_GOOGLE_OAUTH_ENABLED,
                DEFAULT_GOOGLE_OAUTH_ENABLED,
            )?,
            google_client_id: read_string(
                ENV_GOOGLE_CLIENT_ID,
                DEFAULT_GOOGLE_CLIENT_ID.to_string(),
            )?,
            google_client_secret: read_string(
                ENV_GOOGLE_CLIENT_SECRET,
                DEFAULT_GOOGLE_CLIENT_SECRET.to_string(),
            )?,
            google_oauth_redirect_url: read_string(
                ENV_GOOGLE_OAUTH_REDIRECT_URL,
                DEFAULT_GOOGLE_OAUTH_REDIRECT_URL.to_string(),
            )?,
            google_sensitive_reauth_redirect_url: read_string(
                ENV_GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL,
                DEFAULT_GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL.to_string(),
            )?,
            google_oidc_discovery_url: read_string(
                ENV_GOOGLE_OIDC_DISCOVERY_URL,
                DEFAULT_GOOGLE_OIDC_DISCOVERY_URL.to_string(),
            )?,
            google_oauth_userinfo_url: read_string(
                ENV_GOOGLE_OAUTH_USERINFO_URL,
                DEFAULT_GOOGLE_OAUTH_USERINFO_URL.to_string(),
            )?,
            totp_encryption_key: read_string(
                ENV_TOTP_ENCRYPTION_KEY,
                DEFAULT_TOTP_ENCRYPTION_KEY.to_string(),
            )?,
            email_outbox_encryption_key: Sensitive::new(read_string(
                ENV_EMAIL_OUTBOX_ENCRYPTION_KEY,
                DEFAULT_EMAIL_OUTBOX_ENCRYPTION_KEY.to_string(),
            )?),
            totp_challenge_ttl_seconds: read_i64(
                ENV_TOTP_CHALLENGE_TTL_SECONDS,
                DEFAULT_TOTP_CHALLENGE_TTL_SECONDS,
            )?,
            totp_issuer: read_string(ENV_TOTP_ISSUER, DEFAULT_TOTP_ISSUER.to_string())?,
            openapi_enabled: read_bool(ENV_OPENAPI_ENABLED, DEFAULT_OPENAPI_ENABLED)?,
            openapi_swagger_ui_enabled: read_bool(
                ENV_OPENAPI_SWAGGER_UI_ENABLED,
                DEFAULT_OPENAPI_SWAGGER_UI_ENABLED,
            )?,
            email_provider: read_email_provider(
                ENV_EMAIL_PROVIDER,
                DEFAULT_EMAIL_PROVIDER.to_string(),
            )?,
            email_from: read_string(ENV_EMAIL_FROM, DEFAULT_EMAIL_FROM.to_string())?,
            email_from_name: read_email_from_name(
                ENV_EMAIL_FROM_NAME,
                DEFAULT_EMAIL_FROM_NAME.to_string(),
            )?,
            smtp_host: read_string(ENV_SMTP_HOST, DEFAULT_SMTP_HOST.to_string())?,
            smtp_port: read_u16(ENV_SMTP_PORT, DEFAULT_SMTP_PORT)?,
            smtp_user: read_string(ENV_SMTP_USER, DEFAULT_SMTP_USER.to_string())?,
            smtp_pass: Sensitive::new(read_string(ENV_SMTP_PASS, DEFAULT_SMTP_PASS.to_string())?),
            smtp_secure: read_bool(ENV_SMTP_SECURE, DEFAULT_SMTP_SECURE)?,
            client_ip,
        })
    }

    pub fn validate_production(&self) -> Result<(), ConfigError> {
        validate_app_env(&self.app_env)?;

        validate_oidc_endpoint_overrides(self)?;

        self.client_ip
            .validate_for_environment(&self.app_env)
            .map_err(client_ip_config_error)?;

        crate::common::crypto::outbox::parse_key(self.email_outbox_encryption_key.expose())
            .map_err(|error| ConfigError::InvalidValue {
                var: ENV_EMAIL_OUTBOX_ENCRYPTION_KEY,
                reason: error.to_string(),
            })?;
        if self.app_env != "development"
            && self.email_outbox_encryption_key.expose() == DEFAULT_EMAIL_OUTBOX_ENCRYPTION_KEY
        {
            return Err(ConfigError::InvalidValue {
                var: ENV_EMAIL_OUTBOX_ENCRYPTION_KEY,
                reason: "must be a unique random key outside development".to_string(),
            });
        }
        if !self.totp_encryption_key.is_empty()
            && self.email_outbox_encryption_key.expose() == &self.totp_encryption_key
        {
            return Err(ConfigError::InvalidValue {
                var: ENV_EMAIL_OUTBOX_ENCRYPTION_KEY,
                reason: "must not reuse TOTP_ENCRYPTION_KEY".to_string(),
            });
        }

        if self.app_env != "production" {
            return Ok(());
        }

        if self.email_verification_hex_cutover_at.is_none() {
            return Err(ConfigError::InvalidValue {
                var: ENV_EMAIL_VERIFICATION_HEX_CUTOVER_AT,
                reason: "must be set to an RFC3339 UTC timestamp in production".to_string(),
            });
        }

        if self.openapi_enabled {
            return Err(ConfigError::InvalidValue {
                var: ENV_OPENAPI_ENABLED,
                reason: "must be false in production; expose documentation only through a separately protected route"
                    .to_string(),
            });
        }
        if self.openapi_swagger_ui_enabled {
            return Err(ConfigError::InvalidValue {
                var: ENV_OPENAPI_SWAGGER_UI_ENABLED,
                reason: "must be false in production; expose documentation only through a separately protected route"
                    .to_string(),
            });
        }

        validate_production_google_oauth(self)?;

        if self.api_source_fingerprint == DEFAULT_API_SOURCE_FINGERPRINT {
            return Err(ConfigError::InvalidValue {
                var: ENV_API_SOURCE_FINGERPRINT,
                reason: "must be a verified build fingerprint in production".to_string(),
            });
        }
        if !is_valid_api_source_fingerprint(&self.api_source_fingerprint) {
            return Err(ConfigError::InvalidValue {
                var: ENV_API_SOURCE_FINGERPRINT,
                reason: "must be a 64-character lowercase SHA-256 fingerprint".to_string(),
            });
        }

        if self.jwt_access_secret.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                var: ENV_JWT_ACCESS_SECRET,
                reason: "is empty or whitespace-only — set a strong random string (min 32 bytes)"
                    .to_string(),
            });
        }
        if self.jwt_access_secret == DEFAULT_JWT_ACCESS_SECRET {
            return Err(ConfigError::InvalidValue {
                var: ENV_JWT_ACCESS_SECRET,
                reason: "is still set to the development default — set a unique strong random string (min 32 bytes)"
                    .to_string(),
            });
        }
        let jwt_secret_bytes = self.jwt_access_secret.as_bytes();
        let jwt_secret_len = jwt_secret_bytes.len();
        if jwt_secret_len < 32 {
            return Err(ConfigError::InvalidValue {
                var: ENV_JWT_ACCESS_SECRET,
                reason: format!("must be at least 32 bytes long (got {jwt_secret_len})"),
            });
        }

        if self.totp_encryption_key.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                var: ENV_TOTP_ENCRYPTION_KEY,
                reason: "is empty or whitespace-only — set a 64-character hex string (32 bytes)"
                    .to_string(),
            });
        }
        if let Err(error) =
            crate::common::crypto::totp::parse_totp_key_hex(&self.totp_encryption_key)
        {
            return Err(ConfigError::InvalidValue {
                var: ENV_TOTP_ENCRYPTION_KEY,
                reason: error.to_string(),
            });
        }

        if let Err(error) =
            crate::common::crypto::outbox::parse_key(self.email_outbox_encryption_key.expose())
        {
            return Err(ConfigError::InvalidValue {
                var: ENV_EMAIL_OUTBOX_ENCRYPTION_KEY,
                reason: error.to_string(),
            });
        }

        if self.turnstile_enabled && self.turnstile_secret_key.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                var: ENV_TURNSTILE_SECRET_KEY,
                reason: "is empty or whitespace-only but TURNSTILE_ENABLED=true — set a Turnstile secret key"
                    .to_string(),
            });
        }

        if self.turnstile_enabled && self.turnstile_verify_url != DEFAULT_TURNSTILE_VERIFY_URL {
            return Err(ConfigError::InvalidValue {
                var: ENV_TURNSTILE_VERIFY_URL,
                reason: format!(
                    "must exactly equal the approved HTTPS Cloudflare Siteverify endpoint ({DEFAULT_TURNSTILE_VERIFY_URL}) in production"
                ),
            });
        }

        Ok(())
    }

    /// Splits `cors_allowed_origins` on `,` and trims whitespace.
    ///
    /// Empty entries are dropped so trailing commas in
    /// `CORS_ALLOWED_ORIGINS` do not produce blank `HeaderValue`s.
    pub fn cors_origin_list(&self) -> Vec<&str> {
        self.cors_allowed_origins
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    }

    /// Convenience for the `host:port` string passed to
    /// `tokio::net::TcpListener::bind`.
    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.app_host, self.app_port)
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            app_host: DEFAULT_APP_HOST.to_string(),
            app_port: DEFAULT_APP_PORT,
            app_env: DEFAULT_APP_ENV.to_string(),
            api_name: DEFAULT_API_NAME.to_string(),
            api_source_fingerprint: DEFAULT_API_SOURCE_FINGERPRINT.to_string(),
            cors_allowed_origins: DEFAULT_CORS_ALLOWED_ORIGINS.to_string(),
            database_url: DEFAULT_DATABASE_URL.to_string(),
            jwt_access_secret: DEFAULT_JWT_ACCESS_SECRET.to_string(),
            access_token_ttl_seconds: DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
            refresh_token_ttl_days: DEFAULT_REFRESH_TOKEN_TTL_DAYS,
            redis_enabled: DEFAULT_REDIS_ENABLED,
            redis_url: DEFAULT_REDIS_URL.to_string(),
            redis_connect_timeout_ms: DEFAULT_REDIS_CONNECT_TIMEOUT_MS,
            turnstile_enabled: DEFAULT_TURNSTILE_ENABLED,
            turnstile_secret_key: DEFAULT_TURNSTILE_SECRET_KEY.to_string(),
            turnstile_verify_url: DEFAULT_TURNSTILE_VERIFY_URL.to_string(),
            password_reset_token_ttl_minutes: DEFAULT_PASSWORD_RESET_TOKEN_TTL_MINUTES,
            email_verification_hex_cutover_at: None,
            google_oauth_enabled: DEFAULT_GOOGLE_OAUTH_ENABLED,
            google_client_id: DEFAULT_GOOGLE_CLIENT_ID.to_string(),
            google_client_secret: DEFAULT_GOOGLE_CLIENT_SECRET.to_string(),
            google_oauth_redirect_url: DEFAULT_GOOGLE_OAUTH_REDIRECT_URL.to_string(),
            google_sensitive_reauth_redirect_url: DEFAULT_GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL
                .to_string(),
            google_oidc_discovery_url: DEFAULT_GOOGLE_OIDC_DISCOVERY_URL.to_string(),
            google_oauth_userinfo_url: DEFAULT_GOOGLE_OAUTH_USERINFO_URL.to_string(),
            totp_encryption_key: DEFAULT_TOTP_ENCRYPTION_KEY.to_string(),
            email_outbox_encryption_key: Sensitive::new(
                DEFAULT_EMAIL_OUTBOX_ENCRYPTION_KEY.to_string(),
            ),
            totp_challenge_ttl_seconds: DEFAULT_TOTP_CHALLENGE_TTL_SECONDS,
            totp_issuer: DEFAULT_TOTP_ISSUER.to_string(),
            openapi_enabled: DEFAULT_OPENAPI_ENABLED,
            openapi_swagger_ui_enabled: DEFAULT_OPENAPI_SWAGGER_UI_ENABLED,
            email_provider: DEFAULT_EMAIL_PROVIDER.to_string(),
            email_from: DEFAULT_EMAIL_FROM.to_string(),
            email_from_name: None,
            smtp_host: DEFAULT_SMTP_HOST.to_string(),
            smtp_port: DEFAULT_SMTP_PORT,
            smtp_user: DEFAULT_SMTP_USER.to_string(),
            smtp_pass: Sensitive::new(DEFAULT_SMTP_PASS.to_string()),
            smtp_secure: DEFAULT_SMTP_SECURE,
            client_ip: ClientIpConfig::local_development(),
        }
    }
}

/// Errors produced while parsing the environment into [`AppConfig`].
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// `APP_PORT` was present but could not be parsed as `u16`.
    #[error("invalid value for {var}: {source}")]
    ParseInt {
        var: &'static str,
        #[source]
        source: std::num::ParseIntError,
    },
    #[error("invalid value for {var}: {source}")]
    ParseBool {
        var: &'static str,
        #[source]
        source: std::str::ParseBoolError,
    },
    /// The environment variable contained bytes that were not valid
    /// Unicode (returned by `std::env::VarError::NotUnicode`). The
    /// original bytes are preserved for diagnostics.
    #[error("{var} contains invalid Unicode data: {value:?}")]
    InvalidUnicode {
        var: &'static str,
        value: std::ffi::OsString,
    },
    /// The value parsed as text but failed domain validation (e.g. an
    /// unknown `EMAIL_PROVIDER` or an over-long `EMAIL_FROM_NAME`).
    #[error("invalid value for {var}: {reason}")]
    InvalidValue { var: &'static str, reason: String },
}

impl From<ConfigError> for AppError {
    fn from(err: ConfigError) -> Self {
        AppError::Config(err.to_string())
    }
}

fn read_string(var: &'static str, default: String) -> Result<String, ConfigError> {
    match env::var(var) {
        Ok(value) => Ok(value),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(value)) => Err(ConfigError::InvalidUnicode { var, value }),
    }
}

fn read_api_source_fingerprint() -> Result<String, ConfigError> {
    let value = read_string(
        ENV_API_SOURCE_FINGERPRINT,
        DEFAULT_API_SOURCE_FINGERPRINT.to_string(),
    )?;

    if value == DEFAULT_API_SOURCE_FINGERPRINT || is_valid_api_source_fingerprint(&value) {
        return Ok(value);
    }

    Err(ConfigError::InvalidValue {
        var: ENV_API_SOURCE_FINGERPRINT,
        reason: "must be unknown or a 64-character lowercase SHA-256 fingerprint".to_string(),
    })
}

fn is_valid_api_source_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn read_client_ip_config(app_env: &str) -> Result<ClientIpConfig, ConfigError> {
    let mode = read_string(ENV_CLIENT_IP_MODE, DEFAULT_CLIENT_IP_MODE.to_string())?;
    let trusted_cidrs = read_string(ENV_TRUSTED_BFF_CIDRS, DEFAULT_TRUSTED_BFF_CIDRS.to_string())?;

    ClientIpConfig::from_env_values(&mode, &trusted_cidrs, app_env).map_err(client_ip_config_error)
}

fn client_ip_config_error(error: ClientIpConfigError) -> ConfigError {
    let var = match &error {
        ClientIpConfigError::InvalidMode { .. }
        | ClientIpConfigError::LocalDevelopmentOutsideDevelopment { .. } => ENV_CLIENT_IP_MODE,
        ClientIpConfigError::InvalidCidr { .. } | ClientIpConfigError::EmptyTrustedCidrs => {
            ENV_TRUSTED_BFF_CIDRS
        }
    };
    ConfigError::InvalidValue {
        var,
        reason: error.to_string(),
    }
}

fn read_u16(var: &'static str, default: u16) -> Result<u16, ConfigError> {
    match env::var(var) {
        Ok(value) => value
            .parse::<u16>()
            .map_err(|source| ConfigError::ParseInt { var, source }),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(value)) => Err(ConfigError::InvalidUnicode { var, value }),
    }
}

fn read_i64(var: &'static str, default: i64) -> Result<i64, ConfigError> {
    match env::var(var) {
        Ok(value) => value
            .parse::<i64>()
            .map_err(|source| ConfigError::ParseInt { var, source }),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(value)) => Err(ConfigError::InvalidUnicode { var, value }),
    }
}

fn read_bool(var: &'static str, default: bool) -> Result<bool, ConfigError> {
    match env::var(var) {
        Ok(value) => value
            .parse::<bool>()
            .map_err(|source| ConfigError::ParseBool { var, source }),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(value)) => Err(ConfigError::InvalidUnicode { var, value }),
    }
}

fn read_u64(var: &'static str, default: u64) -> Result<u64, ConfigError> {
    match env::var(var) {
        Ok(value) => value
            .parse::<u64>()
            .map_err(|source| ConfigError::ParseInt { var, source }),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(value)) => Err(ConfigError::InvalidUnicode { var, value }),
    }
}

/// Reads an optional RFC3339 timestamp and normalizes it to UTC. The
/// migration deliberately requires an explicit UTC instant when configured;
/// accepting local-offset values would make operational cutover comparisons
/// harder to audit across instances.
fn read_optional_utc_datetime(var: &'static str) -> Result<Option<DateTime<Utc>>, ConfigError> {
    match env::var(var) {
        Ok(value) => {
            let value = value.trim();
            if value.is_empty() {
                return Err(ConfigError::InvalidValue {
                    var,
                    reason: "must be a non-empty RFC3339 UTC timestamp".to_string(),
                });
            }

            let parsed =
                DateTime::parse_from_rfc3339(value).map_err(|error| ConfigError::InvalidValue {
                    var,
                    reason: format!("must be an RFC3339 UTC timestamp: {error}"),
                })?;

            if parsed.offset().local_minus_utc() != 0 {
                return Err(ConfigError::InvalidValue {
                    var,
                    reason: "must use UTC (the Z suffix or a zero offset)".to_string(),
                });
            }

            Ok(Some(parsed.with_timezone(&Utc)))
        }
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(value)) => Err(ConfigError::InvalidUnicode { var, value }),
    }
}

fn read_app_env() -> Result<String, ConfigError> {
    let value = read_string(ENV_APP_ENV, DEFAULT_APP_ENV.to_string())?;
    validate_app_env(&value)?;
    Ok(value)
}

fn validate_app_env(value: &str) -> Result<(), ConfigError> {
    if DOCUMENTED_APP_ENVS.contains(&value) {
        return Ok(());
    }

    Err(ConfigError::InvalidValue {
        var: ENV_APP_ENV,
        reason: format!(
            "must be exactly one of: {} (surrounding whitespace is not accepted)",
            DOCUMENTED_APP_ENVS.join(", ")
        ),
    })
}

/// Validates the optional local OIDC provider wiring before any network
/// bootstrap happens. The runtime provider is still called
/// `GoogleOidcProvider` because it implements the existing Google OAuth
/// contract, but a development-only local issuer is useful for exercising
/// the real Web -> BFF -> AuthServer callback without Google credentials.
///
/// Production is deliberately stricter than merely rejecting an HTTP URL:
/// both endpoint values must remain the pinned Google defaults, even when
/// Google OAuth is disabled. That prevents a stale local override from being
/// carried into a later production enablement.
fn validate_oidc_endpoint_overrides(config: &AppConfig) -> Result<(), ConfigError> {
    let discovery_is_default =
        config.google_oidc_discovery_url.trim() == DEFAULT_GOOGLE_OIDC_DISCOVERY_URL;
    let userinfo_is_default =
        config.google_oauth_userinfo_url.trim() == DEFAULT_GOOGLE_OAUTH_USERINFO_URL;

    if config.app_env == "production" {
        if !discovery_is_default {
            return Err(ConfigError::InvalidValue {
                var: ENV_GOOGLE_OIDC_DISCOVERY_URL,
                reason: "must equal the pinned Google discovery endpoint in production".to_string(),
            });
        }
        if !userinfo_is_default {
            return Err(ConfigError::InvalidValue {
                var: ENV_GOOGLE_OAUTH_USERINFO_URL,
                reason: "must equal the pinned Google UserInfo endpoint in production".to_string(),
            });
        }
        return Ok(());
    }

    if discovery_is_default && userinfo_is_default {
        return Ok(());
    }

    if config.app_env != "development" {
        return Err(ConfigError::InvalidValue {
            var: if !discovery_is_default {
                ENV_GOOGLE_OIDC_DISCOVERY_URL
            } else {
                ENV_GOOGLE_OAUTH_USERINFO_URL
            },
            reason: "local OIDC endpoint overrides are allowed only when APP_ENV=development"
                .to_string(),
        });
    }

    validate_local_oidc_endpoint(
        ENV_GOOGLE_OIDC_DISCOVERY_URL,
        &config.google_oidc_discovery_url,
    )?;
    validate_local_oidc_endpoint(
        ENV_GOOGLE_OAUTH_USERINFO_URL,
        &config.google_oauth_userinfo_url,
    )?;
    Ok(())
}

fn validate_local_oidc_endpoint(var: &'static str, value: &str) -> Result<(), ConfigError> {
    let parsed = reqwest::Url::parse(value.trim()).map_err(|error| ConfigError::InvalidValue {
        var,
        reason: format!("must be a valid local HTTP URL: {error}"),
    })?;

    if parsed.scheme() != "http" {
        return Err(ConfigError::InvalidValue {
            var,
            reason: "development OIDC overrides must use HTTP on a local provider host".to_string(),
        });
    }

    let host = parsed.host_str().unwrap_or_default();
    if !is_local_oidc_host(host) {
        return Err(ConfigError::InvalidValue {
            var,
            reason: "development OIDC overrides must use localhost, a loopback address, or the Podman host gateway"
                .to_string(),
        });
    }

    Ok(())
}

fn is_local_oidc_host(host: &str) -> bool {
    use std::net::IpAddr;

    if let Ok(address) = host.parse::<IpAddr>() {
        return address.is_loopback();
    }

    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized == "host.containers.internal"
        || normalized == "host.docker.internal"
        || normalized == "local-oauth-provider"
}

fn validate_production_google_oauth(config: &AppConfig) -> Result<(), ConfigError> {
    if !config.google_oauth_enabled {
        return Ok(());
    }

    if config.google_client_id.trim().is_empty() {
        return Err(ConfigError::InvalidValue {
            var: ENV_GOOGLE_CLIENT_ID,
            reason: "must be non-empty after trimming when GOOGLE_OAUTH_ENABLED=true".to_string(),
        });
    }
    if config.google_client_secret.trim().is_empty() {
        return Err(ConfigError::InvalidValue {
            var: ENV_GOOGLE_CLIENT_SECRET,
            reason: "must be non-empty after trimming when GOOGLE_OAUTH_ENABLED=true".to_string(),
        });
    }

    validate_production_google_redirect(
        ENV_GOOGLE_OAUTH_REDIRECT_URL,
        &config.google_oauth_redirect_url,
    )?;
    validate_production_google_redirect(
        ENV_GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL,
        &config.google_sensitive_reauth_redirect_url,
    )
}

fn validate_production_google_redirect(var: &'static str, value: &str) -> Result<(), ConfigError> {
    let redirect_url = value.trim();
    if redirect_url.is_empty() {
        return Err(ConfigError::InvalidValue {
            var,
            reason: "must be non-empty when GOOGLE_OAUTH_ENABLED=true".to_string(),
        });
    }

    let parsed_url =
        reqwest::Url::parse(redirect_url).map_err(|error| ConfigError::InvalidValue {
            var,
            reason: format!("must be a valid HTTPS URL: {error}"),
        })?;

    if parsed_url.scheme() != "https" {
        return Err(ConfigError::InvalidValue {
            var,
            reason: "must use HTTPS in production".to_string(),
        });
    }

    let host = parsed_url
        .host_str()
        .ok_or_else(|| ConfigError::InvalidValue {
            var,
            reason: "must include a public hostname in production".to_string(),
        })?;

    if is_development_hostname(host) {
        return Err(ConfigError::InvalidValue {
            var,
            reason:
                "must not use a localhost, loopback, private, or development hostname in production"
                    .to_string(),
        });
    }

    Ok(())
}

fn is_development_hostname(host: &str) -> bool {
    use std::net::IpAddr;

    if let Ok(address) = host.parse::<IpAddr>() {
        return match address {
            IpAddr::V4(address) => {
                address.is_loopback()
                    || address.is_private()
                    || address.is_link_local()
                    || address.is_unspecified()
            }
            IpAddr::V6(address) => {
                address.is_loopback()
                    || address.is_unique_local()
                    || address.is_unicast_link_local()
                    || address.is_unspecified()
            }
        };
    }

    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "local"
        || host.ends_with(".local")
        || host == "dev"
        || host.starts_with("dev.")
        || host.ends_with(".dev")
        || host == "development"
        || host.starts_with("development.")
        || host.ends_with(".development")
        || host == "test"
        || host.ends_with(".test")
}

/// Reads `EMAIL_PROVIDER`, normalizing case and surrounding whitespace
/// and rejecting unknown values so a typo fails fast at boot instead of
/// silently disabling (or enabling) delivery.
fn read_email_provider(var: &'static str, default: String) -> Result<String, ConfigError> {
    let raw = read_string(var, default)?;
    match EmailProvider::parse(&raw) {
        Some(provider) => Ok(provider.as_str().to_string()),
        None => Err(ConfigError::InvalidValue {
            var,
            reason: format!("unknown email provider {raw:?}; expected one of: disabled, log, smtp"),
        }),
    }
}

/// Reads `EMAIL_FROM_NAME`: trimmed, `None` when empty or
/// whitespace-only, and rejected when longer than
/// [`MAX_EMAIL_FROM_NAME_LEN`] characters.
fn read_email_from_name(var: &'static str, default: String) -> Result<Option<String>, ConfigError> {
    let raw = read_string(var, default)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_EMAIL_FROM_NAME_LEN {
        return Err(ConfigError::InvalidValue {
            var,
            reason: format!("must be at most {MAX_EMAIL_FROM_NAME_LEN} characters"),
        });
    }
    Ok(Some(trimmed.to_string()))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::sync::{Mutex, MutexGuard};

    use super::*;

    static AUTH_CLIENT_IP_ENV_LOCK: Mutex<()> = Mutex::new(());

    struct AuthClientIpEnvironmentGuard {
        _lock: MutexGuard<'static, ()>,
        originals: [(&'static str, Option<OsString>); 3],
    }

    impl AuthClientIpEnvironmentGuard {
        fn acquire() -> Self {
            let lock = AUTH_CLIENT_IP_ENV_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let names = [ENV_APP_ENV, ENV_CLIENT_IP_MODE, ENV_TRUSTED_BFF_CIDRS];
            let originals = names.map(|name| (name, std::env::var_os(name)));
            Self {
                _lock: lock,
                originals,
            }
        }
    }

    impl Drop for AuthClientIpEnvironmentGuard {
        fn drop(&mut self) {
            for (name, value) in &self.originals {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }

    // ── Redis config parsing ──────────────────────────────────────

    #[test]
    fn default_redis_is_disabled() {
        let config = AppConfig::default();
        assert!(!config.redis_enabled, "Redis must be disabled by default");
        assert_eq!(config.redis_url, DEFAULT_REDIS_URL);
        assert_eq!(
            config.redis_connect_timeout_ms,
            DEFAULT_REDIS_CONNECT_TIMEOUT_MS
        );
    }

    #[test]
    fn read_bool_true() {
        std::env::set_var("__TEST_REDIS_ENABLED", "true");
        let result = read_bool("__TEST_REDIS_ENABLED", false);
        std::env::remove_var("__TEST_REDIS_ENABLED");
        assert!(result.unwrap());
    }

    #[test]
    fn read_bool_false() {
        std::env::set_var("__TEST_REDIS_ENABLED", "false");
        let result = read_bool("__TEST_REDIS_ENABLED", true);
        std::env::remove_var("__TEST_REDIS_ENABLED");
        assert!(!result.unwrap());
    }

    #[test]
    fn read_bool_missing_returns_default() {
        let result = read_bool("__TEST_REDIS_MISSING_KEY", true);
        assert!(result.unwrap());
    }

    #[test]
    fn read_bool_invalid_value_is_error() {
        std::env::set_var("__TEST_REDIS_BAD", "notabool");
        let result = read_bool("__TEST_REDIS_BAD", false);
        std::env::remove_var("__TEST_REDIS_BAD");
        assert!(result.is_err());
    }

    #[test]
    fn read_u64_parses_correctly() {
        std::env::set_var("__TEST_REDIS_TIMEOUT", "5000");
        let result = read_u64("__TEST_REDIS_TIMEOUT", 2000);
        std::env::remove_var("__TEST_REDIS_TIMEOUT");
        assert_eq!(result.unwrap(), 5000);
    }

    #[test]
    fn read_u64_missing_returns_default() {
        let result = read_u64("__TEST_REDIS_MISSING", 2000);
        assert_eq!(result.unwrap(), 2000);
    }

    #[test]
    fn read_u64_invalid_value_is_error() {
        std::env::set_var("__TEST_REDIS_BAD_NUM", "notanumber");
        let result = read_u64("__TEST_REDIS_BAD_NUM", 2000);
        std::env::remove_var("__TEST_REDIS_BAD_NUM");
        assert!(result.is_err());
    }

    // ── Email-verification cutover config parsing ─────────────────

    #[test]
    fn email_verification_cutover_parses_as_utc() {
        std::env::set_var("__TEST_EMAIL_VERIFICATION_CUTOVER", "2030-01-01T00:00:00Z");
        let result = read_optional_utc_datetime("__TEST_EMAIL_VERIFICATION_CUTOVER");
        std::env::remove_var("__TEST_EMAIL_VERIFICATION_CUTOVER");

        assert_eq!(
            result.unwrap().unwrap(),
            DateTime::parse_from_rfc3339("2030-01-01T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc)
        );
    }

    #[test]
    fn email_verification_cutover_rejects_non_utc_offsets() {
        std::env::set_var(
            "__TEST_EMAIL_VERIFICATION_CUTOVER_OFFSET",
            "2030-01-01T01:00:00+01:00",
        );
        let result = read_optional_utc_datetime("__TEST_EMAIL_VERIFICATION_CUTOVER_OFFSET");
        std::env::remove_var("__TEST_EMAIL_VERIFICATION_CUTOVER_OFFSET");

        assert!(matches!(result, Err(ConfigError::InvalidValue { .. })));
    }

    // ── Turnstile config parsing ──────────────────────────────────

    #[test]
    fn default_turnstile_is_disabled() {
        let config = AppConfig::default();
        assert!(
            !config.turnstile_enabled,
            "Turnstile must be disabled by default"
        );
        assert_eq!(config.turnstile_secret_key, "");
        assert_eq!(config.turnstile_verify_url, DEFAULT_TURNSTILE_VERIFY_URL);
    }

    #[test]
    fn turnstile_enabled_via_env() {
        std::env::set_var("__TEST_TURNSTILE_ENABLED", "true");
        let result = read_bool("__TEST_TURNSTILE_ENABLED", false);
        std::env::remove_var("__TEST_TURNSTILE_ENABLED");
        assert!(result.unwrap());
    }

    #[test]
    fn turnstile_secret_key_via_env() {
        std::env::set_var(
            "__TEST_TURNSTILE_SECRET",
            "1x0000000000000000000000000000000AA",
        );
        let result = read_string(
            "__TEST_TURNSTILE_SECRET",
            DEFAULT_TURNSTILE_SECRET_KEY.to_string(),
        );
        std::env::remove_var("__TEST_TURNSTILE_SECRET");
        assert_eq!(result.unwrap(), "1x0000000000000000000000000000000AA");
    }

    #[test]
    fn turnstile_verify_url_custom_via_env() {
        std::env::set_var(
            "__TEST_TURNSTILE_URL",
            "https://example.com/turnstile/verify",
        );
        let result = read_string(
            "__TEST_TURNSTILE_URL",
            DEFAULT_TURNSTILE_VERIFY_URL.to_string(),
        );
        std::env::remove_var("__TEST_TURNSTILE_URL");
        assert_eq!(result.unwrap(), "https://example.com/turnstile/verify");
    }

    #[test]
    fn turnstile_verify_url_default_when_missing() {
        let result = read_string(
            "__TEST_TURNSTILE_MISSING",
            DEFAULT_TURNSTILE_VERIFY_URL.to_string(),
        );
        assert_eq!(result.unwrap(), DEFAULT_TURNSTILE_VERIFY_URL);
    }

    #[test]
    fn turnstile_secret_key_defaults_to_empty() {
        let result = read_string(
            "__TEST_TURNSTILE_MISSING_SECRET",
            DEFAULT_TURNSTILE_SECRET_KEY.to_string(),
        );
        assert_eq!(result.unwrap(), "");
    }

    // ── Google OAuth config parsing ────────────────────────────────

    #[test]
    fn default_google_oauth_is_disabled() {
        let config = AppConfig::default();
        assert!(
            !config.google_oauth_enabled,
            "Google OAuth must be disabled by default"
        );
        assert_eq!(config.google_client_id, "");
        assert_eq!(config.google_client_secret, "");
        assert_eq!(
            config.google_oauth_redirect_url,
            DEFAULT_GOOGLE_OAUTH_REDIRECT_URL
        );
    }

    #[test]
    fn google_oauth_enabled_via_env() {
        std::env::set_var("__TEST_GOOGLE_OAUTH_ENABLED", "true");
        let result = read_bool("__TEST_GOOGLE_OAUTH_ENABLED", false);
        std::env::remove_var("__TEST_GOOGLE_OAUTH_ENABLED");
        assert!(result.unwrap());
    }

    #[test]
    fn google_oauth_default_redirect_url() {
        let result = read_string(
            "__TEST_GOOGLE_REDIRECT_MISSING",
            DEFAULT_GOOGLE_OAUTH_REDIRECT_URL.to_string(),
        );
        assert_eq!(result.unwrap(), DEFAULT_GOOGLE_OAUTH_REDIRECT_URL);
    }

    #[test]
    fn google_oauth_disabled_allows_empty_credentials() {
        let config = AppConfig::default();
        assert!(!config.google_oauth_enabled);
        // When disabled, empty credentials are perfectly fine.
        assert_eq!(config.google_client_id, "");
        assert_eq!(config.google_client_secret, "");
        // Redirect URL still has a default.
        assert!(!config.google_oauth_redirect_url.is_empty());
    }

    #[test]
    fn google_oauth_client_id_via_env() {
        std::env::set_var(
            "__TEST_GOOGLE_CLIENT_ID",
            "test-client-id.apps.googleusercontent.com",
        );
        let result = read_string("__TEST_GOOGLE_CLIENT_ID", "".to_string());
        std::env::remove_var("__TEST_GOOGLE_CLIENT_ID");
        assert_eq!(result.unwrap(), "test-client-id.apps.googleusercontent.com");
    }

    // ── TOTP 2FA config parsing ───────────────────────────────────

    #[test]
    fn default_totp_config() {
        let config = AppConfig::default();
        assert_eq!(
            config.totp_encryption_key, "",
            "TOTP encryption key must default to empty"
        );
        assert_eq!(
            config.totp_challenge_ttl_seconds,
            DEFAULT_TOTP_CHALLENGE_TTL_SECONDS
        );
        assert_eq!(config.totp_issuer, DEFAULT_TOTP_ISSUER);
    }

    #[test]
    fn default_api_name_is_neutral() {
        let config = AppConfig::default();
        assert_eq!(config.api_name, DEFAULT_API_NAME);
    }

    #[test]
    fn totp_config_via_env() {
        std::env::set_var("__TEST_TOTP_KEY", "super-secret-encryption-key-32b!");
        std::env::set_var("__TEST_TOTP_TTL", "600");
        std::env::set_var("__TEST_TOTP_ISSUER", "MyCorp");

        let key = read_string("__TEST_TOTP_KEY", DEFAULT_TOTP_ENCRYPTION_KEY.to_string()).unwrap();
        let ttl = read_i64("__TEST_TOTP_TTL", DEFAULT_TOTP_CHALLENGE_TTL_SECONDS).unwrap();
        let issuer = read_string("__TEST_TOTP_ISSUER", DEFAULT_TOTP_ISSUER.to_string()).unwrap();

        std::env::remove_var("__TEST_TOTP_KEY");
        std::env::remove_var("__TEST_TOTP_TTL");
        std::env::remove_var("__TEST_TOTP_ISSUER");

        assert_eq!(key, "super-secret-encryption-key-32b!");
        assert_eq!(ttl, 600);
        assert_eq!(issuer, "MyCorp");
    }

    #[test]
    fn api_name_via_env() {
        std::env::set_var("__TEST_API_NAME", "New Product");
        let result = read_string("__TEST_API_NAME", DEFAULT_API_NAME.to_string());
        std::env::remove_var("__TEST_API_NAME");

        assert_eq!(result.unwrap(), "New Product");
    }

    #[test]
    fn api_source_fingerprint_defaults_to_unknown() {
        let config = AppConfig::default();
        let mut production_config = valid_production_config();
        production_config.api_source_fingerprint = DEFAULT_API_SOURCE_FINGERPRINT.to_string();

        assert_eq!(
            config.api_source_fingerprint,
            DEFAULT_API_SOURCE_FINGERPRINT
        );
        assert_invalid_value_for(production_config, ENV_API_SOURCE_FINGERPRINT);
    }

    #[test]
    fn api_source_fingerprint_accepts_lowercase_sha256() {
        let fingerprint = "a".repeat(64);

        assert!(is_valid_api_source_fingerprint(&fingerprint));
    }

    #[test]
    fn api_source_fingerprint_rejects_malformed_values() {
        for value in vec![
            String::new(),
            "A".repeat(64),
            "z".repeat(64),
            "a".repeat(63),
        ] {
            assert!(!is_valid_api_source_fingerprint(&value));
        }
    }

    #[test]
    fn totp_encryption_key_empty_allowed() {
        // The encryption key defaults to empty and is NOT validated at boot.
        let result = read_string(
            "__TEST_TOTP_MISSING_KEY",
            DEFAULT_TOTP_ENCRYPTION_KEY.to_string(),
        );
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "");
    }

    fn valid_production_config() -> AppConfig {
        AppConfig {
            app_env: "production".to_string(),
            jwt_access_secret: "a".repeat(32),
            api_source_fingerprint: "b".repeat(64),
            totp_encryption_key: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
            email_outbox_encryption_key: Sensitive::new(
                "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_string(),
            ),
            email_verification_hex_cutover_at: Some(
                DateTime::parse_from_rfc3339("2030-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc),
            ),
            client_ip: ClientIpConfig::trusted_header(vec![IpCidr::parse("10.0.0.0/8").unwrap()]),
            openapi_enabled: false,
            openapi_swagger_ui_enabled: false,
            ..AppConfig::default()
        }
    }

    fn assert_invalid_value_for(config: AppConfig, expected_var: &str) {
        let result = config.validate_production();
        assert!(matches!(
            result,
            Err(ConfigError::InvalidValue { var, .. }) if var == expected_var
        ));
    }

    #[test]
    fn production_accepts_valid_secrets() {
        let config = valid_production_config();

        assert!(config.validate_production().is_ok());
    }

    #[test]
    fn development_accepts_loopback_oidc_provider_overrides() {
        let mut config = AppConfig::default();
        config.google_oidc_discovery_url =
            "http://host.containers.internal:3900/.well-known/openid-configuration".into();
        config.google_oauth_userinfo_url = "http://host.containers.internal:3900/userinfo".into();

        assert!(validate_oidc_endpoint_overrides(&config).is_ok());
    }

    #[test]
    fn staging_rejects_local_oidc_provider_overrides() {
        let mut config = AppConfig::default();
        config.app_env = "staging".into();
        config.google_oidc_discovery_url =
            "http://localhost:3900/.well-known/openid-configuration".into();

        assert_invalid_value_for(config, ENV_GOOGLE_OIDC_DISCOVERY_URL);
    }

    #[test]
    fn production_rejects_oidc_provider_override_even_when_google_is_disabled() {
        let mut config = valid_production_config();
        config.google_oauth_enabled = false;
        config.google_oauth_userinfo_url = "http://localhost:3900/userinfo".into();

        assert_invalid_value_for(config, ENV_GOOGLE_OAUTH_USERINFO_URL);
    }

    #[test]
    fn app_env_loader_accepts_only_documented_names() {
        let _guard = AuthClientIpEnvironmentGuard::acquire();

        for value in ["development", "staging", "production"] {
            std::env::set_var(ENV_APP_ENV, value);
            assert_eq!(read_app_env().unwrap(), value);
        }

        for value in ["qa", " production ", ""] {
            std::env::set_var(ENV_APP_ENV, value);
            assert_invalid_value_for_app_env(read_app_env());
        }
    }

    fn assert_invalid_value_for_app_env(result: Result<String, ConfigError>) {
        assert!(matches!(
            result,
            Err(ConfigError::InvalidValue { var, .. }) if var == ENV_APP_ENV
        ));
    }

    #[test]
    fn production_rejects_unknown_app_environment() {
        let mut config = valid_production_config();
        config.app_env = "qa".to_string();

        assert_invalid_value_for(config, ENV_APP_ENV);
    }

    #[test]
    fn production_rejects_whitespace_app_environment() {
        let mut config = valid_production_config();
        config.app_env = " production ".to_string();

        assert_invalid_value_for(config, ENV_APP_ENV);
    }

    #[test]
    fn production_rejects_openapi_when_enabled() {
        let mut config = valid_production_config();
        config.openapi_enabled = true;

        assert_invalid_value_for(config, ENV_OPENAPI_ENABLED);
    }

    #[test]
    fn production_rejects_swagger_ui_when_enabled() {
        let mut config = valid_production_config();
        config.openapi_swagger_ui_enabled = true;

        assert_invalid_value_for(config, ENV_OPENAPI_SWAGGER_UI_ENABLED);
    }

    #[test]
    fn production_accepts_disabled_openapi_and_swagger_ui() {
        let config = valid_production_config();

        assert!(!config.openapi_enabled);
        assert!(!config.openapi_swagger_ui_enabled);
        assert!(config.validate_production().is_ok());
    }

    #[test]
    fn production_requires_email_verification_cutover() {
        let mut config = valid_production_config();
        config.email_verification_hex_cutover_at = None;

        assert_invalid_value_for(config, ENV_EMAIL_VERIFICATION_HEX_CUTOVER_AT);
    }

    #[test]
    fn production_jwt_secret_rejects_empty() {
        let mut config = valid_production_config();
        config.jwt_access_secret = String::new();

        assert_invalid_value_for(config, ENV_JWT_ACCESS_SECRET);
    }

    #[test]
    fn production_jwt_secret_rejects_whitespace() {
        let mut config = valid_production_config();
        config.jwt_access_secret = "   \t".to_string();

        assert_invalid_value_for(config, ENV_JWT_ACCESS_SECRET);
    }

    #[test]
    fn production_jwt_secret_rejects_development_default() {
        let mut config = valid_production_config();
        config.jwt_access_secret = DEFAULT_JWT_ACCESS_SECRET.to_string();

        assert_invalid_value_for(config, ENV_JWT_ACCESS_SECRET);
    }

    #[test]
    fn production_jwt_secret_rejects_short_value() {
        let mut config = valid_production_config();
        config.jwt_access_secret = "a".repeat(31);

        assert_invalid_value_for(config, ENV_JWT_ACCESS_SECRET);
    }

    #[test]
    fn production_jwt_secret_accepts_32_bytes() {
        let mut config = valid_production_config();
        config.jwt_access_secret = "a".repeat(32);

        assert!(config.validate_production().is_ok());
    }

    #[test]
    fn production_totp_key_rejects_empty() {
        let mut config = valid_production_config();
        config.totp_encryption_key = String::new();

        assert_invalid_value_for(config, ENV_TOTP_ENCRYPTION_KEY);
    }

    #[test]
    fn production_totp_key_rejects_whitespace() {
        let mut config = valid_production_config();
        config.totp_encryption_key = "   \t".to_string();

        assert_invalid_value_for(config, ENV_TOTP_ENCRYPTION_KEY);
    }

    #[test]
    fn production_totp_key_rejects_malformed_length() {
        let mut config = valid_production_config();
        config.totp_encryption_key = "aabb".to_string();

        assert_invalid_value_for(config, ENV_TOTP_ENCRYPTION_KEY);
    }

    #[test]
    fn production_totp_key_rejects_malformed_hex() {
        let mut config = valid_production_config();
        config.totp_encryption_key = "z".repeat(64);

        assert_invalid_value_for(config, ENV_TOTP_ENCRYPTION_KEY);
    }

    #[test]
    fn production_totp_key_accepts_valid_hex() {
        let config = valid_production_config();

        assert!(config.validate_production().is_ok());
    }

    #[test]
    fn production_turnstile_rejects_empty_when_enabled() {
        let mut config = valid_production_config();
        config.turnstile_enabled = true;
        config.turnstile_secret_key = String::new();

        assert_invalid_value_for(config, ENV_TURNSTILE_SECRET_KEY);
    }

    #[test]
    fn production_turnstile_rejects_whitespace_when_enabled() {
        let mut config = valid_production_config();
        config.turnstile_enabled = true;
        config.turnstile_secret_key = "   \t".to_string();

        assert_invalid_value_for(config, ENV_TURNSTILE_SECRET_KEY);
    }

    #[test]
    fn production_turnstile_allows_empty_when_disabled() {
        let config = valid_production_config();

        assert!(!config.turnstile_enabled);
        assert!(config.turnstile_secret_key.is_empty());
        assert!(config.validate_production().is_ok());
    }

    #[test]
    fn production_turnstile_rejects_unapproved_nonempty_value() {
        let mut config = valid_production_config();
        config.turnstile_enabled = true;
        config.turnstile_secret_key = "arbitrary-test-value".to_string();
        config.turnstile_verify_url = "https://example.com/siteverify".to_string();

        assert_invalid_value_for(config, ENV_TURNSTILE_VERIFY_URL);
    }

    #[test]
    fn production_turnstile_rejects_insecure_endpoint() {
        let mut config = valid_production_config();
        config.turnstile_enabled = true;
        config.turnstile_secret_key = "arbitrary-test-value".to_string();
        config.turnstile_verify_url =
            "http://challenges.cloudflare.com/turnstile/v0/siteverify".to_string();

        assert_invalid_value_for(config, ENV_TURNSTILE_VERIFY_URL);
    }

    #[test]
    fn production_turnstile_accepts_approved_endpoint() {
        let mut config = valid_production_config();
        config.turnstile_enabled = true;
        config.turnstile_secret_key = "arbitrary-test-value".to_string();

        assert_eq!(config.turnstile_verify_url, DEFAULT_TURNSTILE_VERIFY_URL);
        assert!(config.validate_production().is_ok());
    }

    #[test]
    fn production_google_oauth_rejects_empty_credentials() {
        let mut config = valid_production_config();
        config.google_oauth_enabled = true;
        config.google_oauth_redirect_url =
            "https://app.example.com/api/bff/auth/oauth/google/callback".to_string();

        assert_invalid_value_for(config, ENV_GOOGLE_CLIENT_ID);

        let mut config = valid_production_config();
        config.google_oauth_enabled = true;
        config.google_client_id = "google-client-id".to_string();
        config.google_oauth_redirect_url =
            "https://app.example.com/api/bff/auth/oauth/google/callback".to_string();

        assert_invalid_value_for(config, ENV_GOOGLE_CLIENT_SECRET);
    }

    #[test]
    fn production_google_oauth_rejects_whitespace_credentials() {
        let mut config = valid_production_config();
        config.google_oauth_enabled = true;
        config.google_client_id = "  \t".to_string();
        config.google_client_secret = "google-client-secret".to_string();
        config.google_oauth_redirect_url =
            "https://app.example.com/api/bff/auth/oauth/google/callback".to_string();

        assert_invalid_value_for(config, ENV_GOOGLE_CLIENT_ID);

        let mut config = valid_production_config();
        config.google_oauth_enabled = true;
        config.google_client_id = "google-client-id".to_string();
        config.google_client_secret = "  \t".to_string();
        config.google_oauth_redirect_url =
            "https://app.example.com/api/bff/auth/oauth/google/callback".to_string();

        assert_invalid_value_for(config, ENV_GOOGLE_CLIENT_SECRET);
    }

    #[test]
    fn production_google_oauth_rejects_empty_redirect() {
        let mut config = valid_production_config();
        config.google_oauth_enabled = true;
        config.google_client_id = "google-client-id".to_string();
        config.google_client_secret = "google-client-secret".to_string();
        config.google_oauth_redirect_url = "  \t".to_string();

        assert_invalid_value_for(config, ENV_GOOGLE_OAUTH_REDIRECT_URL);
    }

    #[test]
    fn production_google_oauth_rejects_localhost_and_non_https_redirects() {
        for redirect_url in [
            "http://app.example.com/api/bff/auth/oauth/google/callback",
            "https://localhost/api/bff/auth/oauth/google/callback",
            "https://127.0.0.1/api/bff/auth/oauth/google/callback",
            "https://dev.example.com/api/bff/auth/oauth/google/callback",
        ] {
            let mut config = valid_production_config();
            config.google_oauth_enabled = true;
            config.google_client_id = "google-client-id".to_string();
            config.google_client_secret = "google-client-secret".to_string();
            config.google_oauth_redirect_url = redirect_url.to_string();

            assert_invalid_value_for(config, ENV_GOOGLE_OAUTH_REDIRECT_URL);
        }
    }

    #[test]
    fn production_google_oauth_accepts_valid_https_redirect() {
        let mut config = valid_production_config();
        config.google_oauth_enabled = true;
        config.google_client_id = "google-client-id".to_string();
        config.google_client_secret = "google-client-secret".to_string();
        config.google_oauth_redirect_url =
            "https://app.example.com/api/bff/auth/oauth/google/callback".to_string();
        config.google_sensitive_reauth_redirect_url =
            "https://app.example.com/api/bff/auth/2fa/sensitive/google/callback".to_string();

        assert!(config.validate_production().is_ok());
    }

    #[test]
    fn development_bypasses_production_secret_validation() {
        let config = AppConfig::default();

        assert_eq!(config.app_env, DEFAULT_APP_ENV);
        assert!(config.validate_production().is_ok());
    }

    #[test]
    fn staging_bypasses_production_secret_validation() {
        let config = AppConfig {
            app_env: "staging".to_string(),
            email_outbox_encryption_key: Sensitive::new(
                "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_string(),
            ),
            client_ip: ClientIpConfig::trusted_header(vec![IpCidr::parse("10.0.0.0/8").unwrap()]),
            ..AppConfig::default()
        };

        assert!(config.validate_production().is_ok());
    }

    // ── OpenAPI config parsing ────────────────────────────────────

    #[test]
    fn default_openapi_is_enabled() {
        let config = AppConfig::default();
        assert!(config.openapi_enabled, "OpenAPI must be enabled by default");
        assert!(
            config.openapi_swagger_ui_enabled,
            "Swagger UI must be enabled by default"
        );
    }

    #[test]
    fn openapi_enabled_via_env() {
        std::env::set_var("__TEST_OPENAPI_ENABLED", "true");
        let result = read_bool("__TEST_OPENAPI_ENABLED", false);
        std::env::remove_var("__TEST_OPENAPI_ENABLED");
        assert!(result.unwrap());
    }

    #[test]
    fn openapi_disabled_via_env() {
        std::env::set_var("__TEST_OPENAPI_DISABLED", "false");
        let result = read_bool("__TEST_OPENAPI_DISABLED", true);
        std::env::remove_var("__TEST_OPENAPI_DISABLED");
        assert!(!result.unwrap());
    }

    #[test]
    fn openapi_swagger_ui_enabled_via_env() {
        std::env::set_var("__TEST_OPENAPI_SWAGGER_ENABLED", "true");
        let result = read_bool("__TEST_OPENAPI_SWAGGER_ENABLED", false);
        std::env::remove_var("__TEST_OPENAPI_SWAGGER_ENABLED");
        assert!(result.unwrap());
    }

    #[test]
    fn openapi_swagger_ui_disabled_via_env() {
        std::env::set_var("__TEST_OPENAPI_SWAGGER_DISABLED", "false");
        let result = read_bool("__TEST_OPENAPI_SWAGGER_DISABLED", true);
        std::env::remove_var("__TEST_OPENAPI_SWAGGER_DISABLED");
        assert!(!result.unwrap());
    }

    // ── Email config parsing ──────────────────────────────────────

    #[test]
    fn default_email_config_is_disabled() {
        let config = AppConfig::default();
        assert_eq!(config.email_provider, "disabled");
        assert_eq!(config.email_from, "");
        assert_eq!(config.email_from_name, None);
        assert_eq!(config.smtp_host, "");
        assert_eq!(config.smtp_port, DEFAULT_SMTP_PORT);
        assert_eq!(config.smtp_user, "");
        assert_eq!(config.smtp_pass.expose(), "");
        assert!(config.smtp_secure);
    }

    #[test]
    fn email_provider_normalizes_case_and_whitespace() {
        std::env::set_var("__TEST_EMAIL_PROVIDER", "  SMTP ");
        let result = read_email_provider("__TEST_EMAIL_PROVIDER", "disabled".to_string());
        std::env::remove_var("__TEST_EMAIL_PROVIDER");
        assert_eq!(result.unwrap(), "smtp");
    }

    #[test]
    fn email_provider_missing_returns_default() {
        let result = read_email_provider("__TEST_EMAIL_PROVIDER_MISSING", "disabled".to_string());
        assert_eq!(result.unwrap(), "disabled");
    }

    #[test]
    fn email_provider_unknown_value_is_rejected() {
        std::env::set_var("__TEST_EMAIL_PROVIDER_BAD", "sendgrid");
        let result = read_email_provider("__TEST_EMAIL_PROVIDER_BAD", "disabled".to_string());
        std::env::remove_var("__TEST_EMAIL_PROVIDER_BAD");
        assert!(matches!(result, Err(ConfigError::InvalidValue { .. })));
    }

    #[test]
    fn email_from_name_is_trimmed() {
        std::env::set_var("__TEST_EMAIL_FROM_NAME", "  Example App  ");
        let result = read_email_from_name("__TEST_EMAIL_FROM_NAME", String::new());
        std::env::remove_var("__TEST_EMAIL_FROM_NAME");
        assert_eq!(result.unwrap(), Some("Example App".to_string()));
    }

    #[test]
    fn email_from_name_blank_becomes_none() {
        std::env::set_var("__TEST_EMAIL_FROM_NAME_BLANK", "   ");
        let result = read_email_from_name("__TEST_EMAIL_FROM_NAME_BLANK", String::new());
        std::env::remove_var("__TEST_EMAIL_FROM_NAME_BLANK");
        assert_eq!(result.unwrap(), None);
    }

    #[test]
    fn email_from_name_too_long_is_rejected() {
        std::env::set_var("__TEST_EMAIL_FROM_NAME_LONG", "x".repeat(256));
        let result = read_email_from_name("__TEST_EMAIL_FROM_NAME_LONG", String::new());
        std::env::remove_var("__TEST_EMAIL_FROM_NAME_LONG");
        assert!(matches!(result, Err(ConfigError::InvalidValue { .. })));
    }

    #[test]
    fn smtp_port_invalid_value_is_error() {
        std::env::set_var("__TEST_SMTP_PORT_BAD", "notaport");
        let result = read_u16("__TEST_SMTP_PORT_BAD", DEFAULT_SMTP_PORT);
        std::env::remove_var("__TEST_SMTP_PORT_BAD");
        assert!(result.is_err());
    }

    #[test]
    fn smtp_pass_is_hidden_from_config_debug() {
        let config = AppConfig {
            smtp_pass: Sensitive::new("s3cr3t-p@ssw0rd".to_string()),
            ..AppConfig::default()
        };
        let rendered = format!("{config:?}");
        assert!(
            !rendered.contains("s3cr3t-p@ssw0rd"),
            "AppConfig Debug leaked the SMTP password: {rendered}"
        );
        assert!(rendered.contains("Sensitive(***)"));
    }

    #[test]
    fn auth_client_ip_configuration_loads_from_named_environment_variables() {
        let _environment = AuthClientIpEnvironmentGuard::acquire();

        // Given: explicit AuthServer trust settings in the process environment.
        std::env::set_var(ENV_APP_ENV, "production");
        std::env::set_var(ENV_CLIENT_IP_MODE, "trusted-header");
        std::env::set_var(ENV_TRUSTED_BFF_CIDRS, "10.0.0.0/8, 2001:db8::/32");

        // When: the typed application configuration is loaded.
        let result = AppConfig::from_env();

        // Then: the named values are returned as typed mode and CIDRs.
        let config = result.unwrap();
        assert_eq!(config.client_ip.mode, ClientIpMode::TrustedHeader);
        assert_eq!(config.client_ip.trusted_cidrs.len(), 2);
        assert!(config.client_ip.trusts_peer("10.1.2.3".parse().unwrap()));
    }

    #[test]
    fn auth_client_ip_production_configuration_rejects_missing_trusted_cidrs() {
        let _environment = AuthClientIpEnvironmentGuard::acquire();

        // Given: a non-development trusted-header mode without a peer allow-list.
        std::env::set_var(ENV_APP_ENV, "production");
        std::env::set_var(ENV_CLIENT_IP_MODE, "trusted-header");
        std::env::set_var(ENV_TRUSTED_BFF_CIDRS, "");

        // When: the typed application configuration is loaded.
        let result = AppConfig::from_env();

        // Then: startup fails at the trusted CIDR boundary.
        assert!(matches!(
            result,
            Err(ConfigError::InvalidValue {
                var: ENV_TRUSTED_BFF_CIDRS,
                ..
            })
        ));
    }
}
