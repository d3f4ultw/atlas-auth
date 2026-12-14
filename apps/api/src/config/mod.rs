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

use std::{
    env, fmt, fs,
    io::Read,
    net::IpAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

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
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;
/// Neutral API identity used in OpenAPI metadata when `API_NAME` is not set.
pub const DEFAULT_API_NAME: &str = "Application";
/// Development fallback used when the API is launched outside its image.
pub const DEFAULT_API_SOURCE_FINGERPRINT: &str = "unknown";
/// Default CORS allow-list used when `CORS_ALLOWED_ORIGINS` is not set.
pub const DEFAULT_CORS_ALLOWED_ORIGINS: &str = "http://localhost:3001";

/// Default Postgres connection string used when `DATABASE_URL` is not set
///
/// This is a development-only placeholder pointing at a local server
/// with the conventional `postgres`/`postgres` credentials
/// Production deployments must provide a private `DATABASE_URL_FILE` source
/// An empty string is also accepted in development; the `db::create_pool`
/// call in `main.rs` will surface a clear `sqlx` error if the placeholder is unreachable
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
pub const ENV_SMTP_TLS_MODE: &str = "SMTP_TLS_MODE";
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
/// Legacy secure default — `true` selects implicit TLS when
/// `SMTP_TLS_MODE` is absent.
pub const DEFAULT_SMTP_SECURE: bool = true;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpTlsMode {
    /// Implicit TLS from the start of the SMTP connection.
    #[default]
    Implicit,
    /// Plain SMTP greeting followed by required STARTTLS.
    Starttls,
    /// Plain SMTP only; startup validation restricts this to loopback development.
    None,
}

impl SmtpTlsMode {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "implicit" => Some(Self::Implicit),
            "starttls" => Some(Self::Starttls),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    fn from_legacy_secure(secure: bool) -> Self {
        if secure {
            Self::Implicit
        } else {
            Self::Starttls
        }
    }
}

/// Strongly-typed application configuration.
///
/// `Clone` is required because `AppState` (which embeds this struct)
/// must itself be `Clone` for Axum's `Router::with_state`.
#[derive(Clone, Deserialize)]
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
    /// Effective SMTP transport mode, resolved from `SMTP_TLS_MODE` or
    /// the backward-compatible `SMTP_SECURE` setting.
    pub smtp_tls_mode: SmtpTlsMode,
    /// Trusted client-IP extraction policy for BFF-originated requests.
    pub client_ip: ClientIpConfig,
}

impl fmt::Debug for AppConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppConfig")
            .field("app_host", &self.app_host)
            .field("app_port", &self.app_port)
            .field("app_env", &self.app_env)
            .field("api_name", &self.api_name)
            .field("api_source_fingerprint", &self.api_source_fingerprint)
            .field("cors_allowed_origins", &self.cors_allowed_origins)
            .field("database_url", &"[REDACTED]")
            .field("jwt_access_secret", &"[REDACTED]")
            .field("access_token_ttl_seconds", &self.access_token_ttl_seconds)
            .field("refresh_token_ttl_days", &self.refresh_token_ttl_days)
            .field("redis_enabled", &self.redis_enabled)
            .field("redis_url", &"[REDACTED]")
            .field("redis_connect_timeout_ms", &self.redis_connect_timeout_ms)
            .field("turnstile_enabled", &self.turnstile_enabled)
            .field("turnstile_secret_key", &"[REDACTED]")
            .field("turnstile_verify_url", &self.turnstile_verify_url)
            .field(
                "password_reset_token_ttl_minutes",
                &self.password_reset_token_ttl_minutes,
            )
            .field(
                "email_verification_hex_cutover_at",
                &self.email_verification_hex_cutover_at,
            )
            .field("google_oauth_enabled", &self.google_oauth_enabled)
            .field("google_client_id", &self.google_client_id)
            .field("google_client_secret", &"[REDACTED]")
            .field("google_oauth_redirect_url", &self.google_oauth_redirect_url)
            .field(
                "google_sensitive_reauth_redirect_url",
                &self.google_sensitive_reauth_redirect_url,
            )
            .field("google_oidc_discovery_url", &self.google_oidc_discovery_url)
            .field("google_oauth_userinfo_url", &self.google_oauth_userinfo_url)
            .field("totp_encryption_key", &"[REDACTED]")
            .field(
                "email_outbox_encryption_key",
                &self.email_outbox_encryption_key,
            )
            .field(
                "totp_challenge_ttl_seconds",
                &self.totp_challenge_ttl_seconds,
            )
            .field("totp_issuer", &self.totp_issuer)
            .field("openapi_enabled", &self.openapi_enabled)
            .field(
                "openapi_swagger_ui_enabled",
                &self.openapi_swagger_ui_enabled,
            )
            .field("email_provider", &self.email_provider)
            .field("email_from", &self.email_from)
            .field("email_from_name", &self.email_from_name)
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("smtp_user", &"[REDACTED]")
            .field("smtp_pass", &self.smtp_pass)
            .field("smtp_tls_mode", &self.smtp_tls_mode)
            .field("client_ip", &self.client_ip)
            .finish()
    }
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

        let config = Self {
            app_host: read_string(ENV_APP_HOST, DEFAULT_APP_HOST.to_string())?,
            app_port: read_u16(ENV_APP_PORT, DEFAULT_APP_PORT)?,
            app_env: app_env.clone(),
            api_name: read_string(ENV_API_NAME, DEFAULT_API_NAME.to_string())?,
            api_source_fingerprint: read_api_source_fingerprint()?,
            cors_allowed_origins: read_string(
                ENV_CORS_ALLOWED_ORIGINS,
                DEFAULT_CORS_ALLOWED_ORIGINS.to_string(),
            )?,
            database_url: read_secret_string(
                ENV_DATABASE_URL,
                DEFAULT_DATABASE_URL.to_string(),
                &app_env,
            )?,
            jwt_access_secret: read_secret_string(
                ENV_JWT_ACCESS_SECRET,
                DEFAULT_JWT_ACCESS_SECRET.to_string(),
                &app_env,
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
            redis_url: read_secret_string(ENV_REDIS_URL, DEFAULT_REDIS_URL.to_string(), &app_env)?,
            redis_connect_timeout_ms: read_u64(
                ENV_REDIS_CONNECT_TIMEOUT_MS,
                DEFAULT_REDIS_CONNECT_TIMEOUT_MS,
            )?,
            turnstile_enabled: read_bool(ENV_TURNSTILE_ENABLED, DEFAULT_TURNSTILE_ENABLED)?,
            turnstile_secret_key: read_secret_string(
                ENV_TURNSTILE_SECRET_KEY,
                DEFAULT_TURNSTILE_SECRET_KEY.to_string(),
                &app_env,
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
            google_client_secret: read_secret_string(
                ENV_GOOGLE_CLIENT_SECRET,
                DEFAULT_GOOGLE_CLIENT_SECRET.to_string(),
                &app_env,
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
            totp_encryption_key: read_secret_string(
                ENV_TOTP_ENCRYPTION_KEY,
                DEFAULT_TOTP_ENCRYPTION_KEY.to_string(),
                &app_env,
            )?,
            email_outbox_encryption_key: Sensitive::new(read_secret_string(
                ENV_EMAIL_OUTBOX_ENCRYPTION_KEY,
                DEFAULT_EMAIL_OUTBOX_ENCRYPTION_KEY.to_string(),
                &app_env,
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
            smtp_user: read_secret_string(ENV_SMTP_USER, DEFAULT_SMTP_USER.to_string(), &app_env)?,
            smtp_pass: Sensitive::new(read_secret_string(
                ENV_SMTP_PASS,
                DEFAULT_SMTP_PASS.to_string(),
                &app_env,
            )?),
            smtp_tls_mode: read_smtp_tls_mode()?,
            client_ip,
        };
        config.validate_postgresql_only()?;
        config.validate_smtp_transport()?;
        Ok(config)
    }

    /// Rejects the unsupported Redis mode before any runtime connections start
    pub fn validate_postgresql_only(&self) -> Result<(), ConfigError> {
        if self.redis_enabled {
            return Err(ConfigError::InvalidValue {
                var: ENV_REDIS_ENABLED,
                reason: "S04 requires PostgreSQL-only operation; set REDIS_ENABLED=false"
                    .to_string(),
            });
        }

        Ok(())
    }

    /// Enforces the environment, destination, and authentication restrictions
    /// for the development-only plaintext SMTP mode.
    pub fn validate_smtp_transport(&self) -> Result<(), ConfigError> {
        if self.smtp_tls_mode != SmtpTlsMode::None {
            return Ok(());
        }

        if self.app_env != "development" {
            return Err(ConfigError::InvalidValue {
                var: ENV_SMTP_TLS_MODE,
                reason: "none is allowed only when APP_ENV=development".to_string(),
            });
        }

        let is_loopback_literal = self
            .smtp_host
            .parse::<IpAddr>()
            .map(|address| address.is_loopback())
            .unwrap_or(false);
        if !is_loopback_literal {
            return Err(ConfigError::InvalidValue {
                var: ENV_SMTP_HOST,
                reason: "SMTP_TLS_MODE=none requires a literal loopback IP address".to_string(),
            });
        }

        if !self.smtp_user.is_empty() || !self.smtp_pass.expose().is_empty() {
            return Err(ConfigError::InvalidValue {
                var: ENV_SMTP_TLS_MODE,
                reason: "SMTP_USER and SMTP_PASS must be empty when SMTP_TLS_MODE=none".to_string(),
            });
        }

        Ok(())
    }

    pub fn validate_production(&self) -> Result<(), ConfigError> {
        validate_app_env(&self.app_env)?;
        self.validate_postgresql_only()?;
        self.validate_smtp_transport()?;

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

        if self.database_url.trim().is_empty() || self.database_url == DEFAULT_DATABASE_URL {
            return Err(ConfigError::InvalidValue {
                var: ENV_DATABASE_URL,
                reason: "must be provided as a unique production database URL".to_string(),
            });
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
            smtp_tls_mode: SmtpTlsMode::from_legacy_secure(DEFAULT_SMTP_SECURE),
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

/// Reads a production one-shot credential only from its private `_FILE` source
///
/// Direct environment values are rejected so migration callers cannot
/// accidentally restore the process-argument and environment-value path
pub fn read_required_secret_from_file(var: &'static str) -> Result<String, ConfigError> {
    read_required_secret_from_sources(var, |name| env::var_os(name))
}

fn read_required_secret_from_sources(
    var: &'static str,
    mut read_environment_variable: impl FnMut(&str) -> Option<std::ffi::OsString>,
) -> Result<String, ConfigError> {
    if read_environment_variable(var).is_some() {
        return Err(secret_config_error(
            var,
            "must be supplied through its private _FILE source",
        ));
    }

    let file_var = format!("{var}_FILE");
    let file_path = read_environment_variable(&file_var)
        .ok_or_else(|| secret_config_error(var, "private _FILE source is required"))?;
    read_secret_file(var, &file_path)
}

fn read_secret_string(
    var: &'static str,
    default: String,
    app_env: &str,
) -> Result<String, ConfigError> {
    let file_var = format!("{var}_FILE");
    resolve_secret_string(
        var,
        env::var_os(var),
        env::var_os(&file_var),
        default,
        app_env,
    )
}

fn resolve_secret_string(
    var: &'static str,
    direct: Option<std::ffi::OsString>,
    file_path: Option<std::ffi::OsString>,
    default: String,
    app_env: &str,
) -> Result<String, ConfigError> {
    if direct.is_some() && file_path.is_some() {
        return Err(secret_config_error(
            var,
            "direct and private _FILE sources cannot both be set",
        ));
    }

    if let Some(file_path) = file_path {
        return read_secret_file(var, &file_path);
    }

    if let Some(direct) = direct {
        if app_env != "development" {
            return Err(secret_config_error(
                var,
                "direct values are allowed only in development; use a private _FILE source",
            ));
        }

        let value = direct
            .into_string()
            .map_err(|_| secret_config_error(var, "contains invalid Unicode data"))?;
        validate_secret_text(var, &value)?;
        return Ok(value);
    }

    Ok(default)
}

fn read_secret_file(var: &'static str, file_path: &std::ffi::OsStr) -> Result<String, ConfigError> {
    let path = Path::new(file_path);
    let before = fs::symlink_metadata(path)
        .map_err(|_| secret_config_error(var, "private secret file is unavailable"))?;
    validate_secret_file_metadata(var, &before)?;

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| secret_config_error(var, "private secret file cannot be opened"))?;
    let opened = file
        .metadata()
        .map_err(|_| secret_config_error(var, "private secret file cannot be inspected"))?;
    validate_secret_file_metadata(var, &opened)?;

    let after = fs::symlink_metadata(path)
        .map_err(|_| secret_config_error(var, "private secret file changed while opening"))?;
    validate_secret_file_metadata(var, &after)?;
    if before.dev() != opened.dev()
        || before.ino() != opened.ino()
        || opened.dev() != after.dev()
        || opened.ino() != after.ino()
    {
        return Err(secret_config_error(
            var,
            "private secret file changed while opening",
        ));
    }

    if opened.len() > MAX_SECRET_FILE_BYTES {
        return Err(secret_config_error(var, "private secret file is too large"));
    }

    let mut bytes = Vec::with_capacity(opened.len() as usize);
    file.take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| secret_config_error(var, "private secret file cannot be read"))?;
    if bytes.len() as u64 > MAX_SECRET_FILE_BYTES {
        return Err(secret_config_error(var, "private secret file is too large"));
    }

    let mut value = String::from_utf8(bytes)
        .map_err(|_| secret_config_error(var, "private secret file is not UTF-8"))?;
    if value.ends_with("\r\n") {
        value.truncate(value.len() - 2);
    } else if value.ends_with('\n') {
        value.pop();
    }
    if value.is_empty() {
        return Err(secret_config_error(var, "private secret file is empty"));
    }
    validate_secret_text(var, &value)?;
    Ok(value)
}

fn validate_secret_file_metadata(
    var: &'static str,
    metadata: &fs::Metadata,
) -> Result<(), ConfigError> {
    if !metadata.file_type().is_file() {
        return Err(secret_config_error(
            var,
            "private secret file must be a regular non-symlink file",
        ));
    }

    let expected_uid = effective_uid()
        .ok_or_else(|| secret_config_error(var, "cannot verify private secret file owner"))?;
    if metadata.uid() != expected_uid {
        return Err(secret_config_error(
            var,
            "private secret file must be owned by the process user",
        ));
    }

    let mode = metadata.permissions().mode() & 0o7777;
    if mode != 0o400 && mode != 0o600 {
        return Err(secret_config_error(
            var,
            "private secret file mode must be 0400 or 0600",
        ));
    }

    Ok(())
}

fn effective_uid() -> Option<u32> {
    fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| {
            let values = line
                .strip_prefix("Uid:")?
                .split_whitespace()
                .collect::<Vec<_>>();
            values.get(1)?.parse().ok()
        })
}

fn validate_secret_text(var: &'static str, value: &str) -> Result<(), ConfigError> {
    if value
        .chars()
        .any(|character| matches!(character, '\0' | '\n' | '\r'))
    {
        return Err(secret_config_error(
            var,
            "must not contain NUL or embedded line breaks",
        ));
    }
    Ok(())
}

fn secret_config_error(var: &'static str, reason: &'static str) -> ConfigError {
    ConfigError::InvalidValue {
        var,
        reason: reason.to_string(),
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

fn read_smtp_tls_mode() -> Result<SmtpTlsMode, ConfigError> {
    let explicit_mode = match env::var(ENV_SMTP_TLS_MODE) {
        Ok(value) => Some(value),
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(value)) => {
            return Err(ConfigError::InvalidUnicode {
                var: ENV_SMTP_TLS_MODE,
                value,
            });
        }
    };
    let legacy_secure = match env::var(ENV_SMTP_SECURE) {
        Ok(value) => Some(
            value
                .parse::<bool>()
                .map_err(|source| ConfigError::ParseBool {
                    var: ENV_SMTP_SECURE,
                    source,
                })?,
        ),
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(value)) => {
            return Err(ConfigError::InvalidUnicode {
                var: ENV_SMTP_SECURE,
                value,
            });
        }
    };

    resolve_smtp_tls_mode(explicit_mode.as_deref(), legacy_secure)
}

fn resolve_smtp_tls_mode(
    explicit_mode: Option<&str>,
    legacy_secure: Option<bool>,
) -> Result<SmtpTlsMode, ConfigError> {
    let Some(explicit_mode) = explicit_mode else {
        return Ok(legacy_secure
            .map(SmtpTlsMode::from_legacy_secure)
            .unwrap_or_else(|| SmtpTlsMode::from_legacy_secure(DEFAULT_SMTP_SECURE)));
    };

    let mode = SmtpTlsMode::parse(explicit_mode).ok_or_else(|| ConfigError::InvalidValue {
        var: ENV_SMTP_TLS_MODE,
        reason: "must be implicit, starttls, or none".to_string(),
    })?;

    if let Some(legacy_secure) = legacy_secure {
        if mode == SmtpTlsMode::None || mode != SmtpTlsMode::from_legacy_secure(legacy_secure) {
            return Err(ConfigError::InvalidValue {
                var: ENV_SMTP_TLS_MODE,
                reason: "conflicts with SMTP_SECURE; configure only one mode or use matching TLS settings".to_string(),
            });
        }
    }

    Ok(mode)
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
    use std::{
        fs,
        io::Write,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::{
            atomic::{AtomicU64, Ordering},
            Mutex, MutexGuard,
        },
    };

    use super::*;

    static AUTH_CLIENT_IP_ENV_LOCK: Mutex<()> = Mutex::new(());
    static SECRET_FILE_TEST_ID: AtomicU64 = AtomicU64::new(0);

    fn create_secret_file(contents: &[u8], mode: u32) -> PathBuf {
        loop {
            let id = SECRET_FILE_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("atlas-api-secret-test-{}-{id}", std::process::id()));
            let result = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path);
            match result {
                Ok(mut file) => {
                    file.write_all(contents).unwrap();
                    let mut permissions = file.metadata().unwrap().permissions();
                    permissions.set_mode(mode);
                    fs::set_permissions(&path, permissions).unwrap();
                    return path;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("failed to create test secret file: {error}"),
            }
        }
    }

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
    fn postgresql_only_configuration_rejects_redis_enabled() {
        let config = AppConfig {
            redis_enabled: true,
            ..AppConfig::default()
        };

        let Err(ConfigError::InvalidValue { var, reason }) = config.validate_postgresql_only()
        else {
            panic!("REDIS_ENABLED=true must be rejected by the PostgreSQL-only configuration");
        };

        assert_eq!(var, ENV_REDIS_ENABLED);
        assert!(reason.contains("PostgreSQL-only"));
    }

    #[test]
    fn postgresql_only_configuration_accepts_redis_disabled() {
        let config = AppConfig {
            redis_enabled: false,
            ..AppConfig::default()
        };

        assert!(config.validate_postgresql_only().is_ok());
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
    fn smtp_tls_mode_preserves_legacy_mapping_and_secure_default() {
        assert_eq!(
            resolve_smtp_tls_mode(None, None).unwrap(),
            SmtpTlsMode::Implicit
        );
        assert_eq!(
            resolve_smtp_tls_mode(None, Some(true)).unwrap(),
            SmtpTlsMode::Implicit
        );
        assert_eq!(
            resolve_smtp_tls_mode(None, Some(false)).unwrap(),
            SmtpTlsMode::Starttls
        );
    }

    #[test]
    fn smtp_tls_mode_accepts_explicit_modes_and_matching_legacy_values() {
        assert_eq!(
            resolve_smtp_tls_mode(Some("implicit"), Some(true)).unwrap(),
            SmtpTlsMode::Implicit
        );
        assert_eq!(
            resolve_smtp_tls_mode(Some("STARTTLS"), Some(false)).unwrap(),
            SmtpTlsMode::Starttls
        );
        assert_eq!(
            resolve_smtp_tls_mode(Some("none"), None).unwrap(),
            SmtpTlsMode::None
        );
    }

    #[test]
    fn smtp_tls_mode_rejects_unknown_and_conflicting_settings() {
        assert!(matches!(
            resolve_smtp_tls_mode(Some("opportunistic"), None),
            Err(ConfigError::InvalidValue {
                var: ENV_SMTP_TLS_MODE,
                ..
            })
        ));
        for (mode, legacy_secure) in [
            ("implicit", false),
            ("starttls", true),
            ("none", true),
            ("none", false),
        ] {
            assert!(matches!(
                resolve_smtp_tls_mode(Some(mode), Some(legacy_secure)),
                Err(ConfigError::InvalidValue {
                    var: ENV_SMTP_TLS_MODE,
                    ..
                })
            ));
        }
    }

    #[test]
    fn smtp_plaintext_requires_development_loopback_and_no_credentials() {
        let local_plaintext = AppConfig {
            smtp_host: "127.0.0.1".to_string(),
            smtp_tls_mode: SmtpTlsMode::None,
            ..AppConfig::default()
        };
        assert!(local_plaintext.validate_smtp_transport().is_ok());

        for app_env in ["staging", "production"] {
            let config = AppConfig {
                app_env: app_env.to_string(),
                ..local_plaintext.clone()
            };
            assert!(matches!(
                config.validate_smtp_transport(),
                Err(ConfigError::InvalidValue {
                    var: ENV_SMTP_TLS_MODE,
                    ..
                })
            ));
        }

        for host in ["localhost", "192.0.2.10"] {
            let config = AppConfig {
                smtp_host: host.to_string(),
                ..local_plaintext.clone()
            };
            assert!(matches!(
                config.validate_smtp_transport(),
                Err(ConfigError::InvalidValue {
                    var: ENV_SMTP_HOST,
                    ..
                })
            ));
        }

        for (smtp_user, smtp_pass) in [
            ("mailer".to_string(), Sensitive::new(String::new())),
            (String::new(), Sensitive::new("secret".to_string())),
        ] {
            let config = AppConfig {
                smtp_user,
                smtp_pass,
                ..local_plaintext.clone()
            };
            assert!(matches!(
                config.validate_smtp_transport(),
                Err(ConfigError::InvalidValue {
                    var: ENV_SMTP_TLS_MODE,
                    ..
                })
            ));
        }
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
            database_url: "postgres://synthetic-user:synthetic-pass@localhost/test_db".to_string(),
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
    fn production_rejects_default_database_url() {
        let mut config = valid_production_config();
        config.database_url = DEFAULT_DATABASE_URL.to_string();

        assert_invalid_value_for(config, ENV_DATABASE_URL);
    }

    #[test]
    fn secret_reader_allows_direct_values_only_in_development() {
        let marker = "synthetic;credential/@value";
        let value = resolve_secret_string(
            ENV_DATABASE_URL,
            Some(OsString::from(marker)),
            None,
            DEFAULT_DATABASE_URL.to_string(),
            "development",
        );
        assert!(
            value.as_deref().is_ok_and(|value| value == marker),
            "development should allow direct secret values",
        );

        let error = resolve_secret_string(
            ENV_DATABASE_URL,
            Some(OsString::from(marker)),
            None,
            DEFAULT_DATABASE_URL.to_string(),
            "production",
        );
        assert!(
            error.is_err(),
            "production must reject a direct secret value"
        );
        let message = error
            .as_ref()
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(!message.contains(marker));
    }

    #[test]
    fn secret_reader_rejects_ambiguous_sources() {
        let marker = "synthetic-credential";
        let path = OsString::from("/tmp/private-test-file");
        let result = resolve_secret_string(
            ENV_DATABASE_URL,
            Some(OsString::from(marker)),
            Some(path),
            DEFAULT_DATABASE_URL.to_string(),
            "development",
        );
        assert!(
            result.is_err(),
            "ambiguous secret sources should be rejected"
        );
        let message = result
            .as_ref()
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(!message.contains(marker));
        assert!(!message.contains("/tmp/private-test-file"));
    }

    #[test]
    fn required_secret_source_rejects_direct_database_url_without_disclosure() {
        let marker = "synthetic-migrator-credential";
        let result = read_required_secret_from_sources(ENV_DATABASE_URL, |name| {
            (name == ENV_DATABASE_URL).then(|| OsString::from(marker))
        });

        assert!(
            result.is_err(),
            "production migrator source must reject a raw database URL"
        );
        let message = result
            .as_ref()
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(
            matches!(
                result.as_ref(),
                Err(ConfigError::InvalidValue { var, .. }) if *var == ENV_DATABASE_URL
            ),
            "raw database URL rejection should identify the variable",
        );
        assert!(
            !message.contains(marker),
            "raw database URL errors must remain sanitized"
        );
    }

    #[test]
    fn required_secret_source_rejects_missing_file_variable() {
        let result = read_required_secret_from_sources(ENV_DATABASE_URL, |_| None);

        assert!(
            matches!(
                result,
                Err(ConfigError::InvalidValue { var, .. }) if var == ENV_DATABASE_URL
            ),
            "production migrator source must require DATABASE_URL_FILE",
        );
    }

    #[test]
    fn required_secret_source_hands_file_path_to_private_reader() {
        let expected = "synthetic-migrator-file-value";
        let path = create_secret_file(format!("{expected}\r\n").as_bytes(), 0o400);
        let result = read_required_secret_from_sources(ENV_DATABASE_URL, |name| {
            (name == "DATABASE_URL_FILE").then(|| path.as_os_str().to_os_string())
        });
        fs::remove_file(path).unwrap();

        assert!(
            result.as_deref().is_ok_and(|value| value == expected),
            "the private file source should pass through the secure reader",
        );
    }

    #[test]
    fn secret_file_preserves_special_characters_and_trims_one_line_ending() {
        let marker = b"synthetic;credential/@value\r\n";
        let path = create_secret_file(marker, 0o400);
        let result = read_secret_file(ENV_DATABASE_URL, path.as_os_str());
        fs::remove_file(path).unwrap();

        assert!(
            result
                .as_deref()
                .is_ok_and(|value| value == "synthetic;credential/@value"),
            "private file reader should preserve special characters and trim one line ending",
        );
    }

    #[test]
    fn secret_file_rejects_public_permissions_without_disclosing_path_or_value() {
        let marker = b"synthetic-private-credential";
        let path = create_secret_file(marker, 0o644);
        let result = read_secret_file(ENV_DATABASE_URL, path.as_os_str());
        let message = result
            .as_ref()
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        fs::remove_file(path.clone()).unwrap();

        assert!(
            result.is_err(),
            "publicly readable secret files should be rejected"
        );
        assert!(!message.contains(std::str::from_utf8(marker).unwrap()));
        assert!(!message.contains(path.to_str().unwrap()));
    }

    #[test]
    fn secret_file_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let target = create_secret_file(b"synthetic-private-credential", 0o400);
        let link = target.with_extension("link");
        symlink(&target, &link).unwrap();
        let result = read_secret_file(ENV_DATABASE_URL, link.as_os_str());
        let message = result
            .as_ref()
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        fs::remove_file(link).unwrap();
        fs::remove_file(target).unwrap();

        assert!(
            result.is_err() && message.contains("regular non-symlink"),
            "symlink secret sources should be rejected",
        );
    }

    #[test]
    fn secret_file_rejects_empty_invalid_utf8_and_embedded_line_breaks() {
        for contents in [
            b"".as_slice(),
            b"\xff".as_slice(),
            b"first\nsecond".as_slice(),
        ] {
            let path = create_secret_file(contents, 0o600);
            let result = read_secret_file(ENV_DATABASE_URL, path.as_os_str());
            fs::remove_file(path).unwrap();
            assert!(result.is_err());
        }
    }

    #[test]
    fn secret_file_rejects_oversized_values() {
        let path = create_secret_file(&vec![b'x'; MAX_SECRET_FILE_BYTES as usize + 1], 0o600);
        let result = read_secret_file(ENV_DATABASE_URL, path.as_os_str());
        fs::remove_file(path).unwrap();

        assert!(result.is_err());
    }

    #[test]
    fn app_config_debug_redacts_all_credential_fields() {
        let marker = "synthetic-debug-secret-marker";
        let config = AppConfig {
            database_url: marker.to_string(),
            jwt_access_secret: marker.to_string(),
            redis_url: marker.to_string(),
            turnstile_secret_key: marker.to_string(),
            google_client_secret: marker.to_string(),
            totp_encryption_key: marker.to_string(),
            email_outbox_encryption_key: Sensitive::new(marker.to_string()),
            smtp_user: marker.to_string(),
            smtp_pass: Sensitive::new(marker.to_string()),
            ..AppConfig::default()
        };

        assert!(!format!("{config:?}").contains(marker));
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
        assert_eq!(config.smtp_tls_mode, SmtpTlsMode::Implicit);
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
