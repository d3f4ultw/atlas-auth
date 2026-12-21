//! Entry point for the `advanced-auth-api` binary.
//!
//! The boot sequence is:
//!
//! 1. Load `.env` (if present) so `std::env::var` sees local overrides.
//! 2. Initialise `tracing` with an `EnvFilter` driven by `RUST_LOG`.
//! 3. Parse the process environment into a typed [`AppConfig`].
//! 4. Build the [`AppState`] and call [`api::build_app`].
//! 5. Bind `tokio::net::TcpListener` to the configured host/port and
//!    hand the listener to `axum::serve`.
//!
//! The binary is intentionally thin: every cross-cutting concern lives
//! in `lib.rs` so the same router can be exercised from integration
//! tests without re-implementing the boot sequence.

use anyhow::Context;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

use api::{
    build_app, common::email::DynEmailSender, common::redis, config::AppConfig, db, AppState,
};

mod transport;

async fn shutdown_signal() {
    let ctrl_c = async {
        match tokio::signal::ctrl_c().await {
            Ok(()) => tracing::info!("received Ctrl+C; starting graceful shutdown"),
            Err(error) => {
                tracing::error!(%error, "failed to install Ctrl+C handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => match signal.recv().await {
                Some(()) => tracing::info!("received SIGTERM; starting graceful shutdown"),
                None => {
                    tracing::error!("SIGTERM listener closed before receiving a signal");
                    std::future::pending::<()>().await;
                }
            },
            Err(error) => {
                tracing::error!(%error, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Ignore the "no .env file" case so production boots (where env
    // vars are injected by the orchestrator) do not warn or fail.
    let _ = dotenvy::dotenv();

    // `RUST_LOG` controls the filter; `info` is the default if unset so
    // a freshly-cloned repo still produces useful output.
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(true)
        .init();

    let config = AppConfig::from_env().context("failed to load application configuration")?;
    config
        .validate_production()
        .context("production secret validation failed")?;
    let bind_addr = config.bind_addr();
    let tls_config = transport::load_tls_config(&config.app_env).await?;

    tracing::info!(
        env = %config.app_env,
        host = %config.app_host,
        port = config.app_port,
        "starting advanced-auth-api"
    );

    // The pool is built eagerly so a misconfigured `DATABASE_URL`
    // surfaces immediately at boot rather than on the first request.
    // The URL itself is intentionally not logged — it can carry
    // credentials in the password segment.
    let pool = db::create_pool(&config.database_url)
        .await
        .context("failed to connect to PostgreSQL — check DATABASE_URL")?;

    let oauth_client = reqwest::Client::new();

    // ── Google OAuth boot validation ─────────────────────────────
    //
    // When Google OAuth is enabled, fail fast at boot if any
    // required credential is missing — silent misconfiguration in
    // production is worse than a loud crash.
    if config.google_oauth_enabled {
        if config.google_client_id.is_empty() {
            anyhow::bail!(
                "GOOGLE_OAUTH_ENABLED=true but GOOGLE_CLIENT_ID is empty. \
                 Set GOOGLE_CLIENT_ID in your environment."
            );
        }
        if config.google_client_secret.is_empty() {
            anyhow::bail!(
                "GOOGLE_OAUTH_ENABLED=true but GOOGLE_CLIENT_SECRET is empty. \
                 Set GOOGLE_CLIENT_SECRET in your environment."
            );
        }
        if config.google_oauth_redirect_url.is_empty() {
            anyhow::bail!(
                "GOOGLE_OAUTH_ENABLED=true but GOOGLE_OAUTH_REDIRECT_URL is empty. \
                 Set GOOGLE_OAUTH_REDIRECT_URL in your environment."
            );
        }
        if config.google_sensitive_reauth_redirect_url.is_empty() {
            anyhow::bail!(
                "GOOGLE_OAUTH_ENABLED=true but GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL is empty. \
                 Set GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL in your environment."
            );
        }
        tracing::info!("Google OAuth is enabled");
    } else {
        tracing::info!(
            "Google OAuth is disabled (GOOGLE_OAUTH_ENABLED=false) — endpoints will return 400"
        );
    };

    let google_oidc = if config.google_oauth_enabled {
        let provider = api::modules::oauth::GoogleOidcProvider::discover_with_endpoints_and_sensitive_redirect(
            config.google_client_id.clone(),
            config.google_client_secret.clone(),
            config.google_oauth_redirect_url.clone(),
            config.google_sensitive_reauth_redirect_url.clone(),
            config.google_oidc_discovery_url.clone(),
            config.google_oauth_userinfo_url.clone(),
        )
        .await
        .context("failed to establish trusted Google OIDC provider")?;
        tracing::info!("trusted Google OIDC provider initialized");
        Some(Arc::new(provider))
    } else {
        None
    };

    // ── Email provider boot validation ───────────────────────────
    //
    // `EMAIL_PROVIDER=log` records only non-secret delivery metadata.
    // Misconfigured `log`/`smtp` providers fail fast here (via
    // `DynEmailSender::from_config`) rather than on the first send.
    if config.email_provider == "log" && config.app_env == "production" {
        anyhow::bail!(
            "EMAIL_PROVIDER=log is not allowed when APP_ENV=production. Use EMAIL_PROVIDER=smtp (or disabled)."
        );
    }
    let email_sender = DynEmailSender::from_config(&config).map_err(|err| {
        anyhow::anyhow!(
            "invalid email configuration (EMAIL_PROVIDER={}): {err}",
            config.email_provider
        )
    })?;
    tracing::info!(
        provider = %config.email_provider,
        "email delivery provider initialised"
    );

    // ── Redis (optional) ─────────────────────────────────────────
    //
    // Initialise Redis only when explicitly enabled. When set but
    // unreachable the boot fails fast with a clear error — silently
    // ignoring a broken Redis that was explicitly requested would
    // hide a production misconfiguration behind a false sense of
    // health.
    let redis_client = if config.redis_enabled {
        tracing::info!(
            redis_connect_timeout_ms = config.redis_connect_timeout_ms,
            "initialising Redis (REDIS_ENABLED=true)"
        );
        match redis::init_redis_client(&config.redis_url, config.redis_connect_timeout_ms).await {
            Ok(client) => {
                tracing::info!("Redis connected");
                // Best-effort ping to confirm the connection is healthy.
                // MultiplexedConnection::new_with_config succeeds even if the
                // handshake is deferred, so an explicit PING catches a truly
                // dead server before we hand the client to the router.
                let mut ping_client = client.clone();
                match redis::ping(&mut ping_client).await {
                    Ok(()) => tracing::info!("Redis PING ok"),
                    Err(err) => {
                        tracing::error!(%err, "Redis PING failed after connection");
                        anyhow::bail!(
                            "Redis connected but PING failed — check REDIS_URL and server health"
                        );
                    }
                }
                Some(client)
            }
            Err(err) => {
                // The Redis URL is intentionally not logged — it can carry
                // a password in the URL segment. The error message from
                // redis-rs includes the host/port but not the password.
                anyhow::bail!(
                    "failed to connect to Redis (REDIS_ENABLED=true) — {err}. \
                     Check REDIS_URL and ensure the server is reachable."
                );
            }
        }
    } else {
        tracing::info!("Redis is disabled (REDIS_ENABLED=false) — skipping");
        None
    };

    let state = AppState::new_with_google_oidc(
        config,
        pool,
        redis_client,
        oauth_client,
        email_sender,
        google_oidc,
    );
    tokio::spawn(api::modules::registration::worker_loop(state.clone()));
    let app = build_app(state.clone());
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind TCP listener on {bind_addr}"))?;
    let local_addr = listener
        .local_addr()
        .context("listener has no local address")?;
    tracing::info!(%local_addr, "listening");

    let (mail_shutdown, mail_shutdown_rx) = tokio::sync::watch::channel(false);
    let mut mail_worker = tokio::spawn(api::administrative_email_worker(
        state.clone(),
        mail_shutdown_rx,
    ));

    let serve_result = if let Some(tls_config) = tls_config {
        let handle = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        let shutdown_mail = mail_shutdown.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            let _ = shutdown_mail.send(true);
            shutdown_handle.graceful_shutdown(Some(std::time::Duration::from_secs(50)));
        });
        let std_listener = listener
            .into_std()
            .context("failed to prepare the TLS listener")?;
        axum_server::from_tcp_rustls(std_listener, tls_config)
            .context("failed to configure the TLS listener")?
            .handle(handle)
            .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await
            .context("TLS API server terminated unexpectedly")
    } else {
        let shutdown_mail = mail_shutdown.clone();
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            let _ = shutdown_mail.send(true);
        })
        .await
        .context("axum::serve terminated unexpectedly")
    };

    let _ = mail_shutdown.send(true);
    match tokio::time::timeout(std::time::Duration::from_secs(55), &mut mail_worker).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => tracing::warn!(
            category = "administrative_email_worker_stopped",
            "administrative email worker stopped unexpectedly"
        ),
        Err(_) => {
            mail_worker.abort();
            let _ = mail_worker.await;
        }
    }
    serve_result?;

    Ok(())
}
