use super::*;

use crate::{
    common::{
        crypto::hash_password,
        email::{config::Sensitive, DynEmailSender},
    },
    config::AppConfig,
    modules::{auth::dto::RegisterRequest, users::repository},
    AppState,
};
use sqlx::{postgres::PgPoolOptions, PgPool};

async fn test_pool() -> PgPool {
    assert_eq!(
        std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(),
        Ok("1"),
        "isolated registration test mode is required"
    );
    assert_eq!(
        std::env::var("RBAC_TEST_ISOLATED").as_deref(),
        Ok("1"),
        "isolated registration test consent is required"
    );
    for key in [
        "PGHOST",
        "PGHOSTADDR",
        "PGPORT",
        "PGUSER",
        "PGPASSWORD",
        "PGDATABASE",
        "PGOPTIONS",
        "PGSERVICE",
        "PGSERVICEFILE",
        "PGPASSFILE",
        "PGSSLMODE",
        "PGSSLROOTCERT",
        "PGSSLCERT",
        "PGSSLKEY",
    ] {
        assert!(
            std::env::var_os(key).is_none(),
            "ambient PostgreSQL routing or credentials are not permitted"
        );
    }

    let expected_database = std::env::var("TEST_SETUP_DATABASE_NAME")
        .unwrap_or_else(|_| panic!("isolated registration database name is required"));
    assert!(
        expected_database.starts_with("aa_rbac_closure_")
            && expected_database.len() > "aa_rbac_closure_".len(),
        "registration tests require a task-owned aa_rbac_closure_ database"
    );
    let expected_runtime_role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE")
        .unwrap_or_else(|_| panic!("isolated registration runtime role is required"));
    let url = std::env::var("REGISTRATION_OUTBOX_TEST_DATABASE_URL")
        .unwrap_or_else(|_| panic!("explicit isolated registration database URL is required"));
    let parsed = reqwest::Url::parse(&url)
        .unwrap_or_else(|_| panic!("invalid isolated registration database URL"));
    assert!(
        matches!(parsed.scheme(), "postgres" | "postgresql"),
        "invalid isolated registration database URL scheme"
    );
    assert!(
        matches!(parsed.host_str(), Some("127.0.0.1" | "[::1]")),
        "isolated registration endpoint must be loopback"
    );
    let port = parsed
        .port()
        .filter(|port| *port != 0)
        .expect("isolated registration endpoint requires an explicit port");
    assert_eq!(
        parsed.path(),
        format!("/{expected_database}"),
        "isolated registration database mismatch"
    );
    assert_eq!(
        parsed.username(),
        expected_runtime_role.as_str(),
        "isolated registration runtime role mismatch"
    );
    assert!(
        parsed
            .password()
            .is_some_and(|password| !password.is_empty())
            && parsed.fragment().is_none(),
        "invalid isolated registration database URL"
    );
    let mut seen_ssl = false;
    for (name, value) in parsed.query_pairs() {
        assert!(
            name == "sslmode" && value == "disable" && !seen_ssl,
            "unsupported isolated registration URL option"
        );
        seen_ssl = true;
    }
    let options: sqlx::postgres::PgConnectOptions = url
        .parse()
        .unwrap_or_else(|_| panic!("invalid isolated registration database URL"));
    assert_eq!(options.get_database(), Some(expected_database.as_str()));
    assert_eq!(options.get_username(), expected_runtime_role.as_str());
    assert_eq!(options.get_port(), port);

    let pool = PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect_with(options.options([("statement_timeout", "10000"), ("lock_timeout", "3000")]))
        .await
        .unwrap_or_else(|_| panic!("isolated registration database connection failed"));
    let (actual_database, session_user, current_user): (String, String, String) =
        sqlx::query_as("SELECT current_database(), session_user, current_user")
            .fetch_one(&pool)
            .await
            .expect("verify isolated registration database identity");
    assert_eq!(actual_database, expected_database);
    assert_eq!(session_user, expected_runtime_role);
    assert_eq!(current_user, expected_runtime_role);
    let restricted: bool = sqlx::query_scalar(
        r#"SELECT current_user = session_user
             AND r.rolcanlogin
             AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb
                      OR r.rolreplication OR r.rolbypassrls)
             AND NOT has_database_privilege(current_user, current_database(), 'CREATE,TEMPORARY')
             AND NOT has_schema_privilege(current_user, 'public', 'CREATE')
             AND NOT EXISTS (
                 SELECT FROM pg_catalog.pg_roles other
                 WHERE other.oid <> r.oid
                   AND (pg_catalog.pg_has_role(r.oid, other.oid, 'MEMBER')
                        OR pg_catalog.pg_has_role(r.oid, other.oid, 'SET'))
             )
             AND NOT EXISTS (
                 SELECT FROM pg_catalog.pg_database d
                 WHERE d.datname = current_database() AND d.datdba = r.oid
             )
             AND NOT EXISTS (
                 SELECT FROM pg_catalog.pg_namespace n
                 WHERE n.nspname = 'public' AND n.nspowner = r.oid
             )
             AND NOT EXISTS (
                 SELECT FROM pg_catalog.pg_class c
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = 'public' AND c.relowner = r.oid
             )
             AND NOT EXISTS (
                 SELECT FROM pg_catalog.pg_proc p
                 JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = 'public' AND p.proowner = r.oid
             )
             AND NOT has_table_privilege(current_user, 'public.owner_assignment',
                                         'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
             AND NOT has_any_column_privilege(current_user, 'public.owner_assignment',
                                              'INSERT,UPDATE,REFERENCES')
             AND NOT has_table_privilege(current_user, 'public.administrative_audit_events',
                                         'UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
             AND NOT has_any_column_privilege(current_user, 'public.administrative_audit_events',
                                              'UPDATE,REFERENCES')
             AND NOT has_function_privilege(current_user, 'public.provision_owner(uuid,uuid)', 'EXECUTE')
             AND NOT has_function_privilege(current_user, 'public.owner_provisioning_status(uuid)', 'EXECUTE')
             AND NOT has_function_privilege(current_user, 'public.owner_password_hash_is_usable(text)', 'EXECUTE')
           FROM pg_catalog.pg_roles r
           WHERE r.rolname = current_user"#,
    )
    .fetch_one(&pool)
    .await
    .expect("verify isolated registration runtime privileges");
    assert!(
        restricted,
        "isolated registration runtime role is not restricted"
    );
    pool
}

fn test_state(pool: &PgPool, provider: &str, encryption_key: Option<&str>) -> AppState {
    let mut config = AppConfig::default();
    config.email_provider = provider.to_string();
    config.email_from = "no-reply@example.test".to_string();
    if let Some(key) = encryption_key {
        config.email_outbox_encryption_key = Sensitive::new(key.to_string());
    }
    let sender = DynEmailSender::from_config(&config).expect("test email sender config");
    AppState::new(config, pool.clone(), None, reqwest::Client::new(), sender)
}

fn request(email: &str) -> RegisterRequest {
    RegisterRequest {
        email: email.to_string(),
        password: "Safe-Test-Password-42".to_string(),
        first_name: "Timing".to_string(),
        last_name: "Test".to_string(),
        turnstile_token: None,
    }
}

async fn cleanup(pool: &PgPool, emails: &[String], secrets: &[String]) {
    for secret in secrets {
        let hash = tokens::sha256_hex(secret);
        let _ = sqlx::query("DELETE FROM registration_work WHERE continuation_hash = $1 OR parent_continuation_hash = $1")
            .bind(hash).execute(pool).await;
    }
    for email in emails {
        let _ = sqlx::query("DELETE FROM users WHERE email = $1")
            .bind(email)
            .execute(pool)
            .await;
    }
}

async fn count(pool: &PgPool, sql: &str, value: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(sql)
        .bind(value)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn decrypt_claim(state: &AppState, claim: &OutboxClaim) -> EncryptedEmailPayload {
    let key = outbox_crypto::parse_key(state.config.email_outbox_encryption_key.expose()).unwrap();
    let bytes = outbox_crypto::decrypt(
        &key,
        &claim.payload_nonce,
        &claim.payload_ciphertext,
        claim.id.as_bytes(),
    )
    .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn intake_duplicate_real_outbox_resend_and_verified_session_flow() {
    let pool = test_pool().await;
    let state = test_state(&pool, "log", None);
    let duplicate_email = format!("duplicate-{}@example.test", Uuid::new_v4());
    let fresh_email = format!("fresh-{}@example.test", Uuid::new_v4());
    let password_hash = hash_password("existing-password").unwrap();
    repository::create_user(
        &pool,
        &duplicate_email,
        &password_hash,
        "Existing",
        "User",
        None,
        "active",
    )
    .await
    .unwrap();

    let duplicate_response =
        crate::modules::auth::service::register(&state, request(&duplicate_email), None, None)
            .await
            .unwrap();
    let fresh_response =
        crate::modules::auth::service::register(&state, request(&fresh_email), None, None)
            .await
            .unwrap();
    assert_eq!(duplicate_response.continuation_secret.len(), 64);
    assert_eq!(fresh_response.continuation_secret.len(), 64);
    let duplicate_json = serde_json::to_value(&duplicate_response).unwrap();
    let fresh_json = serde_json::to_value(&fresh_response).unwrap();
    assert_eq!(
        duplicate_json
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        fresh_json.as_object().unwrap().keys().collect::<Vec<_>>()
    );
    assert!(
        !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)")
            .bind(&fresh_email)
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_outbox WHERE user_id IN (SELECT id FROM users WHERE email = $1)", &duplicate_email).await, 0);

    // Queue processing makes the duplicate neutral and the fresh address real.
    for _ in 0..2 {
        let claim = claim_registration(&state).await.unwrap().unwrap();
        process_registration_claim(&state, claim).await.unwrap();
    }
    assert_eq!(
        repository::find_user_by_email(&pool, &fresh_email)
            .await
            .unwrap()
            .unwrap()
            .role,
        crate::modules::rbac::policy::AssignedRole::User
    );
    let duplicate_status = status(&state, &duplicate_response.continuation_secret)
        .await
        .unwrap();
    let fresh_status = status(&state, &fresh_response.continuation_secret)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(duplicate_status).unwrap(),
        serde_json::to_value(fresh_status).unwrap()
    );
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM registration_work WHERE continuation_hash = $1 AND continuation_state = 'neutral' AND user_id IS NULL AND challenge_id IS NULL AND token_id IS NULL", &tokens::sha256_hex(&duplicate_response.continuation_secret)).await, 1);
    sqlx::query(
        "UPDATE registration_work SET continuation_state = 'expired' WHERE continuation_hash = $1",
    )
    .bind(tokens::sha256_hex(&duplicate_response.continuation_secret))
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        status(&state, &duplicate_response.continuation_secret)
            .await
            .unwrap()
            .valid
    );
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_outbox WHERE user_id IN (SELECT id FROM users WHERE email = $1)", &duplicate_email).await, 0);
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_outbox WHERE user_id IN (SELECT id FROM users WHERE email = $1)", &fresh_email).await, 1);

    let mut outbox = claim_outbox(&state).await.unwrap().unwrap();
    let initial_payload = decrypt_claim(&state, &outbox).await;
    assert_eq!(initial_payload.to, fresh_email);
    deliver_claim(&state, outbox).await.unwrap();

    // Both resend operations have the same result. The new path is subject to
    // the existing cooldown and the duplicate is a no-op.
    let neutral_resend = enqueue_resend(&state, &duplicate_response.continuation_secret)
        .await
        .unwrap();
    let real_resend = enqueue_resend(&state, &fresh_response.continuation_secret)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(neutral_resend).unwrap(),
        serde_json::to_value(real_resend).unwrap()
    );
    for _ in 0..2 {
        let claim = claim_registration(&state).await.unwrap().unwrap();
        process_registration_claim(&state, claim).await.unwrap();
    }
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_outbox WHERE user_id IN (SELECT id FROM users WHERE email = $1)", &fresh_email).await, 1);

    // Move the sent generation outside the 180-second cooldown to exercise a
    // real resend generation without waiting in a test.
    sqlx::query("UPDATE email_verification_tokens SET created_at = NOW() - INTERVAL '4 minutes' WHERE user_id = (SELECT id FROM users WHERE email = $1)")
        .bind(&fresh_email).execute(&pool).await.unwrap();
    enqueue_resend(&state, &fresh_response.continuation_secret)
        .await
        .unwrap();
    let resend_claim = claim_registration(&state).await.unwrap().unwrap();
    process_registration_claim(&state, resend_claim)
        .await
        .unwrap();
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_outbox WHERE user_id IN (SELECT id FROM users WHERE email = $1)", &fresh_email).await, 2);

    // A delayed generation leaves the previously delivered code active until
    // the new SMTP acceptance transaction activates the new code.
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = (SELECT id FROM users WHERE email = $1) AND used_at IS NULL", &fresh_email).await, 1);
    outbox = claim_outbox(&state).await.unwrap().unwrap();
    let resend_payload = decrypt_claim(&state, &outbox).await;
    deliver_claim(&state, outbox).await.unwrap();

    // Even the correct mailed code paired with a neutral continuation cannot
    // verify an account or create a session.
    assert!(matches!(
        verify(
            &state,
            &duplicate_response.continuation_secret,
            &resend_payload.sensitive_code,
            None,
            None
        )
        .await,
        Err(AppError::Validation(_))
    ));
    assert_eq!(
        count(
            &pool,
            "SELECT COUNT(*) FROM sessions WHERE user_id = (SELECT id FROM users WHERE email = $1)",
            &duplicate_email
        )
        .await,
        0
    );
    let login = verify(
        &state,
        &fresh_response.continuation_secret,
        &resend_payload.sensitive_code,
        None,
        None,
    )
    .await
    .unwrap();
    assert!(login.tokens.is_some());
    assert!(login.session.is_some());
    assert_eq!(
        repository::find_user_by_email(&pool, &fresh_email)
            .await
            .unwrap()
            .unwrap()
            .role,
        crate::modules::rbac::policy::AssignedRole::User
    );
    assert_eq!(
        count(
            &pool,
            "SELECT COUNT(*) FROM sessions WHERE user_id = (SELECT id FROM users WHERE email = $1)",
            &fresh_email
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &pool,
            "SELECT COUNT(*) FROM users WHERE email = $1 AND email_verified_at IS NOT NULL",
            &fresh_email
        )
        .await,
        1
    );

    cleanup(
        &pool,
        &[duplicate_email, fresh_email],
        &[
            duplicate_response.continuation_secret,
            fresh_response.continuation_secret,
        ],
    )
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn transaction_rollback_lease_recovery_concurrent_duplicate_and_smtp_retry() {
    let pool = test_pool().await;
    let valid_state = test_state(&pool, "log", None);
    let bad_key_state = test_state(&pool, "log", Some("not-a-key"));
    let rollback_email = format!("rollback-{}@example.test", Uuid::new_v4());
    let password_hash = hash_password("transaction-test-password").unwrap();
    let rollback_response = enqueue_registration_payload(
        &bad_key_state,
        &rollback_email,
        &password_hash,
        "Rollback",
        "Case",
    )
    .await
    .unwrap();
    let failed_claim = claim_registration(&bad_key_state).await.unwrap().unwrap();
    let failed_id = failed_claim.id;
    assert!(process_registration_claim(&bad_key_state, failed_claim)
        .await
        .is_err());
    assert_eq!(
        count(
            &pool,
            "SELECT COUNT(*) FROM users WHERE email = $1",
            &rollback_email
        )
        .await,
        0
    );
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_verification_tokens WHERE user_id IN (SELECT id FROM users WHERE email = $1)", &rollback_email).await, 0);
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM auth_challenges WHERE user_id IN (SELECT id FROM users WHERE email = $1)", &rollback_email).await, 0);
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_outbox WHERE user_id IN (SELECT id FROM users WHERE email = $1)", &rollback_email).await, 0);
    sqlx::query(
        "UPDATE registration_work SET lease_expires_at = NOW() - INTERVAL '1 second' WHERE id = $1",
    )
    .bind(failed_id)
    .execute(&pool)
    .await
    .unwrap();
    let recovered = claim_registration(&valid_state).await.unwrap().unwrap();
    assert_eq!(recovered.id, failed_id);
    process_registration_claim(&valid_state, recovered)
        .await
        .unwrap();
    assert_eq!(
        count(
            &pool,
            "SELECT COUNT(*) FROM users WHERE email = $1",
            &rollback_email
        )
        .await,
        1
    );

    // Multiple claimers race on two independently accepted rows for one email;
    // the unique users.email constraint yields exactly one real continuation.
    let race_email = format!("race-{}@example.test", Uuid::new_v4());
    let race_one =
        enqueue_registration_payload(&valid_state, &race_email, &password_hash, "Race", "One")
            .await
            .unwrap();
    let race_two =
        enqueue_registration_payload(&valid_state, &race_email, &password_hash, "Race", "Two")
            .await
            .unwrap();
    let (claim_one, claim_two) = tokio::join!(
        claim_registration(&valid_state),
        claim_registration(&valid_state)
    );
    let claim_one = claim_one.unwrap().unwrap();
    let claim_two = claim_two.unwrap().unwrap();
    assert_ne!(claim_one.id, claim_two.id);
    let (processed_one, processed_two) = tokio::join!(
        process_registration_claim(&valid_state, claim_one),
        process_registration_claim(&valid_state, claim_two),
    );
    processed_one.unwrap();
    processed_two.unwrap();
    assert_eq!(
        count(
            &pool,
            "SELECT COUNT(*) FROM users WHERE email = $1",
            &race_email
        )
        .await,
        1
    );
    let race_real_count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM registration_work WHERE continuation_hash IN ($1, $2) AND continuation_state = 'real'",
    ).bind(tokens::sha256_hex(&race_one.continuation_secret))
        .bind(tokens::sha256_hex(&race_two.continuation_secret))
        .fetch_one(&pool).await.unwrap();
    assert_eq!(race_real_count, 1);
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = (SELECT id FROM users WHERE email = $1)", &race_email).await, 1);
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_outbox WHERE user_id = (SELECT id FROM users WHERE email = $1)", &race_email).await, 1);

    // A failed SMTP attempt retains byte-identical encrypted payload and
    // Message-ID; a later successful worker sends the same code generation.
    let disabled_state = test_state(&pool, "disabled", None);
    let first_claim = claim_outbox(&disabled_state).await.unwrap().unwrap();
    let stable_id = first_claim.id;
    let stable_nonce = first_claim.payload_nonce.clone();
    let stable_ciphertext = first_claim.payload_ciphertext.clone();
    let stable_message_id = first_claim.message_id.clone();
    deliver_claim(&disabled_state, first_claim).await.unwrap();
    let retry_count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM email_outbox WHERE id = $1 AND state = 'retry' AND last_error_category = 'smtp_unavailable'",
    ).bind(stable_id).fetch_one(&pool).await.unwrap();
    assert_eq!(retry_count, 1);
    sqlx::query("UPDATE email_outbox SET available_at = NOW() WHERE id = $1")
        .bind(stable_id)
        .execute(&pool)
        .await
        .unwrap();
    let retry_claim = claim_outbox(&disabled_state).await.unwrap().unwrap();
    assert_eq!(retry_claim.id, stable_id);
    assert_eq!(retry_claim.payload_nonce, stable_nonce);
    assert_eq!(retry_claim.payload_ciphertext, stable_ciphertext);
    assert_eq!(retry_claim.message_id, stable_message_id);
    let retry_payload = decrypt_claim(&valid_state, &retry_claim).await;
    assert_eq!(retry_payload.to, rollback_email);
    deliver_claim(&valid_state, retry_claim).await.unwrap();
    let sent_count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM email_outbox WHERE id = $1 AND state = 'sent'",
    )
    .bind(stable_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sent_count, 1);

    while let Some(pending) = claim_outbox(&valid_state).await.unwrap() {
        deliver_claim(&valid_state, pending).await.unwrap();
    }

    // Exhausted delivery attempts become terminal with a sanitized category.
    let permanent_email = format!("permanent-{}@example.test", Uuid::new_v4());
    let permanent_response = enqueue_registration_payload(
        &valid_state,
        &permanent_email,
        &password_hash,
        "Permanent",
        "Failure",
    )
    .await
    .unwrap();
    let permanent_work = claim_registration(&valid_state).await.unwrap().unwrap();
    process_registration_claim(&valid_state, permanent_work)
        .await
        .unwrap();
    let outbox_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM email_outbox WHERE user_id = (SELECT id FROM users WHERE email = $1)",
    )
    .bind(&permanent_email)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE email_outbox SET attempts = 7, available_at = NOW() WHERE id = $1")
        .bind(outbox_id)
        .execute(&pool)
        .await
        .unwrap();
    let permanent_claim = claim_outbox(&disabled_state).await.unwrap().unwrap();
    deliver_claim(&disabled_state, permanent_claim)
        .await
        .unwrap();
    let dead_count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM email_outbox WHERE id = $1 AND state = 'dead' AND last_error_category = 'smtp_unavailable'",
    ).bind(outbox_id).fetch_one(&pool).await.unwrap();
    assert_eq!(dead_count, 1);

    cleanup(
        &pool,
        &[rollback_email, race_email, permanent_email],
        &[
            rollback_response.continuation_secret,
            race_one.continuation_secret,
            race_two.continuation_secret,
            permanent_response.continuation_secret,
        ],
    )
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn resend_origins_share_generation_cooldown_and_pending_retry_state() {
    let pool = test_pool().await;
    let state = test_state(&pool, "log", None);
    let email = format!("resend-race-{}@example.test", Uuid::new_v4());
    let password_hash = hash_password("resend-race-password").unwrap();
    let registration =
        enqueue_registration_payload(&state, &email, &password_hash, "Resend", "Race")
            .await
            .unwrap();
    let claim = claim_registration(&state).await.unwrap().unwrap();
    process_registration_claim(&state, claim).await.unwrap();
    let initial = claim_outbox(&state).await.unwrap().unwrap();
    deliver_claim(&state, initial).await.unwrap();

    let (user_id, challenge_id) = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT user_id, challenge_id FROM registration_work
         WHERE kind = 'register' AND continuation_hash = $1",
    )
    .bind(tokens::sha256_hex(&registration.continuation_secret))
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE email_verification_tokens
         SET created_at = NOW() - INTERVAL '4 minutes'
         WHERE user_id = $1",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();

    // Whichever origin acquires the user lock first consumes the one shared
    // resend slot. The other origin must observe the same cooldown state.
    enqueue_resend(&state, &registration.continuation_secret)
        .await
        .unwrap();
    let (challenge_result, continuation_result) = tokio::join!(
        crate::modules::email_verification::service::resend_via_challenge(
            &state,
            challenge_id,
            None,
            None,
        ),
        async {
            let claim = claim_registration(&state).await?;
            if let Some(claim) = claim {
                process_registration_claim(&state, claim).await?;
            }
            Ok::<(), AppError>(())
        },
    );
    assert!(continuation_result.is_ok());
    assert!(matches!(
        challenge_result,
        Ok(()) | Err(AppError::ResendCooldown)
    ));
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = (SELECT id FROM users WHERE email = $1)", &email).await, 2);
    let outbox_count = count(
        &pool,
        "SELECT COUNT(*) FROM email_outbox WHERE user_id = (SELECT id FROM users WHERE email = $1)",
        &email,
    )
    .await;
    assert!((1..=2).contains(&outbox_count));
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = (SELECT id FROM users WHERE email = $1) AND generation = 2", &email).await, 1);

    // A retry while the continuation outbox row is pending/retrying cannot
    // allocate a third generation or a duplicate outbox row.
    let retry_email = format!("resend-retry-{}@example.test", Uuid::new_v4());
    let retry_registration =
        enqueue_registration_payload(&state, &retry_email, &password_hash, "Retry", "Race")
            .await
            .unwrap();
    let claim = claim_registration(&state).await.unwrap().unwrap();
    process_registration_claim(&state, claim).await.unwrap();
    let initial = claim_outbox(&state).await.unwrap().unwrap();
    deliver_claim(&state, initial).await.unwrap();
    sqlx::query(
        "UPDATE email_verification_tokens
         SET created_at = NOW() - INTERVAL '4 minutes'
         WHERE user_id = (SELECT id FROM users WHERE email = $1)",
    )
    .bind(&retry_email)
    .execute(&pool)
    .await
    .unwrap();
    enqueue_resend(&state, &retry_registration.continuation_secret)
        .await
        .unwrap();
    let claim = claim_registration(&state).await.unwrap().unwrap();
    process_registration_claim(&state, claim).await.unwrap();
    sqlx::query(
        "UPDATE email_outbox SET state = 'retry', available_at = NOW()
         WHERE user_id = (SELECT id FROM users WHERE email = $1)
           AND state = 'pending'",
    )
    .bind(&retry_email)
    .execute(&pool)
    .await
    .unwrap();
    enqueue_resend(&state, &retry_registration.continuation_secret)
        .await
        .unwrap();
    let claim = claim_registration(&state).await.unwrap().unwrap();
    process_registration_claim(&state, claim).await.unwrap();
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = (SELECT id FROM users WHERE email = $1)", &retry_email).await, 2);
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM email_outbox WHERE user_id = (SELECT id FROM users WHERE email = $1)", &retry_email).await, 2);

    cleanup(
        &pool,
        &[email, retry_email],
        &[
            registration.continuation_secret,
            retry_registration.continuation_secret,
        ],
    )
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn resend_finalization_observes_newer_generation_and_verified_state() {
    let pool = test_pool().await;
    let state = test_state(&pool, "log", None);
    let email = format!("resend-finalize-{}@example.test", Uuid::new_v4());
    let password_hash = hash_password("resend-finalize-password").unwrap();
    let registration =
        enqueue_registration_payload(&state, &email, &password_hash, "Finalize", "Race")
            .await
            .unwrap();
    let claim = claim_registration(&state).await.unwrap().unwrap();
    process_registration_claim(&state, claim).await.unwrap();
    let old_claim = claim_outbox(&state).await.unwrap().unwrap();
    let old_payload = decrypt_claim(&state, &old_claim).await;
    let (user_id, old_token_id, old_challenge_id) = sqlx::query_as::<_, (Uuid, Uuid, Uuid)>(
        "SELECT user_id, token_id, challenge_id FROM email_outbox WHERE id = $1",
    )
    .bind(old_claim.id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Allocate a newer active generation while the older outbox delivery is
    // in flight. The older completion must leave the newer code active.
    let newer_token_id = {
        let mut tx = pool.begin().await.unwrap();
        let generation =
            crate::modules::email_verification::repository::allocate_generation(&mut *tx, user_id)
                .await
                .unwrap();
        let token_id = crate::modules::email_verification::repository::insert_token(
            &mut *tx,
            user_id,
            &tokens::sha256_hex("NEWERGEN"),
            generation,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        token_id
    };
    crate::modules::email_verification::repository::finalize_token_delivery(
        &pool,
        user_id,
        newer_token_id,
    )
    .await
    .unwrap();
    deliver_claim(&state, old_claim).await.unwrap();
    let generations = sqlx::query_as::<_, (i64, bool)>(
        "SELECT generation, used_at IS NULL
         FROM email_verification_tokens
         WHERE user_id = $1 ORDER BY generation",
    )
    .bind(user_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(generations, vec![(1, false), (2, true)]);

    // The continuation proof still names the old token, but exact-generation
    // consumption must fail instead of looking up generation 2.
    let stale_result =
        crate::modules::email_verification::service::verify_challenge_exact_generation(
            &state,
            old_challenge_id,
            &old_payload.sensitive_code,
            old_token_id,
            1,
            None,
            None,
        )
        .await;
    assert!(matches!(stale_result, Err(AppError::Validation(_))));

    // Exercise the opposite completion order: the older continuation outbox
    // generation is delivered first, then the newer challenge generation
    // completes and invalidates only the older material.
    let ordered_email = format!("resend-order-{}@example.test", Uuid::new_v4());
    let ordered_registration =
        enqueue_registration_payload(&state, &ordered_email, &password_hash, "Ordered", "Race")
            .await
            .unwrap();
    let claim = claim_registration(&state).await.unwrap().unwrap();
    process_registration_claim(&state, claim).await.unwrap();
    let old_claim = claim_outbox(&state).await.unwrap().unwrap();
    deliver_claim(&state, old_claim).await.unwrap();
    let ordered_user_id = sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE email = $1")
        .bind(&ordered_email)
        .fetch_one(&pool)
        .await
        .unwrap();
    let newer_token_id = {
        let mut tx = pool.begin().await.unwrap();
        let generation = crate::modules::email_verification::repository::allocate_generation(
            &mut *tx,
            ordered_user_id,
        )
        .await
        .unwrap();
        let token_id = crate::modules::email_verification::repository::insert_token(
            &mut *tx,
            ordered_user_id,
            &tokens::sha256_hex("ORDERED2"),
            generation,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        token_id
    };
    crate::modules::email_verification::repository::finalize_token_delivery(
        &pool,
        ordered_user_id,
        newer_token_id,
    )
    .await
    .unwrap();
    assert_eq!(
        sqlx::query_as::<_, (i64, bool)>(
            "SELECT generation, used_at IS NULL
             FROM email_verification_tokens
             WHERE user_id = $1 ORDER BY generation",
        )
        .bind(ordered_user_id)
        .fetch_all(&pool)
        .await
        .unwrap(),
        vec![(1, false), (2, true)]
    );

    // A claimed outbox must not reactivate a token after verification wins.
    let verified_email = format!("resend-verified-{}@example.test", Uuid::new_v4());
    let verified_registration =
        enqueue_registration_payload(&state, &verified_email, &password_hash, "Verified", "Race")
            .await
            .unwrap();
    let claim = claim_registration(&state).await.unwrap().unwrap();
    process_registration_claim(&state, claim).await.unwrap();
    let claimed = claim_outbox(&state).await.unwrap().unwrap();
    let (verified_user_id, verified_token_id) = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT user_id, token_id FROM email_outbox WHERE id = $1",
    )
    .bind(claimed.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE users SET email_verified_at = NOW() WHERE id = $1")
        .bind(verified_user_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE email_verification_tokens SET used_at = NOW() WHERE id = $1")
        .bind(verified_token_id)
        .execute(&pool)
        .await
        .unwrap();
    deliver_claim(&state, claimed).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM email_verification_tokens
             WHERE id = $1 AND used_at IS NOT NULL",
        )
        .bind(verified_token_id)
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM users
             WHERE id = $1 AND email_verified_at IS NOT NULL",
        )
        .bind(verified_user_id)
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );

    cleanup(
        &pool,
        &[email, ordered_email, verified_email],
        &[
            registration.continuation_secret,
            ordered_registration.continuation_secret,
            verified_registration.continuation_secret,
        ],
    )
    .await;
}
