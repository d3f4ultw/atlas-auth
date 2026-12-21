use super::*;
use api::{common::email::Sensitive, config::SmtpTlsMode};

const PREPARE: &str = "/admin/operation-references/v2";
const CONFIRM: &str = "/admin/confirmations/v2";

async fn confirm(
    app: &Router,
    token: &str,
    intent: &Value,
    reference: &Value,
    code: &str,
) -> (StatusCode, Value) {
    let mut body = intent.clone();
    let mut reference = reference.clone();
    reference.as_object_mut().unwrap().remove("version");
    body["operation_reference"] = reference;
    body["password"] = PASSWORD.into();
    body["totp_code"] = code.into();
    s02_request(app, "POST", CONFIRM, token, Some(body)).await
}

fn outcome_path(id: &str) -> String {
    format!("/admin/operations/{id}?version=2")
}

async fn resolve(app: &Router, token: &str, id: &str) -> (StatusCode, Value) {
    s02_request(
        app,
        "POST",
        &format!("/admin/operations/{id}/resolve?version=2"),
        token,
        None,
    )
    .await
}

/// Set a consistent historical deadline under exclusive fixture ownership
async fn backdate(pool: &PgPool, operation_id: Uuid) {
    set_deadline(pool, operation_id, -60_000).await;
}

async fn set_deadline(pool: &PgPool, operation_id: Uuid, offset_ms: i32) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("ALTER TABLE public.administrative_operation_lifecycle DISABLE TRIGGER administrative_operation_lifecycle_transition_guard").execute(&mut *tx).await.unwrap();
    sqlx::query("WITH deadline AS MATERIALIZED (SELECT clock_timestamp()+$2::integer*interval '1 millisecond' AS at) UPDATE public.administrative_operation_lifecycle SET registered_at=deadline.at-interval '5 minutes', expires_at=deadline.at FROM deadline WHERE operation_id=$1")
        .bind(operation_id).bind(offset_ms).execute(&mut *tx).await.unwrap();
    sqlx::query("ALTER TABLE public.administrative_operation_lifecycle ENABLE TRIGGER administrative_operation_lifecycle_transition_guard").execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

async fn blocked_runtime_backend(pool: &PgPool, blocking_pid: i32) -> i32 {
    let runtime_role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1),async {
        loop {
            let waiting: Option<i32> = sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename=$1 AND $2=ANY(pg_blocking_pids(pid))")
                .bind(&runtime_role).bind(blocking_pid).fetch_optional(pool).await.unwrap();
            if let Some(pid) = waiting { break pid; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.expect("isolated runtime backend must reach its barrier")
}

fn effect(expected: &Value, proof: &Value) -> Value {
    serde_json::json!({
        "operation_id": proof["proof_id"],
        "expected_target": expected,
        "proof": { "proof_id": proof["proof_id"], "proof_secret": proof["proof_secret"] },
    })
}

#[tokio::test]
#[ignore = "requires explicitly authorized disposable PostgreSQL 19 M2 fixture"]
async fn registered_effects_and_recovery_are_atomic() {
    let pools = auth_closure::try_pools(8).await.expect("isolated pools");
    let major: i32 =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::integer / 10000")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(major, 19);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let config = AppConfig {
        jwt_access_secret: JWT_SECRET.into(),
        totp_encryption_key: KEY.into(),
        email_outbox_encryption_key: Sensitive::new(KEY.into()),
        email_provider: "smtp".into(),
        email_from: "no-reply@example.test".into(),
        smtp_host: "127.0.0.1".into(),
        smtp_port: listener.local_addr().unwrap().port(),
        smtp_tls_mode: SmtpTlsMode::None,
        ..AppConfig::default()
    };
    let sender = DynEmailSender::from_config(&config).unwrap();
    let app = build_app(AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        sender,
    ));
    let secret = totp_rs::Secret::default().to_bytes().unwrap();
    let encrypted =
        crypto::totp::encrypt_totp_secret(&crypto::totp::parse_totp_key_hex(KEY).unwrap(), &secret)
            .unwrap();
    let hash = crypto::hash_password(PASSWORD).unwrap();
    let owner = actor(&pools.setup, "user", &encrypted, &hash).await;
    let foreign = actor(&pools.setup, "admin", &encrypted, &hash).await;
    let owner_event = Uuid::new_v4();
    let mut setup = pools.setup.begin().await.unwrap();
    sqlx::query("INSERT INTO public.administrative_audit_events (event_id,actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) VALUES ($1,'private_provisioner',$2,'owner_provisioned','success','owner_provisioning','user','owner',$1)")
        .bind(owner_event).bind(owner.id).execute(&mut *setup).await.unwrap();
    sqlx::query("INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES ($1,$2)")
        .bind(owner.id)
        .bind(owner_event)
        .execute(&mut *setup)
        .await
        .unwrap();
    setup.commit().await.unwrap();

    for (action, initial, verified, route_segment) in [
        ("change_role", "active", true, "role"),
        ("suspend_account", "active", true, "suspend"),
        ("disable_account", "active", true, "disable"),
        ("reactivate_account", "suspended", true, "reactivate"),
        ("revoke_session", "active", true, ""),
        (
            "send_password_recovery_email",
            "active",
            true,
            "password-recovery",
        ),
        (
            "resend_email_verification",
            "active",
            false,
            "email-verification",
        ),
    ] {
        let target = actor(&pools.setup, "user", &encrypted, &hash).await;
        sqlx::query("UPDATE public.users SET status=$2,email_verified_at=CASE WHEN $3 THEN email_verified_at ELSE NULL END WHERE id=$1")
            .bind(target.id).bind(initial).bind(verified).execute(&pools.setup).await.unwrap();
        let expected = serde_json::json!({
            "assigned_role":"user", "status":initial, "email_verified":verified,
            "email":format!("{}@example.test",target.id)
        });
        let role = action == "change_role";
        let email = matches!(
            action,
            "send_password_recovery_email" | "resend_email_verification"
        );
        let parameters = if role {
            serde_json::json!({"previous_role":"user","new_role":"support"})
        } else if action == "revoke_session" {
            serde_json::json!({"management_id":target.session})
        } else {
            serde_json::json!({})
        };
        let intent = serde_json::json!({"action":action,"target_user_id":target.id,"expected_target":expected,"parameters":parameters});
        let (status, prepared) =
            s02_request(&app, "POST", PREPARE, &owner.token, Some(intent.clone())).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "prepare {action}: {}",
            prepared["error"]["code"]
        );
        let reference = &prepared["data"];
        let id = reference["operation_id"].as_str().unwrap();
        let identifier = Uuid::parse_str(id).unwrap();
        let (status, early) = resolve(&app, &owner.token, id).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(early["data"]["outcome"], "pending");
        let code = api::modules::two_factor::service::build_totp(&secret, "M2", "fixture")
            .unwrap()
            .generate_current()
            .unwrap();
        let (status, proof_body) = confirm(&app, &owner.token, &intent, reference, &code).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "confirm {action}: {}",
            proof_body["error"]["code"]
        );
        let proof = &proof_body["data"];
        assert_eq!(proof["proof_id"], id);
        assert!(
            chrono::DateTime::parse_from_rfc3339(proof["expires_at"].as_str().unwrap()).unwrap()
                <= chrono::DateTime::parse_from_rfc3339(reference["expires_at"].as_str().unwrap())
                    .unwrap()
        );
        let stored_hash: String =
            sqlx::query_scalar("SELECT secret_hash FROM administrative_action_proofs WHERE id=$1")
                .bind(identifier)
                .fetch_one(&pools.setup)
                .await
                .unwrap();
        assert_ne!(
            stored_hash,
            api::common::tokens::hash_refresh_token(proof["proof_secret"].as_str().unwrap()),
            "legacy verifier must not accept a registered proof"
        );
        let path = if action == "revoke_session" {
            format!(
                "/admin/users/{}/sessions/{}/revoke",
                target.id, target.session
            )
        } else {
            format!("/admin/users/{}/{}", target.id, route_segment)
        };
        let body = if role {
            s02_mutation(target.id, "user", "support", proof, identifier)
        } else {
            effect(&expected, proof)
        };
        let method = if role { "PATCH" } else { "POST" };
        let (first, second) = tokio::join!(
            s02_request(&app, method, &path, &owner.token, Some(body.clone())),
            s02_request(&app, method, &path, &owner.token, Some(body)),
        );
        let winning = if email {
            StatusCode::ACCEPTED
        } else {
            StatusCode::OK
        };
        assert_eq!(
            [first.0, second.0]
                .iter()
                .filter(|&&status| status == winning)
                .count(),
            1,
            "{action} must commit exactly once, got {} and {}",
            first.0,
            second.0
        );
        let evidence: (String, bool, i64, i64) = sqlx::query_as(
            "SELECT r.status, p.consumed_at IS NOT NULL, (SELECT count(*) FROM administrative_audit_events e WHERE e.event_id=r.operation_id AND e.request_id=r.operation_id AND e.correlation_id=r.operation_id AND e.outcome='success'), (SELECT count(*) FROM administrative_email_intents i WHERE i.operation_id=r.operation_id) FROM administrative_operation_lifecycle r JOIN administrative_action_proofs p ON p.id=r.operation_id WHERE r.operation_id=$1"
        ).bind(identifier).fetch_one(&pools.setup).await.unwrap();
        assert_eq!(evidence, ("committed".into(), true, 1, i64::from(email)));
        let (status, status_body) =
            s02_request(&app, "GET", &outcome_path(id), &owner.token, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(status_body["data"]["outcome"], "committed");
        assert_eq!(resolve(&app, &owner.token, id).await.1, status_body);
        if email {
            assert_eq!(status_body["data"]["dispatch_state"], "pending");
        }
        assert_eq!(
            resolve(&app, &foreign.token, id).await.1["data"]["outcome"],
            "unknown"
        );
    }
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "durable acceptance must not contact SMTP"
    );

    let abandoned = actor(&pools.setup, "user", &encrypted, &hash).await;
    let expected = s02_expected(abandoned.id, "user");
    let intent = serde_json::json!({"action":"suspend_account","target_user_id":abandoned.id,"expected_target":expected,"parameters":{}});
    let (status, prepared) =
        s02_request(&app, "POST", PREPARE, &owner.token, Some(intent.clone())).await;
    assert_eq!(status, StatusCode::OK);
    let reference = &prepared["data"];
    let id = reference["operation_id"].as_str().unwrap();
    let identifier = Uuid::parse_str(id).unwrap();
    let code = api::modules::two_factor::service::build_totp(&secret, "M2", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let (status, proof_body) = confirm(&app, &owner.token, &intent, reference, &code).await;
    assert_eq!(status, StatusCode::OK);
    backdate(&pools.setup, identifier).await;
    let (status, pending) = s02_request(&app, "GET", &outcome_path(id), &owner.token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pending["data"]["outcome"], "pending");

    let mut barrier = pools.setup.begin().await.unwrap();
    sqlx::query("SELECT operation_id FROM administrative_operation_lifecycle WHERE operation_id=$1 FOR UPDATE")
        .bind(identifier).execute(&mut *barrier).await.unwrap();
    assert_eq!(
        resolve(&app, &owner.token, id).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let state: String = sqlx::query_scalar(
        "SELECT status FROM administrative_operation_lifecycle WHERE operation_id=$1",
    )
    .bind(identifier)
    .fetch_one(&mut *barrier)
    .await
    .unwrap();
    assert_eq!(state, "prepared");
    barrier.rollback().await.unwrap();

    // Discard the committed resolver response before any client reads the body
    let mut lost_reply = Request::builder()
        .method("POST")
        .uri(format!("/admin/operations/{id}/resolve?version=2"))
        .header("authorization", format!("Bearer {}", owner.token))
        .body(Body::empty())
        .unwrap();
    lost_reply.extensions_mut().insert(ConnectInfo(test_addr()));
    drop(app.clone().oneshot(lost_reply).await.unwrap());

    let (left, right) = tokio::join!(
        resolve(&app, &owner.token, id),
        resolve(&app, &owner.token, id)
    );
    assert_eq!(left.0, StatusCode::OK);
    assert_eq!(right, left);
    assert_eq!(left.1["data"]["outcome"], "not_executed");
    let path = format!("/admin/users/{}/suspend", abandoned.id);
    let proof = &proof_body["data"];
    let (rejected, _) = s02_request(
        &app,
        "POST",
        &path,
        &owner.token,
        Some(effect(&expected, proof)),
    )
    .await;
    assert!(
        rejected.is_client_error(),
        "terminal nonexecution must prevent a delayed effect"
    );
    let evidence: (String, bool, i64, String) = sqlx::query_as(
        "SELECT r.status,p.consumed_at IS NULL,(SELECT count(*) FROM administrative_audit_events WHERE event_id=r.operation_id),u.status FROM administrative_operation_lifecycle r JOIN administrative_action_proofs p ON p.id=r.operation_id JOIN users u ON u.id=r.target_user_id WHERE r.operation_id=$1"
    ).bind(identifier).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(evidence, ("not_executed".into(), true, 0, "active".into()));
    // Model a backward clock step with an already terminal fixture whose deadline is in the future
    let shifted = Uuid::new_v4();
    sqlx::query("INSERT INTO administrative_operation_lifecycle (operation_id,actor_user_id,actor_session_id,administrative_security_epoch,target_user_id,action,intent_fingerprint,status,registered_at,expires_at,terminal_at) SELECT $1,u.id,$2,u.administrative_security_epoch,$3,'suspend_account',decode(repeat('11',32),'hex'),'not_executed',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP+interval '5 minutes',CURRENT_TIMESTAMP+interval '5 minutes' FROM users u WHERE u.id=$4")
        .bind(shifted).bind(owner.session).bind(abandoned.id).bind(owner.id).execute(&pools.setup).await.unwrap();
    assert_eq!(
        resolve(&app, &owner.token, &shifted.to_string()).await.1["data"]["outcome"],
        "not_executed"
    );
    // Stop only the task-owned runtime backend waiting for its audit write
    let crashed = actor(&pools.setup, "user", &encrypted, &hash).await;
    let expected = s02_expected(crashed.id, "user");
    let intent = serde_json::json!({"action":"suspend_account","target_user_id":crashed.id,"expected_target":expected,"parameters":{}});
    let (status, prepared) =
        s02_request(&app, "POST", PREPARE, &owner.token, Some(intent.clone())).await;
    assert_eq!(status, StatusCode::OK);
    let reference = &prepared["data"];
    let id = Uuid::parse_str(reference["operation_id"].as_str().unwrap()).unwrap();
    let code = api::modules::two_factor::service::build_totp(&secret, "M2", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let (status, issued) = confirm(&app, &owner.token, &intent, reference, &code).await;
    assert_eq!(status, StatusCode::OK);
    let body = effect(&expected, &issued["data"]);
    let crash_path = format!("/admin/users/{}/suspend", crashed.id);
    let mut audit_gate = pools.setup.begin().await.unwrap();
    sqlx::query("LOCK TABLE public.administrative_audit_events IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *audit_gate)
        .await
        .unwrap();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *audit_gate)
        .await
        .unwrap();
    let in_flight = {
        let app = app.clone();
        let token = owner.token.clone();
        let path = crash_path.clone();
        let body = body.clone();
        tokio::spawn(async move { s02_request(&app, "POST", &path, &token, Some(body)).await })
    };
    let backend = blocked_runtime_backend(&pools.setup, gate_pid).await;
    let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(backend)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert!(terminated);
    audit_gate.rollback().await.unwrap();
    assert!(in_flight.await.unwrap().0.is_server_error());
    let rolled_back: (String,bool,i64,String) = sqlx::query_as(
        "SELECT r.status,p.consumed_at IS NULL,(SELECT count(*) FROM administrative_audit_events WHERE event_id=r.operation_id),u.status FROM administrative_operation_lifecycle r JOIN administrative_action_proofs p ON p.id=r.operation_id JOIN users u ON u.id=r.target_user_id WHERE r.operation_id=$1"
    ).bind(id).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(rolled_back, ("prepared".into(), true, 0, "active".into()));
    backdate(&pools.setup, id).await;
    let id_text = id.to_string();
    let (resolution, delayed) = tokio::join!(
        resolve(&app, &owner.token, &id_text),
        s02_request(&app, "POST", &crash_path, &owner.token, Some(body))
    );
    assert_eq!(resolution.0, StatusCode::OK);
    assert_eq!(resolution.1["data"]["outcome"], "not_executed");
    assert!(delayed.0.is_client_error());

    let target = actor(&pools.setup, "user", &encrypted, &hash).await;
    let code = api::modules::two_factor::service::build_totp(&secret, "M2", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    status_waits_for_commit_at_deadline(&app, &pools.setup, &owner, &target, &code).await;
}

async fn status_waits_for_commit_at_deadline(
    app: &Router,
    pool: &PgPool,
    owner: &Actor,
    target: &Actor,
    code: &str,
) {
    let expected = s02_expected(target.id, "user");
    let intent = serde_json::json!({"action":"suspend_account","target_user_id":target.id,"expected_target":expected,"parameters":{}});
    let (status, prepared) =
        s02_request(app, "POST", PREPARE, &owner.token, Some(intent.clone())).await;
    assert_eq!(status, StatusCode::OK);
    let reference = &prepared["data"];
    let id_text = reference["operation_id"].as_str().unwrap().to_owned();
    let id = Uuid::parse_str(&id_text).unwrap();
    let (status, issued) = confirm(app, &owner.token, &intent, reference, code).await;
    assert_eq!(status, StatusCode::OK);
    let body = effect(&expected, &issued["data"]);

    let trigger = format!(
        "CREATE FUNCTION public.b02b_wait_for_commit() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN PERFORM pg_advisory_xact_lock(46214095602); RETURN NEW; END $$;
         CREATE CONSTRAINT TRIGGER b02b_wait_for_commit AFTER UPDATE ON public.administrative_operation_lifecycle
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
         WHEN (NEW.operation_id = '{id}'::uuid AND NEW.status = 'committed')
         EXECUTE FUNCTION public.b02b_wait_for_commit();"
    );
    sqlx::raw_sql(&trigger).execute(pool).await.unwrap();
    let mut barrier = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(46214095602)")
        .execute(&mut *barrier)
        .await
        .unwrap();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *barrier)
        .await
        .unwrap();
    set_deadline(pool, id, 1_250).await;
    let effect_task = {
        let app = app.clone();
        let token = owner.token.clone();
        let path = format!("/admin/users/{}/suspend", target.id);
        tokio::spawn(async move { s02_request(&app, "POST", &path, &token, Some(body)).await })
    };
    let committing_backend = blocked_runtime_backend(pool, gate_pid).await;
    let before_commit: String = sqlx::query_scalar(
        "SELECT status FROM public.administrative_operation_lifecycle WHERE operation_id=$1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(before_commit, "prepared");

    // Start recovery after the deadline while the eligible commit remains in flight
    sqlx::query("SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM (expires_at-clock_timestamp())))+0.01) FROM public.administrative_operation_lifecycle WHERE operation_id=$1")
        .bind(id).execute(pool).await.unwrap();
    let status_task = {
        let app = app.clone();
        let token = owner.token.clone();
        let id = id_text.clone();
        tokio::spawn(async move { resolve(&app, &token, &id).await })
    };
    blocked_runtime_backend(pool, committing_backend).await;
    barrier.rollback().await.unwrap();
    assert_eq!(effect_task.await.unwrap().0, StatusCode::OK);
    let (status, outcome) = status_task.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outcome["data"]["outcome"], "committed");
    sqlx::raw_sql("DROP TRIGGER b02b_wait_for_commit ON public.administrative_operation_lifecycle; DROP FUNCTION public.b02b_wait_for_commit()")
        .execute(pool).await.unwrap();
}
