use super::*;

const PREPARE: &str = "/admin/operation-references/v2";
const LIST: &str = "/admin/operations?version=2";

fn intent(target: Uuid) -> Value {
    serde_json::json!({
        "action": "suspend_account",
        "target_user_id": target,
        "expected_target": s02_expected(target, "user"),
        "parameters": {},
    })
}

async fn prepare(app: &Router, token: &str, target: Uuid) -> (StatusCode, Value) {
    s02_request(app, "POST", PREPARE, token, Some(intent(target))).await
}

async fn read(app: &Router, path: &str, token: &str) -> (StatusCode, Value) {
    let (status, cache, result) = request(app, path, Some(token)).await;
    assert_eq!(cache, "private, no-store");
    (status, result)
}

async fn outcome(app: &Router, token: &str, id: Uuid) -> Value {
    let (status, result) = read(app, &format!("/admin/operations/{id}?version=2"), token).await;
    assert_eq!(status, StatusCode::OK);
    result["data"].clone()
}

async fn pools() -> auth_closure::TestPools {
    let pools = auth_closure::try_pools(8).await.expect("isolated pools");
    let major: i32 =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::integer / 10000")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(major, 19);
    pools
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL 19 identities and disposable database"]
async fn registered_operations_are_bounded_and_session_owned() {
    let pools = pools().await;
    let secret = totp_rs::Secret::default().to_bytes().unwrap();
    let encrypted =
        crypto::totp::encrypt_totp_secret(&crypto::totp::parse_totp_key_hex(KEY).unwrap(), &secret)
            .unwrap();
    let hash = crypto::hash_password(PASSWORD).unwrap();
    let actor = |role| super::actor(&pools.setup, role, &encrypted, &hash);
    let who = actor("admin").await;
    let foreign = actor("admin").await;
    let ordinary = actor("user").await;
    let target = actor("user").await;
    let other_target = actor("user").await;
    let second_session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+interval '1 hour','password',clock_timestamp()-interval '2 seconds','totp',clock_timestamp()-interval '1 second',administrative_security_epoch FROM public.users WHERE id=$2")
        .bind(second_session).bind(who.id).execute(&pools.setup).await.unwrap();
    let second = encode_access_token(JWT_SECRET, who.id, second_session, 3600).unwrap();
    let app = s02_app(&pools.runtime);
    let (left, right) = tokio::join!(
        prepare(&app, &who.token, target.id),
        prepare(&app, &second, target.id)
    );
    let (success, denied, winner, loser, winning_session) = if left.0 == StatusCode::OK {
        (left, right, &who.token, &second, who.session)
    } else {
        (right, left, &second, &who.token, second_session)
    };
    assert_eq!(success.0, StatusCode::OK);
    assert_eq!(denied.0, StatusCode::CONFLICT);
    assert_eq!(denied.1["error"]["code"], "ADMIN_OPERATION_CONFLICT");
    assert!(denied.1.get("data").is_none());
    let reference = &success.1["data"];
    assert_eq!(reference["version"], 2);
    assert_eq!(reference.as_object().unwrap().len(), 4);
    let id = Uuid::parse_str(reference["operation_id"].as_str().unwrap()).unwrap();
    let deadline =
        chrono::DateTime::parse_from_rfc3339(reference["expires_at"].as_str().unwrap()).unwrap();
    let binding: (Uuid, Uuid, Uuid, bool, String, i32, chrono::DateTime<chrono::Utc>) =
        sqlx::query_as("SELECT r.actor_user_id, r.actor_session_id, r.target_user_id, r.administrative_security_epoch=u.administrative_security_epoch, r.action, octet_length(r.intent_fingerprint), r.expires_at FROM public.administrative_operation_lifecycle r JOIN public.users u ON u.id=r.actor_user_id WHERE r.operation_id=$1")
            .bind(id).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(
        binding,
        (
            who.id,
            winning_session,
            target.id,
            true,
            "suspend_account".into(),
            32,
            deadline.with_timezone(&chrono::Utc)
        )
    );

    assert_eq!(
        prepare(&app, winner, other_target.id).await.0,
        StatusCode::OK
    );
    assert_eq!(
        prepare(&app, &ordinary.token, target.id).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        outcome(&app, winner, id).await,
        serde_json::json!({"operation_id":id,"outcome":"pending"})
    );
    let unknown = serde_json::json!({"operation_id":id,"outcome":"unknown"});
    for token in [loser, &foreign.token] {
        assert_eq!(outcome(&app, token, id).await, unknown);
        let (status, page) = read(&app, LIST, token).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["data"]["items"], serde_json::json!([]));
    }
    let (status, legacy) = read(&app, &format!("/admin/operations/{id}"), winner).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(legacy["data"], unknown);
    assert_eq!(
        read(&app, &format!("/admin/operations/{id}?version=1"), winner)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (status, page) = read(&app, &format!("{LIST}&limit=1"), winner).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"]["items"].as_array().unwrap().len(), 1);
    let item = &page["data"]["items"][0];
    assert_eq!(item["status"], "registered");
    assert_eq!(item.as_object().unwrap().len(), 4);
    let cursor = &page["data"]["next_cursor"];
    let cursor_time = cursor["registered_at"]
        .as_str()
        .unwrap()
        .replace('+', "%2B");
    let cursor_id = cursor["operation_id"].as_str().unwrap();
    let (status, next) = read(
        &app,
        &format!("{LIST}&limit=1&after_registered_at={cursor_time}&after_operation_id={cursor_id}"),
        winner,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(next["data"]["items"].as_array().unwrap().len(), 1);
    assert_ne!(
        next["data"]["items"][0]["operation_id"],
        item["operation_id"]
    );
    assert!(next["data"]["next_cursor"].is_null());
    for query in [
        "version=1",
        "version=2&limit=101",
        "version=2&limit=0",
        "version=2&version=2",
        "version=2&actor_user_id=hidden",
    ] {
        assert_eq!(
            read(&app, &format!("/admin/operations?{query}"), winner)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }

    let code = api::modules::two_factor::service::build_totp(&secret, "B02a", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    for preserve_version in [true, false] {
        let mut confirmation = intent(target.id);
        let mut supplied = reference.clone();
        if !preserve_version {
            supplied.as_object_mut().unwrap().remove("version");
        }
        confirmation["operation_reference"] = supplied;
        confirmation["password"] = Value::String(PASSWORD.into());
        confirmation["totp_code"] = Value::String(code.clone());
        let (status, _) = s02_request(
            &app,
            "POST",
            "/admin/confirmations",
            winner,
            Some(confirmation),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "M1 reference cannot authorize C06"
        );
    }
    let effects: (i64, i64) = sqlx::query_as("SELECT (SELECT count(*) FROM public.administrative_action_proofs), (SELECT count(*) FROM public.administrative_audit_events)")
        .fetch_one(&pools.setup).await.unwrap();
    assert_eq!(effects, (0, 0));

    let acl: (bool, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege(current_user,'public.administrative_operation_lifecycle','SELECT'), \
         has_column_privilege(current_user,'public.administrative_operation_lifecycle','intent_fingerprint','INSERT'), \
         has_column_privilege(current_user,'public.administrative_operation_lifecycle','expires_at','INSERT'), \
         has_column_privilege(current_user,'public.administrative_operation_lifecycle','status','UPDATE'), \
         has_table_privilege(current_user,'public.administrative_operation_lifecycle','DELETE')",
    ).fetch_one(&pools.runtime).await.unwrap();
    assert_eq!(acl, (true, true, false, true, false));
    for query in [
        "UPDATE public.administrative_operation_lifecycle SET expires_at=clock_timestamp() WHERE operation_id=$1",
        "DELETE FROM public.administrative_operation_lifecycle WHERE operation_id=$1",
    ] {
        let denied = sqlx::query(query)
            .bind(id)
            .execute(&pools.runtime)
            .await
            .unwrap_err();
        assert_eq!(
            denied
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref(),
            Some("42501")
        );
    }
    let invalid = sqlx::query("INSERT INTO public.administrative_operation_lifecycle (operation_id,actor_user_id,actor_session_id,administrative_security_epoch,target_user_id,action,intent_fingerprint) VALUES (gen_random_uuid(),$1,$2,$3,$4,'unknown',decode('aa','hex'))")
        .bind(who.id).bind(winning_session).bind(0_i64).bind(target.id)
        .execute(&pools.runtime).await.unwrap_err();
    assert_eq!(
        invalid
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("23514")
    );

    for _ in 2..16 {
        assert_eq!(
            prepare(&app, winner, actor("user").await.id).await.0,
            StatusCode::OK
        );
    }
    let (status, refused) = prepare(&app, winner, actor("user").await.id).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused["error"]["code"], "ADMIN_RATE_LIMITED");

    // Simulate an elapsed deadline exclusively inside the isolated setup transaction
    let mut clock_fixture = pools.setup.begin().await.unwrap();
    sqlx::query("ALTER TABLE public.administrative_operation_lifecycle DISABLE TRIGGER administrative_operation_lifecycle_transition_guard")
        .execute(&mut *clock_fixture).await.unwrap();
    sqlx::query("UPDATE public.administrative_operation_lifecycle SET registered_at=CURRENT_TIMESTAMP-interval '10 minutes', expires_at=CURRENT_TIMESTAMP-interval '5 minutes' WHERE operation_id=$1")
        .bind(id).execute(&mut *clock_fixture).await.unwrap();
    sqlx::query("ALTER TABLE public.administrative_operation_lifecycle ENABLE TRIGGER administrative_operation_lifecycle_transition_guard")
        .execute(&mut *clock_fixture).await.unwrap();
    clock_fixture.commit().await.unwrap();
    assert_eq!(outcome(&app, winner, id).await["outcome"], "pending");
    assert_eq!(prepare(&app, winner, target.id).await.0, StatusCode::OK);
    let state: String = sqlx::query_scalar(
        "SELECT status FROM public.administrative_operation_lifecycle WHERE operation_id=$1",
    )
    .bind(id)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(state, "not_executed");

    sqlx::query("INSERT INTO public.administrative_operation_lifecycle (operation_id,actor_user_id,actor_session_id,administrative_security_epoch,target_user_id,action,intent_fingerprint,registered_at,expires_at) SELECT gen_random_uuid(),u.id,$2,u.administrative_security_epoch,$3,'suspend_account',decode(repeat('aa',32),'hex'),CURRENT_TIMESTAMP-interval '10 minutes',CURRENT_TIMESTAMP-interval '5 minutes' FROM public.users u CROSS JOIN generate_series(1,4096) WHERE u.id=$1")
        .bind(foreign.id).bind(foreign.session).bind(target.id).execute(&pools.setup).await.unwrap();
    let (status, recovery) = read(
        &app,
        &format!("{LIST}&view=recovery&limit=100"),
        &foreign.token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = recovery["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 100);
    assert!(items.iter().all(|item| item["status"] == "prepared"));
    assert!(recovery["data"]["next_cursor"].is_object());
    let (status, refused) = prepare(&app, &foreign.token, target.id).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused["error"]["code"], "ADMIN_RATE_LIMITED");
    let retained: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_operation_lifecycle WHERE actor_user_id=$1",
    )
    .bind(foreign.id)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(retained, 4096);
    let (status, page) = read(&app, &format!("{LIST}&limit=100"), &foreign.token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"]["items"].as_array().unwrap().len(), 100);
    assert!(page["data"]["next_cursor"].is_object());
    let (status, recovery) = read(
        &app,
        &format!("{LIST}&view=recovery&limit=100"),
        &foreign.token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let items = recovery["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 8);
    assert!(items.iter().all(|item| item["status"] == "registered"));
    assert!(recovery["data"]["next_cursor"].is_null());
    assert_eq!(
        read(&app, &format!("{LIST}&view=unknown"), &foreign.token)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    sqlx::query("UPDATE public.sessions SET revoked_at=clock_timestamp() WHERE id=$1")
        .bind(winning_session)
        .execute(&pools.setup)
        .await
        .unwrap();
    assert_eq!(read(&app, LIST, winner).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        read(&app, &format!("/admin/operations/{id}?version=2"), winner)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let preserved: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM public.administrative_operation_lifecycle WHERE operation_id=$1)")
        .bind(id).fetch_one(&pools.setup).await.unwrap();
    assert!(preserved);

    sqlx::query("UPDATE public.sessions SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1")
        .bind(foreign.session).execute(&pools.setup).await.unwrap();
    let renewed_session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+interval '1 hour','password',clock_timestamp()-interval '2 seconds','totp',clock_timestamp()-interval '1 second',administrative_security_epoch FROM public.users WHERE id=$2")
        .bind(renewed_session).bind(foreign.id).execute(&pools.setup).await.unwrap();
    let renewed = encode_access_token(JWT_SECRET, foreign.id, renewed_session, 3600).unwrap();
    let (status, reopened) = prepare(&app, &renewed, target.id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reopened["data"]["version"], 2);
    let (retained, revoked): (i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.administrative_operation_lifecycle WHERE actor_user_id = $1),
                revoked_at IS NOT NULL
         FROM public.sessions WHERE id = $2",
    )
    .bind(foreign.id)
    .bind(foreign.session)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(retained, 4096 - 128 + 1);
    assert!(
        revoked,
        "expiry must remain durable after bounded reclamation"
    );
    assert_eq!(
        read(&app, LIST, &foreign.token).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 19 upgraded with the existing S05b proof and audit fixture"]
async fn upgrade_preserves_preexisting_c08_receipt() {
    let pools = pools().await;
    let bindings: Vec<(Uuid, Uuid, Uuid, Option<String>)> = sqlx::query_as(
        "SELECT p.id, p.actor_user_id, p.actor_session_id, i.state FROM public.administrative_action_proofs p \
         JOIN public.administrative_audit_events e ON e.event_id=p.id \
         LEFT JOIN public.administrative_email_intents i ON i.operation_id=p.id \
         JOIN public.users u ON u.id=p.actor_user_id \
         JOIN public.sessions s ON s.id=p.actor_session_id AND s.user_id=u.id \
         WHERE p.consumed_at IS NOT NULL AND (e.action='role_changed' OR i.state='pending') \
         AND u.status='active' AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp() \
         AND s.administrative_security_epoch=u.administrative_security_epoch",
    ).fetch_all(&pools.setup).await.expect("retained pre-migration receipts");
    let baseline: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    if baseline.ends_with("_mail") {
        assert!(
            bindings
                .iter()
                .any(|entry| entry.3.as_deref() == Some("pending")),
            "the pre-migration native email receipt must exist"
        );
    } else {
        assert!(
            bindings.iter().any(|entry| entry.3.is_none()),
            "the pre-migration native role receipt must exist"
        );
    }
    let app = s02_app(&pools.runtime);
    for (id, actor_id, session_id, dispatch) in bindings {
        let token = encode_access_token(JWT_SECRET, actor_id, session_id, 3600).unwrap();
        let mut expected = serde_json::json!({"operation_id":id,"outcome":"committed"});
        if let Some(dispatch) = dispatch {
            expected["dispatch_state"] = dispatch.into();
        }
        let (status, legacy) = read(&app, &format!("/admin/operations/{id}"), &token).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(legacy["data"], expected);
        assert_eq!(outcome(&app, &token, id).await, expected);
        let (status, page) = read(&app, LIST, &token).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["data"]["items"], serde_json::json!([]));
    }
}
