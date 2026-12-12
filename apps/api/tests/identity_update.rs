mod support {
    #[path = "auth_closure.rs"]
    pub mod auth_closure;
}

use api::common::{email::DynEmailSender, jwt::encode_access_token};
use api::config::AppConfig;
use api::{build_app, AppState};
use axum::{body::Body, extract::ConnectInfo, http::Request, Router};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

async fn request(app: Router, method: &str, token: &str, body: Value) -> (u16, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri("/auth/me")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:43000".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let res = app.oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn identity_update_persists_only_session_owner_and_preserves_security() {
    let pools = support::auth_closure::try_pools(8)
        .await
        .expect("explicit isolated AuthServer PostgreSQL pools are required");
    let setup_pool = &pools.setup;
    let runtime_pool = &pools.runtime;
    let config = AppConfig::default();
    let owner = Uuid::new_v4();
    let other = Uuid::new_v4();
    for id in [owner, other] {
        sqlx::query("INSERT INTO users (id, email, name, password_hash, status) VALUES ($1, $2, 'Legacy User', 'unchanged-hash', 'active')")
            .bind(id).bind(format!("identity-{id}@example.com")).execute(setup_pool).await.unwrap();
    }
    let session =
        api::modules::sessions::repository::create_session(runtime_pool, owner, None, None)
            .await
            .unwrap();
    let jwt = encode_access_token(&config.jwt_access_secret, owner, session.id, 900).unwrap();
    let app = build_app(AppState::new(
        config,
        runtime_pool.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    ));
    let (status, legacy) = request(app.clone(), "GET", &jwt, Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(legacy["data"]["name"], "Legacy User");
    assert!(legacy["data"]["first_name"].is_null());

    for body in [
        json!({}),
        json!({"first_name":"A"}),
        json!({"last_name":"B"}),
        json!({"first_name":" ","last_name":"B"}),
        json!({"first_name":"A","last_name":" "}),
        json!({"first_name":"A".repeat(101),"last_name":"B"}),
        json!({"first_name":"A","last_name":"𐐀".repeat(101)}),
        json!({"first_name":"A","last_name":"B","user_id":other}),
    ] {
        let (status, _) = request(app.clone(), "PATCH", &jwt, body).await;
        assert!(
            [400, 422].contains(&status),
            "invalid input status {status}"
        );
    }
    let unchanged = api::modules::users::repository::find_user_by_id(setup_pool, owner)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.name.as_deref(), Some("Legacy User"));
    assert!(unchanged.first_name.is_none());
    for (first, last) in [
        (
            "Fernando Enrique".to_string(),
            "Montejo Herrera".to_string(),
        ),
        ("Élodie 李-Anne".to_string(), "𐐀".repeat(100)),
        ("Fernando".to_string(), "Montejo Herrera".to_string()),
    ] {
        let (status, updated) = request(
            app.clone(),
            "PATCH",
            &jwt,
            json!({"first_name":format!("  {first}  "),"last_name":format!("  {last}  ")}),
        )
        .await;
        assert_eq!(status, 200, "{updated}");
        assert_eq!(updated["data"]["first_name"], first);
        assert_eq!(updated["data"]["last_name"], last);
        assert_eq!(updated["data"]["name"], format!("{first} {last}"));
        assert!(updated["data"]["password_hash"].is_null());
        assert!(updated["data"]["access_token"].is_null());
        let row = api::modules::users::repository::find_user_by_id(setup_pool, owner)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.first_name.as_deref(), Some(first.as_str()));
        assert_eq!(row.last_name.as_deref(), Some(last.as_str()));
        assert_eq!(row.name, Some(format!("{first} {last}")));
        assert_eq!(row.password_hash.as_deref(), Some("unchanged-hash"));
        assert!(row.email_verified_at.is_none());
        assert_eq!(row.status, "active");
    }
    let other_row = api::modules::users::repository::find_user_by_id(setup_pool, other)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(other_row.name.as_deref(), Some("Legacy User"));
    assert!(other_row.first_name.is_none());
    assert_eq!(request(app.clone(), "GET", &jwt, Value::Null).await.0, 200);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
        .bind(owner)
        .fetch_one(setup_pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        request(
            app.clone(),
            "PATCH",
            "invalid",
            json!({"first_name":"A","last_name":"B"})
        )
        .await
        .0,
        401
    );
    api::modules::sessions::repository::revoke_session(runtime_pool, session.id)
        .await
        .unwrap();
    assert_eq!(
        request(
            app,
            "PATCH",
            &jwt,
            json!({"first_name":"A","last_name":"B"})
        )
        .await
        .0,
        401
    );
    for id in [owner, other] {
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(setup_pool)
            .await
            .unwrap();
    }
}
