//! Production account and session acknowledgement loss and caller-disconnect checks

#[path = "support/auth_closure.rs"]
mod auth_closure;

use api::common::{crypto, email::DynEmailSender, jwt::encode_access_token};
use api::{build_app, config::AppConfig, AppState};
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{Request, StatusCode},
    Router,
};
use serde_json::{json, Value};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    PgPool,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tower::ServiceExt;
use uuid::Uuid;

const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const JWT: &str = "isolated-s03-uncertainty-bearer-signing-secret";
const PASSWORD: &str = "Isolated-S03-Uncertainty-Password-42";

struct Actor {
    id: Uuid,
    token: String,
}
async fn actor(pool: &PgPool, encrypted: &str, hash: &str) -> Actor {
    let id = Uuid::new_v4();
    let session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.users(id,email,role,status,email_verified_at,password_hash,totp_enabled_at,totp_secret_encrypted) VALUES($1,$2,'user','active',clock_timestamp(),$3,clock_timestamp()-interval '10 seconds',$4)")
        .bind(id).bind(format!("{id}@example.test")).bind(hash).bind(encrypted).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO public.sessions(id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+interval '1 hour','password',clock_timestamp()-interval '2 seconds','totp',clock_timestamp()-interval '1 second',administrative_security_epoch FROM public.users WHERE id=$2")
        .bind(session).bind(id).execute(pool).await.unwrap();
    Actor {
        id,
        token: encode_access_token(JWT, id, session, 3600).unwrap(),
    }
}
fn app(pool: PgPool) -> Router {
    let config = AppConfig {
        jwt_access_secret: JWT.into(),
        totp_encryption_key: KEY.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    build_app(AppState::new(
        config,
        pool,
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    ))
}
async fn request(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"));
    let body = if let Some(body) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&body).unwrap())
    } else {
        Body::empty()
    };
    let mut request = builder.body(body).unwrap();
    request.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 8, 1, 1)),
        45001,
    )));
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(
        response.headers().get("cache-control").unwrap(),
        "private, no-store"
    );
    let status = response.status();
    let body = to_bytes(response.into_body(), 8192).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}
fn expected(target: Uuid) -> Value {
    json!({"assigned_role":"user","status":"active","email_verified":true,"email":format!("{target}@example.test")})
}
async fn confirm(
    app: &Router,
    owner: &Actor,
    target: Uuid,
    secret: &[u8],
    selector: Option<Uuid>,
) -> Value {
    let code = api::modules::two_factor::service::build_totp(secret, "S03", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let (action, parameters) = match selector {
        Some(id) => ("revoke_session", json!({"management_id":id})),
        None => ("suspend_account", json!({})),
    };
    let (status, result) = request(
        app,
        "POST",
        "/admin/confirmations",
        &owner.token,
        Some(
            json!({"action":action,"target_user_id":target,"expected_target":expected(target),
        "password":PASSWORD,"totp_code":code,"parameters":parameters}),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "confirmation failed: {}",
        result["error"]["code"]
    );
    result["data"].clone()
}
fn mutation(target: Uuid, proof: &Value, id: Uuid) -> Value {
    json!({"operation_id":id,"expected_target":expected(target),"proof":{"proof_id":proof["proof_id"],"proof_secret":proof["proof_secret"]}})
}
async fn state(
    pool: &PgPool,
    target: Uuid,
    selector: Option<Uuid>,
    id: Uuid,
) -> (String, bool, i64, bool, bool) {
    let (status, consumed, audits): (String, bool, i64) = sqlx::query_as("SELECT u.status,p.consumed_at IS NOT NULL,(SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$2) FROM public.users u JOIN public.administrative_action_proofs p ON p.id=$2 WHERE u.id=$1")
        .bind(target).bind(id).fetch_one(pool).await.unwrap();
    let (session_revoked, tokens_revoked) = if let Some(id) = selector {
        sqlx::query_as("SELECT s.revoked_at IS NOT NULL, NOT EXISTS (SELECT 1 FROM public.refresh_tokens t WHERE t.session_id=s.id AND t.revoked_at IS NULL) FROM public.sessions s WHERE s.id=$1")
            .bind(id).fetch_one(pool).await.unwrap()
    } else {
        (false, false)
    };
    (status, consumed, audits, session_revoked, tokens_revoked)
}
async fn selected_session(pool: &PgPool, target: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions(id,user_id,expires_at) VALUES($1,$2,clock_timestamp()+interval '1 hour')")
        .bind(id).bind(target).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO public.refresh_tokens(id,session_id,token_hash,token_family_id,expires_at) VALUES($1,$2,$3,$4,clock_timestamp()+interval '1 hour')")
        .bind(Uuid::new_v4()).bind(id).bind(Uuid::new_v4().to_string()).bind(Uuid::new_v4()).execute(pool).await.unwrap();
    id
}
fn route(target: Uuid, selector: Option<Uuid>) -> String {
    match selector {
        Some(id) => format!("/admin/users/{target}/sessions/{id}/revoke"),
        None => format!("/admin/users/{target}/suspend"),
    }
}

struct Fault {
    command: &'static [u8],
    armed: AtomicBool,
    seen: AtomicUsize,
    commits: AtomicUsize,
    begins: AtomicUsize,
    stalled: AtomicBool,
    completed: AtomicUsize,
    reached: tokio::sync::Notify,
}
struct Proxy {
    port: u16,
    fault: Arc<Fault>,
    task: tokio::task::JoinHandle<()>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}
impl Proxy {
    async fn start(options: &PgConnectOptions, command: &'static [u8]) -> Self {
        let host: IpAddr = options
            .get_host()
            .parse()
            .expect("isolated host must be an IP");
        assert!(host.is_loopback(), "proxy upstream must be loopback");
        let upstream = SocketAddr::new(host, options.get_port());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let fault = Arc::new(Fault {
            command,
            armed: AtomicBool::new(false),
            seen: AtomicUsize::new(0),
            commits: AtomicUsize::new(0),
            begins: AtomicUsize::new(0),
            stalled: AtomicBool::new(false),
            completed: AtomicUsize::new(0),
            reached: tokio::sync::Notify::new(),
        });
        let shared = fault.clone();
        let (shutdown, mut shutdown_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted=listener.accept()=>{ let Ok((client,_))=accepted else { break }; let fault=shared.clone(); connections.spawn(async move { let server=TcpStream::connect(upstream).await.unwrap(); relay(client,server,fault).await; }); },
                    _=connections.join_next(),if !connections.is_empty()=>{}
                }
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });
        Self {
            port,
            fault,
            task,
            shutdown: Some(shutdown),
        }
    }
    async fn pool(&self, options: PgConnectOptions) -> PgPool {
        PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(
                options
                    .host("127.0.0.1")
                    .port(self.port)
                    .ssl_mode(PgSslMode::Disable),
            )
            .await
            .expect("isolated proxy connection")
    }
    fn arm(&self) {
        self.fault.armed.store(true, Ordering::SeqCst);
    }

    async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        let _ = (&mut self.task).await;
    }
}
impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// Observe full protocol frames without recording credential-bearing bytes
async fn relay(client: TcpStream, server: TcpStream, fault: Arc<Fault>) {
    let (mut cr, mut cw) = client.into_split();
    let (mut sr, mut sw) = server.into_split();
    let targeted = Arc::new(AtomicBool::new(false));
    let frontend_target = targeted.clone();
    let frontend_fault = fault.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        let mut startup = true;
        let mut pending = Vec::new();
        let mut bytes = [0u8; 16384];
        loop {
            let n = cr.read(&mut bytes).await?;
            if n == 0 {
                break;
            }
            pending.extend_from_slice(&bytes[..n]);
            loop {
                let header = if startup { 4 } else { 5 };
                if pending.len() < header {
                    break;
                }
                let length = u32::from_be_bytes(if startup {
                    pending[..4].try_into().unwrap()
                } else {
                    pending[1..5].try_into().unwrap()
                }) as usize;
                assert!(
                    (4..=1024 * 1024).contains(&length),
                    "bounded PostgreSQL frame"
                );
                let frame = length + usize::from(!startup);
                if pending.len() < frame {
                    break;
                }
                if !startup
                    && pending[0] == b'Q'
                    && frontend_fault.armed.load(Ordering::SeqCst)
                    && pending[5..frame]
                        .strip_suffix(&[0])
                        .is_some_and(|sql| sql.eq_ignore_ascii_case(b"BEGIN"))
                {
                    frontend_fault.begins.fetch_add(1, Ordering::SeqCst);
                }
                if !startup
                    && pending[0] == b'P'
                    && frontend_fault.command == b"PROOF_BINDING"
                    && pending[5..frame]
                        .windows(b"FROM public.administrative_action_proofs WHERE id".len())
                        .any(|window| {
                            window == b"FROM public.administrative_action_proofs WHERE id"
                        })
                    && frontend_fault.armed.load(Ordering::SeqCst)
                {
                    frontend_fault.seen.fetch_add(1, Ordering::SeqCst);
                    frontend_target.store(true, Ordering::SeqCst);
                }
                if !startup
                    && pending[0] == b'Q'
                    && frontend_fault.armed.load(Ordering::SeqCst)
                    && pending[5..frame]
                        .strip_suffix(&[0])
                        .is_some_and(|sql| sql.eq_ignore_ascii_case(b"COMMIT"))
                {
                    frontend_fault.commits.fetch_add(1, Ordering::SeqCst);
                }
                if !startup
                    && pending[0] == b'Q'
                    && pending[5..frame].strip_suffix(&[0]).is_some_and(|sql| {
                        sql.eq_ignore_ascii_case(frontend_fault.command)
                            || (frontend_fault.command == b"TERMINAL"
                                && (sql.eq_ignore_ascii_case(b"COMMIT")
                                    || sql.eq_ignore_ascii_case(b"ROLLBACK")))
                    })
                    && frontend_fault.armed.load(Ordering::SeqCst)
                {
                    frontend_fault.seen.fetch_add(1, Ordering::SeqCst);
                    frontend_target.store(true, Ordering::SeqCst);
                }
                pending.drain(..frame);
                startup = false;
            }
            sw.write_all(&bytes[..n]).await?;
        }
        Ok::<(), std::io::Error>(())
    });
    tasks.spawn(async move {
        let mut pending = Vec::new();
        let mut bytes = [0u8; 16384];
        loop {
            let n = sr.read(&mut bytes).await?;
            if n == 0 {
                break;
            }
            if fault.command == b"PROOF_BINDING" && targeted.load(Ordering::SeqCst) {
                // Withhold the prepared proof query response before any binding evidence reaches the app
                fault.completed.fetch_add(1, Ordering::SeqCst);
                fault.reached.notify_one();
                std::future::pending::<()>().await;
            }
            pending.extend_from_slice(&bytes[..n]);
            let mut ready = false;
            loop {
                if pending.len() < 5 {
                    break;
                }
                let length = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as usize;
                assert!((4..=1024 * 1024).contains(&length));
                let frame = length + 1;
                if pending.len() < frame {
                    break;
                }
                ready |= pending[0] == b'Z';
                pending.drain(..frame);
            }
            if ready && targeted.load(Ordering::SeqCst) {
                // The server completed COMMIT/ROLLBACK, but the client receives no acknowledgement
                fault.completed.fetch_add(1, Ordering::SeqCst);
                fault.reached.notify_one();
                if fault.stalled.load(Ordering::SeqCst) {
                    // Keep both sockets open until the bounded application supervisor disposes its lease
                    std::future::pending::<()>().await;
                }
                break;
            }
            cw.write_all(&bytes[..n]).await?;
        }
        Ok::<(), std::io::Error>(())
    });
    let _ = tasks.join_next().await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s03_production_ack_loss_and_disconnect_reconcile_without_replay() {
    let pools = auth_closure::pools_for_case(
        "S03_UNCERTAINTY_DATABASE_NAME",
        "aa_rbac_closure_s03_",
        "S03_UNCERTAINTY_SETUP_URL",
        "S03_UNCERTAINTY_RUNTIME_URL",
    )
    .await;
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(existing, 0);
    let major: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int/10000")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(major, 19);
    let secret = totp_rs::Secret::default().to_bytes().unwrap();
    let encrypted =
        crypto::totp::encrypt_totp_secret(&crypto::totp::parse_totp_key_hex(KEY).unwrap(), &secret)
            .unwrap();
    let hash = crypto::hash_password(PASSWORD).unwrap();
    let owner = actor(&pools.setup, &encrypted, &hash).await;
    let event: Uuid = sqlx::query_scalar("INSERT INTO public.administrative_audit_events(actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) VALUES('private_provisioner',$1,'owner_provisioned','success','owner_provisioning','user','owner',$2) RETURNING event_id")
        .bind(owner.id).bind(Uuid::new_v4()).fetch_one(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.owner_assignment(user_id,audit_event_id) VALUES($1,$2)")
        .bind(owner.id)
        .bind(event)
        .execute(&pools.setup)
        .await
        .unwrap();
    let direct = app(pools.runtime.clone());
    let options = PgConnectOptions::from_str(
        &std::env::var("S03_UNCERTAINTY_RUNTIME_URL")
            .expect("private isolated runtime configuration required"),
    )
    .unwrap();
    let runtime_role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap();
    assert!(runtime_role
        .bytes()
        .all(|v| v.is_ascii_alphanumeric() || v == b'_'));
    for revoke in [false, true] {
        for (command, committed) in [
            (b"COMMIT".as_slice(), true),
            (b"ROLLBACK".as_slice(), false),
        ] {
            let target = actor(&pools.setup, &encrypted, &hash).await;
            let selector = if revoke {
                Some(selected_session(&pools.setup, target.id).await)
            } else {
                None
            };
            let proof = confirm(&direct, &owner, target.id, &secret, selector).await;
            let id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
            let proxy = Proxy::start(&options, command).await;
            let application = format!("s03_uncertain_{}", Uuid::new_v4().simple());
            let runtime = proxy
                .pool(options.clone().application_name(&application))
                .await;
            let fault_app = app(runtime.clone());
            if !committed {
                sqlx::query(&format!(
                    "REVOKE INSERT ON public.administrative_audit_events FROM {runtime_role}"
                ))
                .execute(&pools.setup)
                .await
                .unwrap();
            }
            let stalled = committed && !revoke;
            proxy.fault.stalled.store(stalled, Ordering::SeqCst);
            proxy.arm();
            let task = tokio::spawn({
                let route_app = fault_app.clone();
                let token = owner.token.clone();
                let body = mutation(target.id, &proof, id);
                let path = route(target.id, selector);
                async move { request(&route_app, "POST", &path, &token, Some(body)).await }
            });
            let mut backend = None;
            if stalled {
                tokio::time::timeout(Duration::from_secs(5), proxy.fault.reached.notified())
                    .await
                    .expect("withheld commit acknowledgement");
                backend = Some(sqlx::query_as::<_, (i32, String)>("SELECT pid,backend_start::text FROM pg_catalog.pg_stat_activity WHERE application_name=$1")
                    .bind(&application).fetch_one(&pools.runtime).await.unwrap());
                assert!(!task.is_finished());
            }
            let (status, result) = tokio::time::timeout(Duration::from_secs(40), task)
                .await
                .expect("bounded uncertain operation")
                .unwrap();
            assert_eq!(
                proxy.fault.begins.load(Ordering::SeqCst),
                1,
                "no mutation retry"
            );
            assert_eq!(
                proxy.fault.commits.load(Ordering::SeqCst),
                usize::from(committed),
                "expected commit command count"
            );
            assert_eq!(
                proxy.fault.seen.load(Ordering::SeqCst),
                1,
                "no terminal replay"
            );
            if let Some((pid, start)) = backend {
                tokio::time::timeout(Duration::from_secs(5), async { loop {
                    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_catalog.pg_stat_activity WHERE pid=$1 AND backend_start::text=$2)")
                        .bind(pid).bind(&start).fetch_one(&pools.runtime).await.unwrap();
                    if !exists { break; } tokio::time::sleep(Duration::from_millis(10)).await;
                }}).await.expect("uncertain backend disposed");
                proxy.fault.armed.store(false, Ordering::SeqCst);
                let (status, result) = request(
                    &fault_app,
                    "GET",
                    &format!("/admin/operations/{id}"),
                    &owner.token,
                    None,
                )
                .await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(result["data"]["outcome"], "committed");
            }
            if !committed {
                sqlx::query(&format!(
                    "GRANT INSERT ON public.administrative_audit_events TO {runtime_role}"
                ))
                .execute(&pools.setup)
                .await
                .unwrap();
            }
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(result["error"]["code"], "ADMIN_OUTCOME_UNKNOWN");
            assert_eq!(result["error"]["operation_id"], id.to_string());
            let expected_state = if committed {
                (
                    if revoke { "active" } else { "suspended" }.to_owned(),
                    true,
                    1,
                    revoke,
                    revoke,
                )
            } else {
                ("active".to_owned(), false, 0, false, false)
            };
            assert_eq!(
                state(&pools.setup, target.id, selector, id).await,
                expected_state
            );
            let (status, result) = request(
                &direct,
                "GET",
                &format!("/admin/operations/{id}"),
                &owner.token,
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                result["data"]["outcome"],
                if committed { "committed" } else { "unknown" }
            );
            runtime.close().await;
            proxy.stop().await;
        }
    }
    // A stalled proof-binding response must not disclose an operation reference
    let target = actor(&pools.setup, &encrypted, &hash).await;
    let proof = confirm(&direct, &owner, target.id, &secret, None).await;
    let id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
    let proxy = Proxy::start(&options, b"PROOF_BINDING").await;
    let runtime = proxy.pool(options.clone()).await;
    let fault_app = app(runtime.clone());
    proxy.arm();
    let pending = tokio::spawn({
        let token = owner.token.clone();
        let body = mutation(target.id, &proof, id);
        async move {
            request(
                &fault_app,
                "POST",
                &route(target.id, None),
                &token,
                Some(body),
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), proxy.fault.reached.notified())
        .await
        .expect("proof binding stalled");
    let (status, result) = tokio::time::timeout(Duration::from_secs(40), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(result["error"]["code"], "ADMIN_OUTCOME_UNKNOWN");
    assert!(result["error"].get("operation_id").is_none());
    assert_eq!(proxy.fault.begins.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.fault.commits.load(Ordering::SeqCst), 0);
    assert_eq!(
        state(&pools.setup, target.id, None, id).await,
        ("active".into(), false, 0, false, false)
    );
    runtime.close().await;
    proxy.stop().await;

    // Detach a real caller after observing a target-row lock wait
    let target = actor(&pools.setup, &encrypted, &hash).await;
    let selector = Some(selected_session(&pools.setup, target.id).await);
    let proof = confirm(&direct, &owner, target.id, &secret, selector).await;
    let id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
    let mut gate = pools.setup.begin().await.unwrap();
    sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
        .bind(target.id)
        .execute(&mut *gate)
        .await
        .unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();
    let caller = tokio::spawn({
        let token = owner.token.clone();
        let body = mutation(target.id, &proof, id);
        let route_app = direct.clone();
        async move {
            request(
                &route_app,
                "POST",
                &route(target.id, selector),
                &token,
                Some(body),
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(2), async { loop {
        let blocked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_catalog.pg_stat_activity WHERE $1=ANY(pg_catalog.pg_blocking_pids(pid)))").bind(pid).fetch_one(&pools.setup).await.unwrap();
        if blocked { break; } tokio::task::yield_now().await;
    }}).await.expect("selected-session request reaches controlled target lock");
    caller.abort();
    let _ = caller.await;
    gate.rollback().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if state(&pools.setup, target.id, selector, id).await
                == ("active".into(), true, 1, true, true)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("detached mutation completes");
    let (status, result) = request(
        &direct,
        "GET",
        &format!("/admin/operations/{id}"),
        &owner.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["data"]["outcome"], "committed");
    pools.runtime.close().await;
    pools.setup.close().await;
}
