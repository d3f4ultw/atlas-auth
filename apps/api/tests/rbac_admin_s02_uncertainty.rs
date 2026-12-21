//! Production role mutation acknowledgement loss and caller-disconnect checks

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
const JWT: &str = "isolated-s02-uncertainty-bearer-signing-secret";
const PASSWORD: &str = "Isolated-S02-Uncertainty-Password-42";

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
async fn confirm(app: &Router, owner: &Actor, target: Uuid, secret: &[u8]) -> Value {
    let code = api::modules::two_factor::service::build_totp(secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let (status,result)=request(app,"POST","/admin/confirmations",&owner.token,Some(json!({"action":"change_role","target_user_id":target,"expected_target":expected(target),"password":PASSWORD,"totp_code":code,"parameters":{"previous_role":"user","new_role":"admin"}}))).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "real password/TOTP confirmation must succeed"
    );
    result["data"].clone()
}
fn mutation(target: Uuid, proof: &Value, id: Uuid) -> Value {
    json!({"operation_id":id,"expected_target":expected(target),"proof":{"proof_id":proof["proof_id"],"proof_secret":proof["proof_secret"]},"previous_role":"user","new_role":"admin"})
}
async fn state(pool: &PgPool, target: Uuid, proof: &Value, id: Uuid) -> (String, bool, i64) {
    sqlx::query_as("SELECT u.role,p.consumed_at IS NOT NULL,(SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$3) FROM public.users u CROSS JOIN public.administrative_action_proofs p WHERE u.id=$1 AND p.id=$2")
        .bind(target).bind(Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap()).bind(id).fetch_one(pool).await.unwrap()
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
async fn s02_production_ack_loss_and_disconnect_reconcile_without_replay() {
    let pools = auth_closure::pools_for_case(
        "S02_UNCERTAINTY_DATABASE_NAME",
        "aa_rbac_closure_s02_",
        "S02_UNCERTAINTY_SETUP_URL",
        "S02_UNCERTAINTY_RUNTIME_URL",
    )
    .await;
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(existing, 0, "fresh isolated database required");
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
    let event:Uuid=sqlx::query_scalar("INSERT INTO public.administrative_audit_events(actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) VALUES('private_provisioner',$1,'owner_provisioned','success','owner_provisioning','user','owner',$2) RETURNING event_id").bind(owner.id).bind(Uuid::new_v4()).fetch_one(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.owner_assignment(user_id,audit_event_id) VALUES($1,$2)")
        .bind(owner.id)
        .bind(event)
        .execute(&pools.setup)
        .await
        .unwrap();
    let direct = app(pools.runtime.clone());
    let options = PgConnectOptions::from_str(
        &std::env::var("S02_UNCERTAINTY_RUNTIME_URL")
            .expect("private isolated runtime configuration required"),
    )
    .expect("valid isolated runtime options");
    for (command, committed) in [
        (b"COMMIT".as_slice(), true),
        (b"ROLLBACK".as_slice(), false),
    ] {
        let target = actor(&pools.setup, &encrypted, &hash).await;
        let proof = confirm(&direct, &owner, target.id, &secret).await;
        let id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
        let proxy = Proxy::start(&options, command).await;
        let runtime = proxy.pool(options.clone()).await;
        let fault_app = app(runtime.clone());
        let runtime_role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap();
        assert!(runtime_role
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || v == b'_'));
        if !committed {
            sqlx::query(&format!(
                "REVOKE INSERT ON public.administrative_audit_events FROM {runtime_role}"
            ))
            .execute(&pools.setup)
            .await
            .unwrap();
        }
        proxy.arm();
        let result = tokio::time::timeout(
            Duration::from_secs(15),
            request(
                &fault_app,
                "PATCH",
                &format!("/admin/users/{}/role", target.id),
                &owner.token,
                Some(mutation(target.id, &proof, id)),
            ),
        )
        .await
        .expect("bounded uncertain operation");
        if !committed {
            sqlx::query(&format!(
                "GRANT INSERT ON public.administrative_audit_events TO {runtime_role}"
            ))
            .execute(&pools.setup)
            .await
            .unwrap();
        }
        assert_eq!(result.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(result.1["error"]["code"], "ADMIN_OUTCOME_UNKNOWN");
        assert_eq!(result.1["error"]["operation_id"], id.to_string());
        assert_eq!(
            proxy.fault.seen.load(Ordering::SeqCst),
            1,
            "uncertain transaction must never replay"
        );
        assert_eq!(
            state(&pools.setup, target.id, &proof, id).await,
            if committed {
                ("admin".into(), true, 1)
            } else {
                ("user".into(), false, 0)
            }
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
        // A fresh confirmed intention cannot reuse this attempt's operation identity
        let other = actor(&pools.setup, &encrypted, &hash).await;
        let other_proof = confirm(&direct, &owner, other.id, &secret).await;
        let other_id = Uuid::parse_str(other_proof["proof_id"].as_str().unwrap()).unwrap();
        let (status, mismatch) = request(
            &fault_app,
            "PATCH",
            &format!("/admin/users/{}/role", other.id),
            &owner.token,
            Some(mutation(other.id, &other_proof, id)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(mismatch["error"]["code"], "ADMIN_INVALID_REQUEST");
        assert!(mismatch["error"].get("operation_id").is_none());
        assert_eq!(
            state(&pools.setup, other.id, &other_proof, other_id).await,
            ("user".into(), false, 0)
        );
        assert_eq!(proxy.fault.begins.load(Ordering::SeqCst), 1, "mismatched fresh proof cannot begin a transaction or reach lost rollback acknowledgement");
        assert_eq!(
            proxy.fault.seen.load(Ordering::SeqCst),
            1,
            "mismatched identity sends no terminal query to the armed fault proxy"
        );
        if committed {
            let body = mutation(other.id, &other_proof, other_id);
            let path = format!("/admin/users/{}/role", other.id);
            let (first, second) = tokio::join!(
                request(&direct, "PATCH", &path, &owner.token, Some(body.clone())),
                request(&direct, "PATCH", &path, &owner.token, Some(body))
            );
            assert_eq!(
                usize::from(first.0 == StatusCode::OK) + usize::from(second.0 == StatusCode::OK),
                1,
                "concurrent identical confirmed identity has one winner"
            );
            assert_eq!(
                state(&pools.setup, other.id, &other_proof, other_id).await,
                ("admin".into(), true, 1)
            );
            let (status, result) = request(
                &direct,
                "GET",
                &format!("/admin/operations/{other_id}"),
                &owner.token,
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(result["data"]["outcome"], "committed");
        }
        runtime.close().await;
        proxy.stop().await;
    }
    // Stalled COMMIT and ROLLBACK acknowledgements exhaust the shared budget temporarily
    let application = format!("s02_stalled_{}", Uuid::new_v4().simple());
    let proxy = Proxy::start(&options, b"TERMINAL").await;
    let runtime = proxy
        .pool(options.clone().application_name(&application))
        .await;
    let stalled_app = app(runtime.clone());
    let mut mutations = Vec::new();
    let mut outcomes = Vec::new();
    for index in 0..4 {
        let target = actor(&pools.setup, &encrypted, &hash).await;
        let proof = confirm(&direct, &owner, target.id, &secret).await;
        let operation = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
        outcomes.push((target.id, proof, operation, index % 2 == 0));
    }
    let rejected_ids = outcomes
        .iter()
        .filter(|entry| !entry.3)
        .map(|entry| format!("'{}'::uuid", entry.2))
        .collect::<Vec<_>>()
        .join(",");
    let fault = format!("CREATE FUNCTION public.s02_stall_audit_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_id=ANY(ARRAY[{rejected_ids}]) THEN RAISE EXCEPTION 'isolated stalled rollback fault'; END IF; RETURN NEW; END $$; CREATE TRIGGER s02_stall_audit_fault BEFORE INSERT ON public.administrative_audit_events FOR EACH ROW EXECUTE FUNCTION public.s02_stall_audit_fault();");
    sqlx::raw_sql(&fault).execute(&pools.setup).await.unwrap();
    let target_ids = outcomes
        .iter()
        .map(|entry| format!("'{}'::uuid", entry.0))
        .collect::<Vec<_>>()
        .join(",");
    let marker = format!("CREATE SEQUENCE public.s02_stall_effect_attempts; CREATE FUNCTION public.s02_stall_effect_marker() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.id=ANY(ARRAY[{target_ids}]) AND NEW.role<>OLD.role THEN PERFORM nextval('public.s02_stall_effect_attempts'); END IF; RETURN NEW; END $$; CREATE TRIGGER s02_stall_effect_marker BEFORE UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.s02_stall_effect_marker();");
    sqlx::raw_sql(&marker).execute(&pools.setup).await.unwrap();
    let runtime_role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap();
    assert!(runtime_role
        .bytes()
        .all(|v| v.is_ascii_alphanumeric() || v == b'_'));
    sqlx::query(&format!(
        "GRANT USAGE ON SEQUENCE public.s02_stall_effect_attempts TO {runtime_role}"
    ))
    .execute(&pools.setup)
    .await
    .unwrap();
    proxy.fault.stalled.store(true, Ordering::SeqCst);
    proxy.arm();
    let started = tokio::time::Instant::now();
    for (target, proof, operation, _) in &outcomes {
        let body = mutation(*target, proof, *operation);
        let path = format!("/admin/users/{target}/role");
        let route = stalled_app.clone();
        let token = owner.token.clone();
        mutations.push(tokio::spawn(async move {
            request(&route, "PATCH", &path, &token, Some(body)).await
        }));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while proxy.fault.completed.load(Ordering::SeqCst) != 4 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("all four real terminal commands reach withheld acknowledgement barriers");
    assert!(
        mutations.iter().all(|task| !task.is_finished()),
        "proxy keeps transports stalled rather than reporting an early disconnect"
    );
    let backends: Vec<(i32, String)> = sqlx::query_as(
        "SELECT pid,backend_start::text FROM pg_catalog.pg_stat_activity WHERE application_name=$1",
    )
    .bind(&application)
    .fetch_all(&pools.runtime)
    .await
    .unwrap();
    assert_eq!(
        backends.len(),
        4,
        "each admitted mutation owns one distinct database lease"
    );
    let (status, _) = request(
        &stalled_app,
        "GET",
        &format!("/admin/operations/{}", outcomes[0].2),
        &owner.token,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "transient shared admission saturation is observable"
    );
    for pending in mutations {
        let (status, result) = tokio::time::timeout(Duration::from_secs(40), pending)
            .await
            .expect("mutation execution and disposal have a real deadline")
            .unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(result["error"]["code"], "ADMIN_OUTCOME_UNKNOWN");
    }
    assert!(
        started.elapsed() < Duration::from_secs(40),
        "bounded deadline includes safe lease disposal"
    );
    assert_eq!(
        proxy.fault.begins.load(Ordering::SeqCst),
        4,
        "no stalled attempt restarts even if replay would stop before the effect"
    );
    let terminal_commands = proxy.fault.seen.load(Ordering::SeqCst);
    assert!(
        terminal_commands >= 4,
        "terminal commands include safe queued rollback cleanup"
    );
    let effects: (i64, bool) =
        sqlx::query_as("SELECT last_value,is_called FROM public.s02_stall_effect_attempts")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(
        effects,
        (4, true),
        "each role effect is attempted exactly once, including rolled-back effects"
    );
    assert_eq!(
        proxy.fault.commits.load(Ordering::SeqCst),
        2,
        "only the two successful effects send COMMIT without replay"
    );
    proxy.fault.armed.store(false, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let mut remaining = 0;
            for (pid, start) in &backends {
                let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_catalog.pg_stat_activity WHERE pid=$1 AND backend_start::text=$2)")
                    .bind(pid).bind(start).fetch_one(&pools.runtime).await.unwrap();
                remaining += usize::from(exists);
            }
            if remaining == 0 { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("every uncertain PostgreSQL backend is disposed");
    for (target, proof, operation, committed) in outcomes {
        assert_eq!(
            state(&pools.setup, target, &proof, operation).await,
            if committed {
                ("admin".into(), true, 1)
            } else {
                ("user".into(), false, 0)
            }
        );
        let (status, result) = request(
            &stalled_app,
            "GET",
            &format!("/admin/operations/{operation}"),
            &owner.token,
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "same AppState regains administrative admission and C08 after disposal"
        );
        assert_eq!(
            result["data"]["outcome"],
            if committed { "committed" } else { "unknown" }
        );
    }
    sqlx::raw_sql("DROP TRIGGER s02_stall_audit_fault ON public.administrative_audit_events; DROP FUNCTION public.s02_stall_audit_fault(); DROP TRIGGER s02_stall_effect_marker ON public.users; DROP FUNCTION public.s02_stall_effect_marker(); DROP SEQUENCE public.s02_stall_effect_attempts;").execute(&pools.setup).await.unwrap();
    assert!(
        runtime.size() <= 8,
        "recovery preserves the configured pool bound"
    );
    runtime.close().await;
    proxy.stop().await;

    // A deadline before proof binding cannot advertise any reconciliation reference
    let target = actor(&pools.setup, &encrypted, &hash).await;
    let proof = confirm(&direct, &owner, target.id, &secret).await;
    let id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
    let proxy = Proxy::start(&options, b"PROOF_BINDING").await;
    let runtime = proxy.pool(options.clone()).await;
    let before_binding_app = app(runtime.clone());
    proxy.arm();
    let route = before_binding_app.clone();
    let token = owner.token.clone();
    let body = mutation(target.id, &proof, id);
    let path = format!("/admin/users/{}/role", target.id);
    let pending =
        tokio::spawn(async move { request(&route, "PATCH", &path, &token, Some(body)).await });
    tokio::time::timeout(Duration::from_secs(5), proxy.fault.reached.notified())
        .await
        .expect("prebinding proof query reaches retained-socket fault barrier");
    let (status, result) = tokio::time::timeout(Duration::from_secs(40), pending)
        .await
        .expect("prebinding transport stall resolves within supervisor deadline")
        .unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(result["error"]["code"], "ADMIN_OUTCOME_UNKNOWN");
    assert!(
        result["error"].get("operation_id").is_none(),
        "unestablished identity has no misleading reconciliation reference"
    );
    assert_eq!(
        state(&pools.setup, target.id, &proof, id).await,
        ("user".into(), false, 0)
    );
    assert_eq!(
        proxy.fault.seen.load(Ordering::SeqCst),
        1,
        "prebinding query is never retried after timeout"
    );
    assert_eq!(proxy.fault.begins.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.fault.commits.load(Ordering::SeqCst), 0);
    proxy.fault.armed.store(false, Ordering::SeqCst);
    let (status, result) = request(
        &before_binding_app,
        "GET",
        &format!("/admin/operations/{id}"),
        &owner.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["data"]["outcome"], "unknown");
    runtime.close().await;
    proxy.stop().await;

    let target = actor(&pools.setup, &encrypted, &hash).await;
    let proof = confirm(&direct, &owner, target.id, &secret).await;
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
    let task_app = direct.clone();
    let token = owner.token.clone();
    let body = mutation(target.id, &proof, id);
    let path = format!("/admin/users/{}/role", target.id);
    let caller =
        tokio::spawn(async move { request(&task_app, "PATCH", &path, &token, Some(body)).await });
    tokio::time::timeout(Duration::from_secs(1),async { loop {let blocked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_catalog.pg_stat_activity WHERE $1=ANY(pg_catalog.pg_blocking_pids(pid)))").bind(pid).fetch_one(&pools.setup).await.unwrap(); if blocked {break;} tokio::task::yield_now().await;} }).await.expect("production request reached controlled target lock");
    caller.abort();
    let _ = caller.await;
    gate.rollback().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if state(&pools.setup, target.id, &proof, id).await == ("admin".into(), true, 1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("detached production mutation must resolve after caller disconnect");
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
