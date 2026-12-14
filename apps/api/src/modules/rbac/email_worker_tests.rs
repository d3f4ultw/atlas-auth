use super::*;

#[path = "../../../tests/support/auth_closure.rs"]
mod auth_closure;

use crate::common::email::{config::Sensitive, DynEmailSender};
use crate::config::{AppConfig, SmtpTlsMode};
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

#[path = "email_worker_proxy_tests.rs"]
mod proxy_tests;

struct Fixture {
    setup: PgPool,
    state: AppState,
}

impl Fixture {
    async fn new(port: u16) -> Self {
        assert_eq!(
            std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(),
            Ok("1"),
            "S04 worker requires explicit isolated execution"
        );
        assert_eq!(std::env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
        let pools = auth_closure::try_pools(8)
            .await
            .expect("S04 isolated identities required");
        let version: i32 =
            sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
                .fetch_one(&pools.setup)
                .await
                .unwrap();
        assert!((190000..200000).contains(&version));
        let config = AppConfig {
            app_env: "development".into(),
            email_provider: "smtp".into(),
            email_from: "sender@atlas.test".into(),
            smtp_host: "127.0.0.1".into(),
            smtp_port: port,
            smtp_user: String::new(),
            smtp_pass: Sensitive::new(String::new()),
            smtp_tls_mode: SmtpTlsMode::None,
            ..AppConfig::default()
        };
        let sender = DynEmailSender::from_config(&config).unwrap();
        Self {
            setup: pools.setup,
            state: AppState::new(config, pools.runtime, None, reqwest::Client::new(), sender),
        }
    }

    async fn intent(&self) -> (Uuid, Uuid, Uuid) {
        let user = Uuid::new_v4();
        let email = format!("s04-{user}@atlas.test");
        sqlx::query("INSERT INTO users(id,email,password_hash,status,email_verification_generation) VALUES($1,$2,'synthetic-password-hash','active',1)")
            .bind(user).bind(&email).execute(&self.setup).await.unwrap();
        let token = Uuid::new_v4();
        let code = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO email_verification_tokens(id,user_id,token_hash,expires_at,generation) VALUES($1,$2,$3,NOW()+INTERVAL '15 minutes',1)")
            .bind(token).bind(user).bind(crate::common::tokens::sha256_hex(&code)).execute(&self.setup).await.unwrap();
        let operation = Uuid::new_v4();
        let payload = EmailPayload::from_email(OutgoingEmail {
            to: email,
            subject: "S04 synthetic".into(),
            plain_body: "synthetic body".into(),
            html_body: "<p>synthetic body</p>".into(),
            template_kind: "email_verification".into(),
            sensitive_code: code,
        });
        let bytes = serde_json::to_vec(&payload).unwrap();
        let key = outbox_crypto::parse_key(self.state.config.email_outbox_encryption_key.expose())
            .unwrap();
        let (nonce, ciphertext) =
            outbox_crypto::encrypt(&key, &bytes, operation.as_bytes()).unwrap();
        let mut tx = self.setup.begin().await.unwrap();
        sqlx::query("INSERT INTO administrative_audit_events(event_id,actor_kind,actor_user_id,actor_session_id,actor_effective_role,target_user_id,action,outcome,reason,correlation_id,request_id) VALUES($1,'user',$2,$3,'support',$2,'email_verification_requested','success','verification_dispatch',$1,$1)")
            .bind(operation).bind(user).bind(Uuid::new_v4()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO administrative_email_intents(operation_id,target_user_id,kind,verification_token_id,key_version,nonce,ciphertext,message_id) VALUES($1,$2,'email_verification',$3,$4,$5,$6,$7)")
            .bind(operation).bind(user).bind(token).bind(outbox_crypto::KEY_VERSION).bind(nonce.as_slice()).bind(ciphertext).bind(format!("<s04-{operation}@atlas.test>")).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        (operation, user, token)
    }

    async fn row(&self, id: Uuid) -> (String, i32, bool, bool) {
        sqlx::query_as("SELECT state,attempt_count,submitted_at IS NOT NULL,token_finalized_at IS NOT NULL FROM administrative_email_intents WHERE operation_id=$1")
            .bind(id).fetch_one(&self.setup).await.unwrap()
    }

    async fn advance_fixture_clock(&self, id: Uuid, lease: bool) {
        // Only the isolated setup owner injects expired timing; runtime checks retain the trigger
        let mut tx = self.setup.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout='2s'")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("ALTER TABLE administrative_email_intents DISABLE TRIGGER administrative_email_intents_advance").execute(&mut *tx).await.unwrap();
        let statement = if lease {
            "UPDATE administrative_email_intents SET lease_expires_at=NOW()-INTERVAL '1 second' WHERE operation_id=$1"
        } else {
            "UPDATE administrative_email_intents SET next_attempt_at=NOW()-INTERVAL '1 second' WHERE operation_id=$1"
        };
        sqlx::query(statement)
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("ALTER TABLE administrative_email_intents ENABLE TRIGGER administrative_email_intents_advance").execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        let active:bool=sqlx::query_scalar("SELECT tgenabled='O' FROM pg_trigger WHERE tgrelid='administrative_email_intents'::regclass AND tgname='administrative_email_intents_advance'").fetch_one(&self.setup).await.unwrap();
        assert!(
            active,
            "runtime state guard must be restored before processing resumes"
        );
    }
}

struct Receiver {
    port: u16,
    observed_count: usize,
    received: mpsc::UnboundedReceiver<()>,
    client_closed: mpsc::UnboundedReceiver<()>,
    reply: mpsc::UnboundedSender<Option<&'static str>>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Receiver {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (observed, received) = mpsc::unbounded_channel();
        let (closed, client_closed) = mpsc::unbounded_channel();
        let (reply, mut replies) = mpsc::unbounded_channel::<Option<&'static str>>();
        let (stop, mut shutdown) = oneshot::channel();
        let task = tokio::spawn(async move {
            loop {
                let stream = tokio::select! {
                    accepted=listener.accept()=>accepted.unwrap().0,
                    _=&mut shutdown=>return,
                };
                let mut reader = BufReader::new(stream);
                reader
                    .get_mut()
                    .write_all(b"220 private S04\r\n")
                    .await
                    .unwrap();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap() == 0 {
                        break;
                    }
                    let command = line.to_ascii_uppercase();
                    if command.starts_with("EHLO ") {
                        reader
                            .get_mut()
                            .write_all(b"250 private S04\r\n")
                            .await
                            .unwrap();
                    } else if command.starts_with("MAIL FROM:") || command.starts_with("RCPT TO:") {
                        reader
                            .get_mut()
                            .write_all(b"250 accepted\r\n")
                            .await
                            .unwrap();
                    } else if command == "DATA\r\n" {
                        reader
                            .get_mut()
                            .write_all(b"354 continue\r\n")
                            .await
                            .unwrap();
                        loop {
                            let mut line = String::new();
                            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                            if line == ".\r\n" {
                                break;
                            }
                        }
                        observed.send(()).unwrap();
                        let mut after_data = String::new();
                        let reply = tokio::select! {
                            reply=replies.recv()=>reply.unwrap(),
                            result=reader.read_line(&mut after_data)=>{
                                let read=result.unwrap();
                                if read!=0 {
                                    assert_eq!(after_data.to_ascii_uppercase(),"QUIT\r\n");
                                    after_data.clear();
                                    assert_eq!(reader.read_line(&mut after_data).await.unwrap(),0);
                                }
                                closed.send(()).unwrap();
                                replies.recv().await.unwrap()
                            },
                        };
                        if let Some(reply) = reply {
                            reader.get_mut().write_all(reply.as_bytes()).await.unwrap();
                        }
                        break;
                    } else {
                        panic!("unexpected private SMTP command");
                    }
                }
            }
        });
        Self {
            port,
            observed_count: 0,
            received,
            client_closed,
            reply,
            stop,
            task,
        }
    }
    async fn observed(&mut self) {
        tokio::time::timeout(Duration::from_secs(5), self.received.recv())
            .await
            .unwrap()
            .unwrap();
        self.observed_count += 1;
    }
    async fn finish(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL 19 and runtime identities"]
async fn s04_worker_real_smtp_claims_uncertainty_and_finalization_recovery() {
    let mut receiver = Receiver::start().await;
    let fixture = Fixture::new(receiver.port).await;

    // The committed claim is visible while the receiver withholds its acknowledgement
    let (operation, user, token) = fixture.intent().await;
    let older_token = Uuid::new_v4();
    sqlx::query("INSERT INTO email_verification_tokens(id,user_id,token_hash,expires_at,generation,created_at) VALUES($1,$2,$3,NOW()+INTERVAL '15 minutes',0,NOW()-INTERVAL '1 minute')")
        .bind(older_token).bind(user).bind(crate::common::tokens::sha256_hex(&Uuid::new_v4().to_string())).execute(&fixture.setup).await.unwrap();
    let state = fixture.state.clone();
    let processing = tokio::spawn(async move { process_one(&state).await });
    receiver.observed().await;
    assert_eq!(
        fixture.row(operation).await,
        ("dispatching".into(), 1, false, false)
    );
    let lease:i64=sqlx::query_scalar("SELECT round(extract(epoch FROM lease_expires_at-updated_at))::bigint FROM administrative_email_intents WHERE operation_id=$1").bind(operation).fetch_one(&fixture.setup).await.unwrap();
    assert_eq!(lease, 120);
    assert!(claim_one(&fixture.state).await.unwrap().is_none());
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT used_at IS NULL FROM email_verification_tokens WHERE id=$1"
    )
    .bind(older_token)
    .fetch_one(&fixture.setup)
    .await
    .unwrap());
    let mut public_verification = fixture.state.db.begin().await.unwrap();
    let visible = email_verification::repository::find_latest_active_for_update(
        &mut *public_verification,
        user,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        visible.id, older_token,
        "an unsent administrative token must not hide the older public token"
    );
    public_verification.rollback().await.unwrap();
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    assert!(processing.await.unwrap().unwrap());
    assert_eq!(
        fixture.row(operation).await,
        ("submitted".into(), 1, true, true)
    );
    assert!(!process_one(&fixture.state).await.unwrap());
    assert!(receiver.received.try_recv().is_err());

    for inapplicable in [
        "missing",
        "used",
        "expired",
        "inactive",
        "verified",
        "passwordless",
        "deleted",
        "generation",
        "hash",
    ] {
        let (operation, target, token) = fixture.intent().await;
        match inapplicable {
            "missing" => {
                sqlx::query("DELETE FROM email_verification_tokens WHERE id=$1")
                    .bind(token)
                    .execute(&fixture.setup)
                    .await
                    .unwrap();
            }
            "used" => {
                sqlx::query("UPDATE email_verification_tokens SET used_at=NOW() WHERE id=$1")
                    .bind(token)
                    .execute(&fixture.setup)
                    .await
                    .unwrap();
            }
            "expired" => {
                sqlx::query("UPDATE email_verification_tokens SET expires_at=NOW()-INTERVAL '1 second' WHERE id=$1").bind(token).execute(&fixture.setup).await.unwrap();
            }
            "inactive" => {
                sqlx::query("UPDATE users SET status='disabled' WHERE id=$1")
                    .bind(target)
                    .execute(&fixture.setup)
                    .await
                    .unwrap();
            }
            "verified" => {
                sqlx::query("UPDATE users SET email_verified_at=NOW() WHERE id=$1")
                    .bind(target)
                    .execute(&fixture.setup)
                    .await
                    .unwrap();
            }
            "passwordless" => {
                sqlx::query("UPDATE users SET password_hash=NULL WHERE id=$1")
                    .bind(target)
                    .execute(&fixture.setup)
                    .await
                    .unwrap();
            }
            "deleted" => {
                sqlx::query("DELETE FROM users WHERE id=$1")
                    .bind(target)
                    .execute(&fixture.setup)
                    .await
                    .unwrap();
            }
            "generation" => {
                sqlx::query("UPDATE users SET email_verification_generation=2 WHERE id=$1")
                    .bind(target)
                    .execute(&fixture.setup)
                    .await
                    .unwrap();
            }
            "hash" => {
                sqlx::query("UPDATE email_verification_tokens SET token_hash=$2 WHERE id=$1")
                    .bind(token)
                    .bind(crate::common::tokens::sha256_hex(
                        "different-synthetic-code",
                    ))
                    .execute(&fixture.setup)
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }
        process_one(&fixture.state).await.unwrap();
        assert_eq!(
            fixture.row(operation).await,
            ("cancelled".into(), 0, false, false),
            "{inapplicable}"
        );
        assert!(receiver.received.try_recv().is_err());
    }

    // Finalization failure preserves the submitted marker and retries no network operation
    let (faulted, _, _) = fixture.intent().await;
    sqlx::query("CREATE FUNCTION s04_fail_worker_finalization() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.token_finalized_at IS DISTINCT FROM OLD.token_finalized_at THEN RAISE EXCEPTION 'isolated S04 finalization fault'; END IF; RETURN NEW; END $$").execute(&fixture.setup).await.unwrap();
    sqlx::query("CREATE TRIGGER s04_fail_worker_finalization BEFORE UPDATE ON administrative_email_intents FOR EACH ROW EXECUTE FUNCTION s04_fail_worker_finalization()").execute(&fixture.setup).await.unwrap();
    let state = fixture.state.clone();
    let work = tokio::spawn(async move { process_one(&state).await });
    receiver.observed().await;
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    assert!(work.await.unwrap().is_err());
    assert_eq!(
        fixture.row(faulted).await,
        ("submitted".into(), 1, true, false)
    );
    sqlx::query("DROP TRIGGER s04_fail_worker_finalization ON administrative_email_intents")
        .execute(&fixture.setup)
        .await
        .unwrap();
    sqlx::query("DROP FUNCTION s04_fail_worker_finalization()")
        .execute(&fixture.setup)
        .await
        .unwrap();
    process_one(&fixture.state).await.unwrap();
    assert_eq!(
        fixture.row(faulted).await,
        ("submitted".into(), 1, true, true)
    );
    assert!(receiver.received.try_recv().is_err());

    // A newer generation appearing during SMTP cannot be damaged by old finalization
    let (older_intent, newer_user, _) = fixture.intent().await;
    let state = fixture.state.clone();
    let work = tokio::spawn(async move { process_one(&state).await });
    receiver.observed().await;
    let newer_token = Uuid::new_v4();
    sqlx::query("UPDATE users SET email_verification_generation=2 WHERE id=$1")
        .bind(newer_user)
        .execute(&fixture.setup)
        .await
        .unwrap();
    sqlx::query("INSERT INTO email_verification_tokens(id,user_id,token_hash,expires_at,generation) VALUES($1,$2,$3,NOW()+INTERVAL '15 minutes',2)")
        .bind(newer_token).bind(newer_user).bind(crate::common::tokens::sha256_hex(&Uuid::new_v4().to_string())).execute(&fixture.setup).await.unwrap();
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    work.await.unwrap().unwrap();
    assert_eq!(
        fixture.row(older_intent).await,
        ("submitted".into(), 1, true, true)
    );
    assert!(sqlx::query_scalar::<_,bool>("SELECT t.used_at IS NULL AND u.email_verification_generation=2 FROM email_verification_tokens t JOIN users u ON u.id=t.user_id WHERE t.id=$1").bind(newer_token).fetch_one(&fixture.setup).await.unwrap());

    // Lost final acknowledgement preserves the possibly delivered token and never resends
    let (unknown, unknown_user, unknown_token) = fixture.intent().await;
    let state = fixture.state.clone();
    let work = tokio::spawn(async move { process_one(&state).await });
    receiver.observed().await;
    receiver.reply.send(None).unwrap();
    work.await.unwrap().unwrap();
    assert_eq!(
        fixture.row(unknown).await,
        ("dispatch_unknown".into(), 1, false, false)
    );
    assert!(!process_one(&fixture.state).await.unwrap());
    assert!(receiver.received.try_recv().is_err());
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM email_verification_tokens WHERE id=$1 AND used_at IS NULL)"
    )
    .bind(unknown_token)
    .fetch_one(&fixture.setup)
    .await
    .unwrap());

    let prior_unknown_token = Uuid::new_v4();
    let prior_hash = crate::common::tokens::sha256_hex("old-synthetic-verification-code");
    sqlx::query("INSERT INTO email_verification_tokens(id,user_id,token_hash,expires_at,generation) VALUES($1,$2,$3,NOW()+INTERVAL '15 minutes',0)")
        .bind(prior_unknown_token).bind(unknown_user).bind(&prior_hash).execute(&fixture.setup).await.unwrap();
    let unknown_hash: String =
        sqlx::query_scalar("SELECT token_hash FROM email_verification_tokens WHERE id=$1")
            .bind(unknown_token)
            .fetch_one(&fixture.setup)
            .await
            .unwrap();
    let mut verification = fixture.state.db.begin().await.unwrap();
    let prior = email_verification::repository::find_matching_during_administrative_dispatch(
        &mut verification,
        unknown_user,
        &prior_hash,
        None,
        None,
    )
    .await
    .unwrap()
    .unwrap();
    let possible = email_verification::repository::find_matching_during_administrative_dispatch(
        &mut verification,
        unknown_user,
        &unknown_hash,
        None,
        None,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(prior.id, prior_unknown_token);
    assert_eq!(possible.id, unknown_token);
    verification.rollback().await.unwrap();
    sqlx::query("UPDATE email_verification_tokens SET failed_attempts=5,locked_until=NOW()+INTERVAL '15 minutes' WHERE id=$1").bind(unknown_token).execute(&fixture.setup).await.unwrap();
    match email_verification::service::verify_email(
        &fixture.state,
        unknown_user,
        "old-synthetic-verification-code",
        None,
        None,
    )
    .await
    {
        Err(AppError::Validation(message)) => {
            assert_eq!(message, "too many failed attempts. Try again later.")
        }
        _ => panic!("a matching older code must hit the existing failed-attempt lock"),
    }
    assert!(sqlx::query_scalar::<_,bool>("SELECT t.used_at IS NULL AND u.email_verified_at IS NULL FROM email_verification_tokens t JOIN users u ON u.id=t.user_id WHERE t.id=$1").bind(prior_unknown_token).fetch_one(&fixture.setup).await.unwrap());
    sqlx::query(
        "UPDATE email_verification_tokens SET failed_attempts=0,locked_until=NULL WHERE id=$1",
    )
    .bind(unknown_token)
    .execute(&fixture.setup)
    .await
    .unwrap();

    let (timed_out, _, _) = fixture.intent().await;
    let state = fixture.state.clone();
    let work = tokio::spawn(async move { process_one(&state).await });
    receiver.observed().await;
    tokio::time::timeout(Duration::from_secs(35), work)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        fixture.row(timed_out).await,
        ("dispatch_unknown".into(), 1, false, false)
    );
    tokio::time::timeout(Duration::from_secs(2), receiver.client_closed.recv())
        .await
        .unwrap()
        .unwrap();
    receiver.reply.send(None).unwrap();
    assert!(!process_one(&fixture.state).await.unwrap());
    assert!(receiver.received.try_recv().is_err());

    // A definite rejection safely retries the same intent with bounded persisted backoff
    let (retry, _, _) = fixture.intent().await;
    for attempt in 1..=3 {
        let state = fixture.state.clone();
        let work = tokio::spawn(async move { process_one(&state).await });
        receiver.observed().await;
        receiver
            .reply
            .send(Some("451 temporary rejection\r\n"))
            .unwrap();
        work.await.unwrap().unwrap();
        let expected = if attempt == 3 {
            "failed"
        } else {
            "retry_pending"
        };
        assert_eq!(
            fixture.row(retry).await,
            (expected.into(), attempt, false, false)
        );
        if attempt < 3 {
            let delay:i64=sqlx::query_scalar("SELECT round(extract(epoch FROM next_attempt_at-updated_at))::bigint FROM administrative_email_intents WHERE operation_id=$1").bind(retry).fetch_one(&fixture.setup).await.unwrap();
            assert_eq!(delay, if attempt == 1 { 30 } else { 120 });
            assert!(!process_one(&fixture.state).await.unwrap());
            fixture.advance_fixture_clock(retry, false).await;
        }
    }
    assert!(!process_one(&fixture.state).await.unwrap());

    let (permanent, _, permanent_token) = fixture.intent().await;
    let state = fixture.state.clone();
    let work = tokio::spawn(async move { process_one(&state).await });
    receiver.observed().await;
    receiver
        .reply
        .send(Some("550 permanent rejection\r\n"))
        .unwrap();
    work.await.unwrap().unwrap();
    assert_eq!(
        fixture.row(permanent).await,
        ("failed".into(), 1, false, false)
    );
    assert!(!sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM email_verification_tokens WHERE id=$1)"
    )
    .bind(permanent_token)
    .fetch_one(&fixture.setup)
    .await
    .unwrap());

    // Expired claims and pre-recording crashes become unknown, without another send
    let (expired, _, _) = fixture.intent().await;
    let claim = claim_one(&fixture.state).await.unwrap().unwrap();
    assert_eq!(claim.intent.operation_id, expired);
    complete_claim(
        &fixture.state,
        &claim.intent,
        Uuid::new_v4(),
        AdministrativeSubmission::Submitted,
    )
    .await
    .unwrap();
    assert_eq!(
        fixture.row(expired).await,
        ("dispatching".into(), 1, false, false)
    );
    fixture.advance_fixture_clock(expired, true).await;
    process_one(&fixture.state).await.unwrap();
    assert_eq!(
        fixture.row(expired).await,
        ("dispatch_unknown".into(), 1, false, false)
    );
    complete_claim(
        &fixture.state,
        &claim.intent,
        claim.id,
        AdministrativeSubmission::Submitted,
    )
    .await
    .unwrap();
    assert_eq!(
        fixture.row(expired).await,
        ("dispatch_unknown".into(), 1, false, false)
    );
    assert!(receiver.received.try_recv().is_err());

    let (raced, _, _) = fixture.intent().await;
    let (first, second) = tokio::join!(claim_one(&fixture.state), claim_one(&fixture.state));
    let claims = [first.unwrap(), second.unwrap()];
    assert_eq!(
        claims.iter().filter(|claim| claim.is_some()).count(),
        1,
        "concurrent claimers have exactly one owner"
    );
    assert_eq!(
        fixture.row(raced).await,
        ("dispatching".into(), 1, false, false)
    );
    fixture.advance_fixture_clock(raced, true).await;
    process_one(&fixture.state).await.unwrap();
    assert_eq!(
        fixture.row(raced).await,
        ("dispatch_unknown".into(), 1, false, false)
    );
    assert!(receiver.received.try_recv().is_err());

    // A crash after SMTP acknowledgement but before recording submission remains uncertain
    let (unrecorded, _, _) = fixture.intent().await;
    let claim = claim_one(&fixture.state).await.unwrap().unwrap();
    let sender = fixture.state.email_sender.clone();
    let send = tokio::spawn(async move {
        sender
            .submit_administrative(claim.email, &claim.intent.message_id)
            .await
    });
    receiver.observed().await;
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    assert_eq!(send.await.unwrap(), AdministrativeSubmission::Submitted);
    fixture.advance_fixture_clock(unrecorded, true).await;
    process_one(&fixture.state).await.unwrap();
    assert_eq!(
        fixture.row(unrecorded).await,
        ("dispatch_unknown".into(), 1, false, false)
    );
    assert!(receiver.received.try_recv().is_err());

    // A crash after the submitted marker recovers with database work only
    let (finalize, _, _) = fixture.intent().await;
    let claim = claim_one(&fixture.state).await.unwrap().unwrap();
    sqlx::query("UPDATE administrative_email_intents SET state='submitted' WHERE operation_id=$1 AND claim_id=$2 AND state='dispatching'").bind(finalize).bind(claim.id).execute(&fixture.setup).await.unwrap();
    assert_eq!(
        fixture.row(finalize).await,
        ("submitted".into(), 1, true, false)
    );
    assert!(process_one(&fixture.state).await.unwrap());
    assert_eq!(
        fixture.row(finalize).await,
        ("submitted".into(), 1, true, true)
    );
    complete_claim(
        &fixture.state,
        &claim.intent,
        Uuid::new_v4(),
        AdministrativeSubmission::TransientNonacceptance,
    )
    .await
    .unwrap();
    assert_eq!(
        fixture.row(finalize).await,
        ("submitted".into(), 1, true, true)
    );
    assert!(receiver.received.try_recv().is_err());

    // A destination change after durable acceptance cancels before SMTP
    let (cancelled, target, _) = fixture.intent().await;
    sqlx::query("UPDATE users SET email=$2 WHERE id=$1")
        .bind(target)
        .bind(format!("changed-{target}@atlas.test"))
        .execute(&fixture.setup)
        .await
        .unwrap();
    process_one(&fixture.state).await.unwrap();
    assert_eq!(
        fixture.row(cancelled).await,
        ("cancelled".into(), 0, false, false)
    );
    assert!(receiver.received.try_recv().is_err());

    // Successful token remains usable; dispatch did not verify the account
    let valid:bool=sqlx::query_scalar("SELECT t.used_at IS NULL AND u.email_verified_at IS NULL FROM email_verification_tokens t JOIN users u ON u.id=t.user_id WHERE t.id=$1 AND u.id=$2").bind(token).bind(user).fetch_one(&fixture.setup).await.unwrap();
    assert!(valid);
    assert_eq!(
        receiver.observed_count, 10,
        "only the ten explicitly authorized fixture submissions reach DATA completion"
    );
    eprintln!("S04 worker receiver: 10 DATA completions; terminal dispatch/finalization assertions passed");
    receiver.finish().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL 19 and runtime identities"]
async fn s04_worker_loop_shutdown_drains_and_restart_never_reclaims_uncertain_send() {
    let mut receiver = Receiver::start().await;
    let fixture = Fixture::new(receiver.port).await;
    let (operation, _, _) = fixture.intent().await;
    let (stop, shutdown) = watch::channel(false);
    let worker = tokio::spawn(worker_loop(fixture.state.clone(), shutdown));
    receiver.observed().await;
    stop.send(true).unwrap();
    assert!(
        !worker.is_finished(),
        "shutdown drains the owned send instead of abandoning its acknowledgement"
    );
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fixture.row(operation).await,
        ("submitted".into(), 1, true, true)
    );
    let (uncertain, _, _) = fixture.intent().await;
    let claim = claim_one(&fixture.state).await.unwrap().unwrap();
    assert_eq!(claim.intent.operation_id, uncertain);
    fixture.advance_fixture_clock(uncertain, true).await;
    let (stop, shutdown) = watch::channel(false);
    let worker = tokio::spawn(worker_loop(fixture.state.clone(), shutdown));
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if fixture.row(uncertain).await.0 == "dispatch_unknown" {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(3), worker)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fixture.row(operation).await,
        ("submitted".into(), 1, true, true)
    );
    assert_eq!(
        fixture.row(uncertain).await,
        ("dispatch_unknown".into(), 1, false, false)
    );
    assert_eq!(receiver.observed_count, 1);
    assert!(receiver.received.try_recv().is_err());
    eprintln!("S04 worker lifecycle: owned SMTP drained; restart recovered expired claim to unknown; 1 DATA completion without resend");
    receiver.finish().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL 19 and runtime identities"]
async fn s04_recovery_finalization_preserves_newer_token_from_older_started_transaction() {
    let mut receiver = Receiver::start().await;
    let fixture = Fixture::new(receiver.port).await;
    let user = Uuid::new_v4();
    let email = format!("s04-recovery-{user}@atlas.test");
    sqlx::query("INSERT INTO users(id,email,password_hash,status) VALUES($1,$2,'synthetic-password-hash','active')").bind(user).bind(&email).execute(&fixture.setup).await.unwrap();
    let mut older_started = fixture.state.db.begin().await.unwrap();
    let started: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT NOW()")
        .fetch_one(&mut *older_started)
        .await
        .unwrap();
    let old_code = Uuid::new_v4().to_string();
    let mut issued_first = fixture.state.db.begin().await.unwrap();
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(user)
        .execute(&mut *issued_first)
        .await
        .unwrap();
    password_reset::repository::get_or_create_cycle(&mut *issued_first, user)
        .await
        .unwrap();
    let old = password_reset::repository::create_reset_token_pg(
        &mut *issued_first,
        user,
        &crate::common::tokens::sha256_hex(&old_code),
        15,
    )
    .await
    .unwrap();
    password_reset::repository::insert_reservation(&mut *issued_first, old.id, user)
        .await
        .unwrap();
    issued_first.commit().await.unwrap();
    let operation = Uuid::new_v4();
    let payload = EmailPayload::from_email(OutgoingEmail {
        to: email,
        subject: "S04 recovery ordering".into(),
        plain_body: "synthetic".into(),
        html_body: "<p>synthetic</p>".into(),
        template_kind: "password_reset".into(),
        sensitive_code: old_code,
    });
    let key = outbox_crypto::parse_key(fixture.state.config.email_outbox_encryption_key.expose())
        .unwrap();
    let (nonce, ciphertext) = outbox_crypto::encrypt(
        &key,
        &serde_json::to_vec(&payload).unwrap(),
        operation.as_bytes(),
    )
    .unwrap();
    let mut setup = fixture.setup.begin().await.unwrap();
    sqlx::query("INSERT INTO administrative_audit_events(event_id,actor_kind,actor_user_id,actor_session_id,actor_effective_role,target_user_id,action,outcome,reason,correlation_id,request_id) VALUES($1,'user',$2,$3,'support',$2,'password_recovery_requested','success','recovery_dispatch',$1,$1)").bind(operation).bind(user).bind(Uuid::new_v4()).execute(&mut *setup).await.unwrap();
    sqlx::query("INSERT INTO administrative_email_intents(operation_id,target_user_id,kind,recovery_token_id,key_version,nonce,ciphertext,message_id) VALUES($1,$2,'password_recovery',$3,$4,$5,$6,$7)").bind(operation).bind(user).bind(old.id).bind(outbox_crypto::KEY_VERSION).bind(nonce.as_slice()).bind(ciphertext).bind(format!("<s04-{operation}@atlas.test>")).execute(&mut *setup).await.unwrap();
    setup.commit().await.unwrap();
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(user)
        .execute(&mut *older_started)
        .await
        .unwrap();
    password_reset::repository::get_or_create_cycle(&mut *older_started, user)
        .await
        .unwrap();
    let newer = password_reset::repository::create_reset_token_pg(
        &mut *older_started,
        user,
        &crate::common::tokens::sha256_hex(&Uuid::new_v4().to_string()),
        15,
    )
    .await
    .unwrap();
    password_reset::repository::insert_reservation(&mut *older_started, newer.id, user)
        .await
        .unwrap();
    assert!(
        started < old.created_at && old.created_at < newer.created_at,
        "token issuance order must follow the locked insertion, not transaction start"
    );
    older_started.commit().await.unwrap();
    let state = fixture.state.clone();
    let processing = tokio::spawn(async move { process_one(&state).await });
    receiver.observed().await;
    let usable: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM password_reset_tokens WHERE id IN ($1,$2) AND used_at IS NULL",
    )
    .bind(old.id)
    .bind(newer.id)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert_eq!(usable, 2);
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    processing.await.unwrap().unwrap();
    assert_eq!(
        fixture.row(operation).await,
        ("submitted".into(), 1, true, true)
    );
    let valid: bool =
        sqlx::query_scalar("SELECT used_at IS NULL FROM password_reset_tokens WHERE id=$1")
            .bind(newer.id)
            .fetch_one(&fixture.setup)
            .await
            .unwrap();
    assert!(valid);
    let accounting:(i32,i64)=sqlx::query_as("SELECT confirmed_delivery_count,(SELECT count(*) FROM password_reset_delivery_reservations WHERE user_id=$1) FROM password_reset_cycles WHERE user_id=$1").bind(user).fetch_one(&fixture.setup).await.unwrap();
    assert_eq!(accounting, (1, 1));
    assert!(!process_one(&fixture.state).await.unwrap());
    assert_eq!(receiver.observed_count, 1);
    assert!(receiver.received.try_recv().is_err());
    eprintln!("S04 recovery ordering: older-started transaction issued newer token after locked insertion; newer token retained; one confirmed delivery and one newer reservation; 1 DATA completion");
    receiver.finish().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL 19 and runtime identities"]
async fn s04_worker_ineligible_token_retention_observes_user_token_intent_lock_order() {
    let receiver = Receiver::start().await;
    let fixture = Fixture::new(receiver.port).await;
    for scenario in ["hash", "expired", "inactive"] {
        let (operation, user, token) = fixture.intent().await;
        match scenario {
            "hash" => {
                sqlx::query("UPDATE email_verification_tokens SET token_hash=$2 WHERE id=$1")
                    .bind(token)
                    .bind(crate::common::tokens::sha256_hex("changed-synthetic-code"))
                    .execute(&fixture.setup)
                    .await
                    .unwrap();
            }
            "expired" => {
                sqlx::query("UPDATE email_verification_tokens SET expires_at=NOW()-INTERVAL '1 second' WHERE id=$1").bind(token).execute(&fixture.setup).await.unwrap();
            }
            "inactive" => {
                sqlx::query("UPDATE users SET status='disabled' WHERE id=$1")
                    .bind(user)
                    .execute(&fixture.setup)
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let mut retention = fixture.setup.begin().await.unwrap();
        let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *retention)
            .await
            .unwrap();
        sqlx::query("SELECT id FROM email_verification_tokens WHERE id=$1 FOR UPDATE")
            .bind(token)
            .execute(&mut *retention)
            .await
            .unwrap();
        let state = fixture.state.clone();
        let worker = tokio::spawn(async move { process_one(&state).await });
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))",
                )
                .bind(blocker)
                .fetch_one(&fixture.setup)
                .await
                .unwrap();
                if waiting > 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("worker must wait on the already-owned token before taking intent ownership");
        sqlx::query("SELECT operation_id FROM administrative_email_intents WHERE operation_id=$1 FOR UPDATE NOWAIT").bind(operation).execute(&mut *retention).await.expect("waiting worker must not hold the intent lock");
        sqlx::query("DELETE FROM email_verification_tokens WHERE id=$1")
            .bind(token)
            .execute(&mut *retention)
            .await
            .unwrap();
        retention.commit().await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            fixture.row(operation).await,
            ("cancelled".into(), 0, false, false),
            "{scenario}"
        );
    }
    assert_eq!(receiver.observed_count, 0);
    eprintln!("S04 token retention races: hash/expired/inactive workers waited on token without intent lock; retention FK cleanup committed; all3 cancelled before SMTP");
    receiver.finish().await;
}
