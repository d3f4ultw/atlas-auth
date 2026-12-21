use super::*;

#[path = "../../../tests/support/auth_closure.rs"]
mod auth_closure;

use crate::common::email::{config::Sensitive, DynEmailSender};
use crate::config::{AppConfig, SmtpTlsMode};
use sqlx::{postgres::PgConnectOptions, PgPool};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

#[path = "email_worker_proxy_tests.rs"]
mod proxy_tests;

#[derive(Clone, Copy)]
struct WorkerDatabaseCase {
    database_name_key: &'static str,
    database_prefix: &'static str,
    setup_url_key: &'static str,
    runtime_url_key: &'static str,
}

const S04_WORKER_DATABASE_CASES: [WorkerDatabaseCase; 8] = [
    WorkerDatabaseCase {
        database_name_key: "S04_WORKER_SMTP_DATABASE_NAME",
        database_prefix: "aa_rbac_closure_s04_worker_smtp_",
        setup_url_key: "S04_WORKER_SMTP_SETUP_DATABASE_URL",
        runtime_url_key: "S04_WORKER_SMTP_RUNTIME_DATABASE_URL",
    },
    WorkerDatabaseCase {
        database_name_key: "S04_WORKER_SHUTDOWN_DATABASE_NAME",
        database_prefix: "aa_rbac_closure_s04_worker_shutdown_",
        setup_url_key: "S04_WORKER_SHUTDOWN_SETUP_DATABASE_URL",
        runtime_url_key: "S04_WORKER_SHUTDOWN_RUNTIME_DATABASE_URL",
    },
    WorkerDatabaseCase {
        database_name_key: "S04_RECOVERY_FINALIZATION_DATABASE_NAME",
        database_prefix: "aa_rbac_closure_s04_recovery_finalization_",
        setup_url_key: "S04_RECOVERY_FINALIZATION_SETUP_DATABASE_URL",
        runtime_url_key: "S04_RECOVERY_FINALIZATION_RUNTIME_DATABASE_URL",
    },
    WorkerDatabaseCase {
        database_name_key: "S04_WORKER_INELIGIBLE_DATABASE_NAME",
        database_prefix: "aa_rbac_closure_s04_worker_ineligible_",
        setup_url_key: "S04_WORKER_INELIGIBLE_SETUP_DATABASE_URL",
        runtime_url_key: "S04_WORKER_INELIGIBLE_RUNTIME_DATABASE_URL",
    },
    WorkerDatabaseCase {
        database_name_key: "S04_WORKER_DATABASE_ACK_DATABASE_NAME",
        database_prefix: "aa_rbac_closure_s04_worker_database_ack_",
        setup_url_key: "S04_WORKER_DATABASE_ACK_SETUP_DATABASE_URL",
        runtime_url_key: "S04_WORKER_DATABASE_ACK_RUNTIME_DATABASE_URL",
    },
    WorkerDatabaseCase {
        database_name_key: "S04_WORKER_QUEUE_PROGRESS_DATABASE_NAME",
        database_prefix: "aa_rbac_closure_s04_worker_queue_progress_",
        setup_url_key: "S04_WORKER_QUEUE_PROGRESS_SETUP_DATABASE_URL",
        runtime_url_key: "S04_WORKER_QUEUE_PROGRESS_RUNTIME_DATABASE_URL",
    },
    WorkerDatabaseCase {
        database_name_key: "S04_WORKER_DECRYPTION_RECOVERY_DATABASE_NAME",
        database_prefix: "aa_rbac_closure_s04_worker_decryption_recovery_",
        setup_url_key: "S04_WORKER_DECRYPTION_RECOVERY_SETUP_DATABASE_URL",
        runtime_url_key: "S04_WORKER_DECRYPTION_RECOVERY_RUNTIME_DATABASE_URL",
    },
    WorkerDatabaseCase {
        database_name_key: "S04_WORKER_NEAR_EXPIRY_DATABASE_NAME",
        database_prefix: "aa_rbac_closure_s04_worker_near_expiry_",
        setup_url_key: "S04_WORKER_NEAR_EXPIRY_SETUP_DATABASE_URL",
        runtime_url_key: "S04_WORKER_NEAR_EXPIRY_RUNTIME_DATABASE_URL",
    },
];

struct Fixture {
    setup: PgPool,
    state: AppState,
    runtime_options: PgConnectOptions,
}

impl Fixture {
    async fn new(port: u16, database_case: WorkerDatabaseCase) -> Self {
        assert_eq!(
            std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(),
            Ok("1"),
            "S04 worker requires explicit isolated execution"
        );
        assert_eq!(std::env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
        let database_name = std::env::var(database_case.database_name_key)
            .expect("S04 case-specific database name is required");
        let runtime_url = std::env::var(database_case.runtime_url_key)
            .expect("S04 case-specific runtime URL is required");
        let runtime_options: PgConnectOptions = runtime_url
            .parse()
            .expect("S04 case-specific runtime URL must be valid");
        assert_eq!(runtime_options.get_database(), Some(database_name.as_str()));
        let pools = auth_closure::pools_for_case(
            database_case.database_name_key,
            database_case.database_prefix,
            database_case.setup_url_key,
            database_case.runtime_url_key,
        )
        .await;
        let version: i32 =
            sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
                .fetch_one(&pools.setup)
                .await
                .unwrap();
        assert!((190000..200000).contains(&version));
        let existing_intents: i64 =
            sqlx::query_scalar("SELECT count(*) FROM administrative_email_intents")
                .fetch_one(&pools.setup)
                .await
                .unwrap();
        assert_eq!(
            existing_intents, 0,
            "each worker test requires its own fresh database"
        );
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
            runtime_options,
        }
    }

    async fn install_finalization_failure(&self, operation_id: Uuid) {
        sqlx::query(
            "CREATE TABLE s04_worker_finalization_failure_targets (operation_id uuid PRIMARY KEY)",
        )
        .execute(&self.setup)
        .await
        .unwrap();
        sqlx::query("INSERT INTO s04_worker_finalization_failure_targets(operation_id) VALUES($1)")
            .bind(operation_id)
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("CREATE FUNCTION s04_fail_worker_finalization() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$ BEGIN IF NEW.operation_id IN (SELECT operation_id FROM public.s04_worker_finalization_failure_targets) AND NEW.token_finalized_at IS DISTINCT FROM OLD.token_finalized_at THEN RAISE EXCEPTION 'isolated S04 finalization fault'; END IF; RETURN NEW; END $$")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("CREATE TRIGGER s04_fail_worker_finalization BEFORE UPDATE ON administrative_email_intents FOR EACH ROW EXECUTE FUNCTION s04_fail_worker_finalization()")
            .execute(&self.setup)
            .await
            .unwrap();
    }

    async fn remove_finalization_failure(&self) {
        sqlx::query("DROP TRIGGER s04_fail_worker_finalization ON administrative_email_intents")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("DROP FUNCTION s04_fail_worker_finalization()")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("DROP TABLE s04_worker_finalization_failure_targets")
            .execute(&self.setup)
            .await
            .unwrap();
    }

    async fn install_cleanup_failure(&self, operation_id: Uuid, token_id: Uuid) {
        sqlx::query(
            "CREATE TABLE s04_worker_cleanup_failure_targets (\
                 operation_id uuid NOT NULL, token_id uuid NOT NULL, \
                 PRIMARY KEY(operation_id, token_id))",
        )
        .execute(&self.setup)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO s04_worker_cleanup_failure_targets(operation_id,token_id) \
             VALUES($1,$2)",
        )
        .bind(operation_id)
        .bind(token_id)
        .execute(&self.setup)
        .await
        .unwrap();
        sqlx::query("CREATE FUNCTION s04_fail_worker_cleanup() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$ BEGIN IF EXISTS (SELECT 1 FROM public.s04_worker_cleanup_failure_targets AS target JOIN public.administrative_email_intents AS intent ON intent.operation_id=target.operation_id WHERE target.token_id=OLD.id AND intent.target_user_id=OLD.user_id AND intent.state='failed' AND intent.verification_token_id=target.token_id) THEN RAISE EXCEPTION 'isolated S04 cleanup fault'; END IF; RETURN OLD; END $$")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TRIGGER s04_fail_worker_cleanup BEFORE DELETE ON email_verification_tokens \
             FOR EACH ROW EXECUTE FUNCTION s04_fail_worker_cleanup()",
        )
        .execute(&self.setup)
        .await
        .unwrap();
    }

    async fn remove_cleanup_failure(&self) {
        sqlx::query("DROP TRIGGER s04_fail_worker_cleanup ON email_verification_tokens")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("DROP FUNCTION s04_fail_worker_cleanup()")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("DROP TABLE s04_worker_cleanup_failure_targets")
            .execute(&self.setup)
            .await
            .unwrap();
    }

    async fn install_submission_ack_failure(&self, operation_id: Uuid) {
        sqlx::query("CREATE SEQUENCE s04_worker_submission_ack_attempts")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE s04_worker_submission_ack_failure_targets (operation_id uuid PRIMARY KEY)",
        )
        .execute(&self.setup)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO s04_worker_submission_ack_failure_targets(operation_id) VALUES($1)",
        )
        .bind(operation_id)
        .execute(&self.setup)
        .await
        .unwrap();
        sqlx::query(
            r#"CREATE FUNCTION s04_fail_submission_ack_initial_attempts()
               RETURNS trigger
               LANGUAGE plpgsql
               SECURITY DEFINER
               SET search_path=pg_catalog,public
               AS $$
               BEGIN
                   IF OLD.state='dispatching' AND NEW.state='submitted' THEN
                       IF EXISTS (
                           SELECT 1 FROM public.s04_worker_submission_ack_failure_targets
                           WHERE operation_id=NEW.operation_id
                       ) THEN
                           IF nextval('public.s04_worker_submission_ack_attempts'::regclass)<=3 THEN
                               RAISE EXCEPTION 'isolated S04 submission acknowledgement fault';
                           END IF;
                       END IF;
                   END IF;
                   RETURN NEW;
               END $$"#,
        )
        .execute(&self.setup)
        .await
        .unwrap();
        sqlx::query("CREATE TRIGGER s04_fail_submission_ack_initial_attempts BEFORE UPDATE ON administrative_email_intents FOR EACH ROW EXECUTE FUNCTION s04_fail_submission_ack_initial_attempts()")
            .execute(&self.setup)
            .await
            .unwrap();
    }

    async fn remove_submission_ack_failure(&self) {
        sqlx::query(
            "DROP TRIGGER s04_fail_submission_ack_initial_attempts ON administrative_email_intents",
        )
        .execute(&self.setup)
        .await
        .unwrap();
        sqlx::query("DROP FUNCTION s04_fail_submission_ack_initial_attempts()")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("DROP TABLE s04_worker_submission_ack_failure_targets")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("DROP SEQUENCE s04_worker_submission_ack_attempts")
            .execute(&self.setup)
            .await
            .unwrap();
    }

    async fn install_submission_ack_pause(&self, operation_id: Uuid) {
        sqlx::query("CREATE SEQUENCE s04_worker_submission_ack_pause_attempts")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE s04_worker_submission_ack_pause_targets (operation_id uuid PRIMARY KEY)",
        )
        .execute(&self.setup)
        .await
        .unwrap();
        sqlx::query("INSERT INTO s04_worker_submission_ack_pause_targets(operation_id) VALUES($1)")
            .bind(operation_id)
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query(
            r#"CREATE FUNCTION s04_pause_worker_submission_ack()
               RETURNS trigger
               LANGUAGE plpgsql
               SECURITY DEFINER
               SET search_path=pg_catalog,public
               AS $$
               BEGIN
                   IF OLD.state='dispatching' AND NEW.state='submitted' AND EXISTS (
                       SELECT 1 FROM public.s04_worker_submission_ack_pause_targets
                       WHERE operation_id=NEW.operation_id
                   ) THEN
                       PERFORM nextval('public.s04_worker_submission_ack_pause_attempts'::regclass);
                       PERFORM pg_catalog.pg_sleep(0.4);
                       RAISE EXCEPTION 'isolated cancellation persistence pause elapsed';
                   END IF;
                   RETURN NEW;
               END $$"#,
        )
        .execute(&self.setup)
        .await
        .unwrap();
        sqlx::query("CREATE TRIGGER s04_pause_worker_submission_ack BEFORE UPDATE ON administrative_email_intents FOR EACH ROW EXECUTE FUNCTION s04_pause_worker_submission_ack()")
            .execute(&self.setup)
            .await
            .unwrap();
    }

    async fn remove_submission_ack_pause(&self) {
        sqlx::query("DROP TRIGGER s04_pause_worker_submission_ack ON administrative_email_intents")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("DROP FUNCTION s04_pause_worker_submission_ack()")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("DROP TABLE s04_worker_submission_ack_pause_targets")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("DROP SEQUENCE s04_worker_submission_ack_pause_attempts")
            .execute(&self.setup)
            .await
            .unwrap();
    }

    async fn install_transient_completion_failure(&self, operation_id: Uuid) {
        sqlx::query("CREATE SEQUENCE s04_worker_transient_completion_attempts")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE s04_worker_transient_completion_targets (operation_id uuid PRIMARY KEY)",
        )
        .execute(&self.setup)
        .await
        .unwrap();
        sqlx::query("INSERT INTO s04_worker_transient_completion_targets(operation_id) VALUES($1)")
            .bind(operation_id)
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query(
            r#"CREATE FUNCTION s04_fail_transient_completion_initial_attempts()
               RETURNS trigger
               LANGUAGE plpgsql
               SECURITY DEFINER
               SET search_path=pg_catalog,public
               AS $$
               BEGIN
                   IF OLD.state='dispatching' AND NEW.state='retry_pending' THEN
                       IF EXISTS (
                           SELECT 1 FROM public.s04_worker_transient_completion_targets
                           WHERE operation_id=NEW.operation_id
                       ) THEN
                           IF nextval('public.s04_worker_transient_completion_attempts'::regclass)<=3 THEN
                               RAISE EXCEPTION 'isolated S04 transient completion fault';
                           END IF;
                       END IF;
                   END IF;
                   RETURN NEW;
               END $$"#,
        )
        .execute(&self.setup)
        .await
        .unwrap();
        sqlx::query("CREATE TRIGGER s04_fail_transient_completion_initial_attempts BEFORE UPDATE ON administrative_email_intents FOR EACH ROW EXECUTE FUNCTION s04_fail_transient_completion_initial_attempts()")
            .execute(&self.setup)
            .await
            .unwrap();
    }

    async fn remove_transient_completion_failure(&self) {
        sqlx::query("DROP TRIGGER s04_fail_transient_completion_initial_attempts ON administrative_email_intents")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("DROP FUNCTION s04_fail_transient_completion_initial_attempts()")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("DROP TABLE s04_worker_transient_completion_targets")
            .execute(&self.setup)
            .await
            .unwrap();
        sqlx::query("DROP SEQUENCE s04_worker_transient_completion_attempts")
            .execute(&self.setup)
            .await
            .unwrap();
    }

    async fn intent(&self) -> (Uuid, Uuid, Uuid) {
        self.intent_with_operation(Uuid::new_v4()).await
    }

    async fn intent_with_operation(&self, operation: Uuid) -> (Uuid, Uuid, Uuid) {
        self.intent_with_operation_and_key(operation, None).await
    }

    async fn intent_with_operation_and_key(
        &self,
        operation: Uuid,
        encryption_key: Option<&[u8; 32]>,
    ) -> (Uuid, Uuid, Uuid) {
        let user = Uuid::new_v4();
        let email = format!("s04-{user}@atlas.test");
        sqlx::query("INSERT INTO users(id,email,password_hash,status,email_verification_generation) VALUES($1,$2,'synthetic-password-hash','active',1)")
            .bind(user).bind(&email).execute(&self.setup).await.unwrap();
        let token = Uuid::new_v4();
        let code = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO email_verification_tokens(id,user_id,token_hash,expires_at,generation) VALUES($1,$2,$3,NOW()+INTERVAL '15 minutes',1)")
            .bind(token).bind(user).bind(crate::common::tokens::sha256_hex(&code)).execute(&self.setup).await.unwrap();
        let payload = EmailPayload::from_email(OutgoingEmail {
            to: email,
            subject: "S04 synthetic".into(),
            plain_body: "synthetic body".into(),
            html_body: "<p>synthetic body</p>".into(),
            template_kind: "email_verification".into(),
            sensitive_code: code,
        });
        let bytes = serde_json::to_vec(&payload).unwrap();
        let fixture_key =
            outbox_crypto::parse_key(self.state.config.email_outbox_encryption_key.expose())
                .unwrap();
        let key = encryption_key.unwrap_or(&fixture_key);
        let (nonce, ciphertext) =
            outbox_crypto::encrypt(key, &bytes, operation.as_bytes()).unwrap();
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

#[test]
fn s04_worker_database_cases_use_disjoint_disposable_prefixes() {
    for (index, case) in S04_WORKER_DATABASE_CASES.iter().enumerate() {
        assert!(case.database_prefix.starts_with("aa_rbac_closure_"));
        assert!(case.database_prefix.ends_with('_'));
        for other in S04_WORKER_DATABASE_CASES.iter().skip(index + 1) {
            assert_ne!(case.database_name_key, other.database_name_key);
            assert_ne!(case.setup_url_key, other.setup_url_key);
            assert_ne!(case.runtime_url_key, other.runtime_url_key);
            assert!(!case.database_prefix.starts_with(other.database_prefix));
            assert!(!other.database_prefix.starts_with(case.database_prefix));
        }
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

    async fn observed_before_worker_exit(
        &mut self,
        worker: &mut tokio::task::JoinHandle<(
            crate::common::errors::AppResult<bool>,
            WorkerProgress,
        )>,
        context: &'static str,
    ) {
        let observed = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                biased;
                observed = self.received.recv() => observed,
                result = &mut *worker => match result {
                    Ok((Ok(processed), _)) => panic!(
                        "{context} worker returned {processed} before SMTP DATA was observed"
                    ),
                    Ok((Err(error), _)) => panic!(
                        "{context} worker returned an error before SMTP DATA was observed: {error}"
                    ),
                    Err(error) => panic!(
                        "{context} worker failed before SMTP DATA was observed: {error}"
                    ),
                },
            }
        })
        .await;
        match observed {
            Ok(Some(())) => self.observed_count += 1,
            Ok(None) => panic!("{context} SMTP receiver closed before DATA was observed"),
            Err(_) => panic!("{context} SMTP DATA was not observed within five seconds"),
        }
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
    let fixture = Fixture::new(receiver.port, S04_WORKER_DATABASE_CASES[0]).await;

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
    let mut competing_progress = WorkerProgress::default();
    assert!(claim_one(&fixture.state, &mut competing_progress)
        .await
        .unwrap()
        .is_none());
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
    fixture.install_finalization_failure(faulted).await;
    let state = fixture.state.clone();
    let work = tokio::spawn(async move { process_one(&state).await });
    receiver.observed().await;
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    assert!(work
        .await
        .unwrap()
        .expect("SMTP submission remains durably recorded after finalization failure"));
    assert_eq!(
        fixture.row(faulted).await,
        ("submitted".into(), 1, true, false)
    );
    fixture.remove_finalization_failure().await;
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
        "UPDATE email_verification_tokens SET failed_attempts=4,locked_until=NULL WHERE id=$1",
    )
    .bind(unknown_token)
    .execute(&fixture.setup)
    .await
    .unwrap();

    // Wrong-code fallback ignores the newer unknown generation and preserves the older code
    match email_verification::service::verify_email(
        &fixture.state,
        unknown_user,
        "unrelated-synthetic-wrong-code",
        None,
        None,
    )
    .await
    {
        Err(AppError::Validation(message)) => {
            assert_eq!(message, "invalid or expired verification code")
        }
        _ => panic!("an unrelated code must retain the ordinary invalid-code result"),
    }
    let fallback_attempts: (i32, bool, i32, bool) = sqlx::query_as(
        "SELECT newer.failed_attempts, COALESCE(newer.locked_until>clock_timestamp(),false), \
         older.failed_attempts, COALESCE(older.locked_until>clock_timestamp(),false) \
         FROM email_verification_tokens newer \
         JOIN email_verification_tokens older ON older.id=$2 \
         WHERE newer.id=$1",
    )
    .bind(unknown_token)
    .bind(prior_unknown_token)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert_eq!(
        fallback_attempts,
        (4, false, 1, false),
        "the failed attempt must accrue to the older active fallback, not lock the newer unknown token"
    );
    email_verification::service::verify_email(
        &fixture.state,
        unknown_user,
        "old-synthetic-verification-code",
        None,
        None,
    )
    .await
    .expect("a newer unknown generation must not invalidate the older exact code");
    let older_code_completed: bool = sqlx::query_scalar(
        "SELECT older.used_at IS NOT NULL AND users.email_verified_at IS NOT NULL \
         AND newer.used_at IS NULL AND newer.failed_attempts=4 \
         FROM email_verification_tokens older \
         JOIN users ON users.id=older.user_id \
         JOIN email_verification_tokens newer ON newer.id=$2 \
         WHERE older.id=$1 AND users.id=$3",
    )
    .bind(prior_unknown_token)
    .bind(unknown_token)
    .bind(unknown_user)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert!(older_code_completed);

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
    let mut completion_progress = WorkerProgress::default();
    let claim = claim_one(&fixture.state, &mut completion_progress)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claim.intent.operation_id, expired);
    complete_claim(
        &fixture.state,
        &claim.intent,
        Uuid::new_v4(),
        AdministrativeSubmission::Submitted,
        &mut completion_progress,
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
        &mut completion_progress,
    )
    .await
    .unwrap();
    assert_eq!(
        fixture.row(expired).await,
        ("submitted".into(), 1, true, true)
    );
    assert!(receiver.received.try_recv().is_err());

    let (raced, _, _) = fixture.intent().await;
    let mut first_progress = WorkerProgress::default();
    let mut second_progress = WorkerProgress::default();
    let (first, second) = tokio::join!(
        claim_one(&fixture.state, &mut first_progress),
        claim_one(&fixture.state, &mut second_progress)
    );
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
    let mut unrecorded_progress = WorkerProgress::default();
    let claim = claim_one(&fixture.state, &mut unrecorded_progress)
        .await
        .unwrap()
        .unwrap();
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
    let mut finalization_progress = WorkerProgress::default();
    let claim = claim_one(&fixture.state, &mut finalization_progress)
        .await
        .unwrap()
        .unwrap();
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
        &mut finalization_progress,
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
    eprintln!(
        "S04 worker receiver: 10 DATA completions; terminal dispatch/finalization assertions passed"
    );
    receiver.finish().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL 19 and runtime identities"]
async fn s04_worker_loop_shutdown_drains_and_restart_never_reclaims_uncertain_send() {
    let mut receiver = Receiver::start().await;
    let fixture = Fixture::new(receiver.port, S04_WORKER_DATABASE_CASES[1]).await;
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

    // Shutdown persists a known DATA 250 queued after bounded completion failures
    let (queued_submission, _, _) = fixture.intent().await;
    fixture
        .install_submission_ack_failure(queued_submission)
        .await;
    let mut progress = WorkerProgress::default();
    let state = fixture.state.clone();
    let iteration = tokio::spawn(async move {
        let result = process_one_with_progress(&state, &mut progress).await;
        (result, progress)
    });
    receiver.observed().await;
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    let (iteration_result, mut progress) = tokio::time::timeout(Duration::from_secs(3), iteration)
        .await
        .expect("one controlled worker iteration completes within its bound")
        .unwrap();
    assert!(iteration_result.unwrap());
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let attempts: i64 =
                sqlx::query_scalar("SELECT last_value FROM s04_worker_submission_ack_attempts")
                    .fetch_one(&fixture.setup)
                    .await
                    .unwrap();
            if attempts >= 3 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("all bounded submitted-state writes fail before shutdown");
    assert_eq!(
        fixture.row(queued_submission).await,
        ("dispatching".into(), 1, false, false)
    );
    let queued_claim: Uuid = sqlx::query_scalar(
        "SELECT claim_id FROM administrative_email_intents WHERE operation_id=$1",
    )
    .bind(queued_submission)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    let pending = progress
        .pending_completions
        .front()
        .expect("known SMTP result remains queued with its original claim");
    assert_eq!(progress.pending_completions.len(), 1);
    assert_eq!(pending.operation_id, queued_submission);
    assert_eq!(pending.claim_id, queued_claim);
    assert_eq!(pending.target.state, "submitted");
    assert_eq!(pending.target.category, None);
    tokio::time::timeout(
        Duration::from_secs(5),
        drain_pending_completions_on_shutdown(&fixture.state, &mut progress),
    )
    .await
    .expect("shutdown drain establishes the known outcome and finalizes using database work only");
    fixture.remove_submission_ack_failure().await;
    assert_eq!(
        fixture.row(queued_submission).await,
        ("submitted".into(), 1, true, true),
        "shutdown persists the known SMTP acceptance and finalizes its token"
    );
    assert!(
        receiver.received.try_recv().is_err(),
        "shutdown completion does not open another SMTP connection"
    );
    assert!(progress.pending_completions.is_empty());

    let (uncertain, _, _) = fixture.intent().await;
    let mut claim_progress = WorkerProgress::default();
    let claim = claim_one(&fixture.state, &mut claim_progress)
        .await
        .unwrap()
        .unwrap();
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
    assert_eq!(receiver.observed_count, 2);
    assert!(receiver.received.try_recv().is_err());
    eprintln!(
        "S04 worker lifecycle: submitted queue drained; restart recovered expired claim to unknown; 2 SMTP DATA completions without resend"
    );
    receiver.finish().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL 19 and runtime identities"]
async fn s04_worker_recovery_finalization_preserves_newer_token_from_older_started_transaction() {
    let mut receiver = Receiver::start().await;
    let fixture = Fixture::new(receiver.port, S04_WORKER_DATABASE_CASES[2]).await;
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
    eprintln!(
        "S04 recovery ordering: older-started transaction issued newer token after locked insertion; newer token retained; one confirmed delivery and one newer reservation; 1 DATA completion"
    );
    receiver.finish().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL 19 and runtime identities"]
async fn s04_worker_ineligible_token_retention_observes_user_token_intent_lock_order() {
    let mut receiver = Receiver::start().await;
    let fixture = Fixture::new(receiver.port, S04_WORKER_DATABASE_CASES[3]).await;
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
    // Owner provisioning commits while the worker waits on the locked user row
    let (owner_intent, owner_user, _) = fixture.intent().await;
    let mut provision = fixture.setup.begin().await.unwrap();
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *provision)
        .await
        .unwrap();
    let owner_event = Uuid::new_v4();
    let owner_operation = Uuid::new_v4();
    sqlx::query("INSERT INTO administrative_audit_events(event_id,actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id,request_id) VALUES($1,'private_provisioner',$2,'owner_provisioned','success','owner_provisioning','user','owner',$3,$3)")
        .bind(owner_event)
        .bind(owner_user)
        .bind(owner_operation)
        .execute(&mut *provision)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO owner_assignment(singleton,user_id,audit_event_id) VALUES(TRUE,$1,$2)",
    )
    .bind(owner_user)
    .bind(owner_event)
    .execute(&mut *provision)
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
    .expect("worker must wait for the authoritative user row before checking Owner");
    provision.commit().await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        fixture.row(owner_intent).await,
        ("cancelled".into(), 0, false, false),
        "Owner assignment committed during the row-lock wait must prevent dispatch"
    );
    assert_eq!(receiver.observed_count, 0);
    assert!(receiver.received.try_recv().is_err());
    assert_eq!(receiver.observed_count, 0);
    eprintln!(
        "S04 token retention races: hash/expired/inactive token locks and concurrent Owner assignment canceled before SMTP"
    );
    receiver.finish().await;
}

#[tokio::test]
#[ignore = "requires its fresh, isolated S04 worker queue-progress database"]
async fn s04_worker_queue_progress_survives_finalization_failures() {
    let mut receiver = Receiver::start().await;
    let fixture = Fixture::new(receiver.port, S04_WORKER_DATABASE_CASES[5]).await;
    let (faulted, _, _) = fixture.intent_with_operation(Uuid::from_u128(1)).await;
    fixture.install_finalization_failure(faulted).await;
    let mut progress = WorkerProgress::default();

    let state = fixture.state.clone();
    let first_submission = tokio::spawn(async move {
        let result = process_one_with_progress(&state, &mut progress).await;
        (result, progress)
    });
    receiver.observed().await;
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    let (first_result, mut progress) = first_submission.await.unwrap();
    assert!(first_result.expect("submitted marker survives finalization error"));
    assert_eq!(
        fixture.row(faulted).await,
        ("submitted".into(), 1, true, false)
    );
    assert_eq!(progress.deferred_finalization_ids(), [faulted]);
    assert_eq!(
        progress.finalization_backoff[0].backoff.next_delay,
        Some(Duration::from_secs(2))
    );

    let (unrelated, _, _) = fixture.intent_with_operation(Uuid::from_u128(2)).await;
    let state = fixture.state.clone();
    let mut unrelated_submission = tokio::spawn(async move {
        let result = process_one_with_progress(&state, &mut progress).await;
        (result, progress)
    });
    receiver
        .observed_before_worker_exit(&mut unrelated_submission, "unrelated intent")
        .await;
    assert_eq!(
        fixture.row(unrelated).await,
        ("dispatching".into(), 1, false, false),
        "the second eligible intent progresses while the first waits for finalization"
    );
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    let (unrelated_result, mut progress) = unrelated_submission.await.unwrap();
    assert!(unrelated_result.expect("unrelated email submission completes"));
    assert_eq!(
        fixture.row(unrelated).await,
        ("submitted".into(), 1, true, true)
    );
    assert_eq!(
        fixture.row(faulted).await,
        ("submitted".into(), 1, true, false)
    );

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!process_one_with_progress(&fixture.state, &mut progress)
        .await
        .unwrap());
    assert_eq!(
        fixture.row(faulted).await,
        ("submitted".into(), 1, true, false)
    );
    assert_eq!(
        progress.finalization_backoff[0].backoff.next_delay,
        Some(Duration::from_secs(4)),
        "the isolated operation was retried and received a longer bounded deferral"
    );
    for _ in 0..3 {
        assert!(!process_one_with_progress(&fixture.state, &mut progress)
            .await
            .unwrap());
    }
    assert_eq!(
        progress.finalization_backoff[0].backoff.next_delay,
        Some(Duration::from_secs(4)),
        "immediate iterations do not create a tight finalization retry loop"
    );
    assert_eq!(receiver.observed_count, 2);
    assert!(receiver.received.try_recv().is_err());

    fixture.remove_finalization_failure().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(process_one_with_progress(&fixture.state, &mut progress)
        .await
        .unwrap());
    assert_eq!(
        fixture.row(faulted).await,
        ("submitted".into(), 1, true, true)
    );
    assert_eq!(receiver.observed_count, 2);
    assert!(receiver.received.try_recv().is_err());

    let (cleanup_faulted, cleanup_user, cleanup_token) =
        fixture.intent_with_operation(Uuid::from_u128(3)).await;
    fixture
        .install_cleanup_failure(cleanup_faulted, cleanup_token)
        .await;
    let state = fixture.state.clone();
    let mut cleanup_submission = tokio::spawn(async move {
        let result = process_one_with_progress(&state, &mut progress).await;
        (result, progress)
    });
    receiver
        .observed_before_worker_exit(&mut cleanup_submission, "permanent-rejection intent")
        .await;
    receiver.reply.send(Some("550 rejected\r\n")).unwrap();
    let (cleanup_result, mut progress) = cleanup_submission.await.unwrap();
    assert!(cleanup_result.expect("permanent SMTP rejection is recorded"));
    assert_eq!(
        fixture.row(cleanup_faulted).await,
        ("failed".into(), 1, false, false)
    );
    let (failure_category, stored_token): (Option<String>, Option<Uuid>) = sqlx::query_as(
        "SELECT last_error_category,verification_token_id \
         FROM administrative_email_intents WHERE operation_id=$1",
    )
    .bind(cleanup_faulted)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert_eq!(failure_category.as_deref(), Some("smtp_rejected"));
    assert_eq!(stored_token, Some(cleanup_token));
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM email_verification_tokens WHERE id=$1 AND user_id=$2)",
    )
    .bind(cleanup_token)
    .bind(cleanup_user)
    .fetch_one(&fixture.setup)
    .await
    .unwrap());
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT used_at IS NULL AND expires_at>clock_timestamp() \
         FROM email_verification_tokens WHERE id=$1 AND user_id=$2",
    )
    .bind(cleanup_token)
    .bind(cleanup_user)
    .fetch_one(&fixture.setup)
    .await
    .unwrap());
    let cleanup_backoff = progress
        .cleanup_backoff
        .iter_mut()
        .find(|deferred| deferred.operation_id == cleanup_faulted)
        .expect("the failed cleanup has a deferred retry");
    assert_eq!(
        cleanup_backoff.backoff.next_delay,
        Some(Duration::from_secs(2))
    );
    cleanup_backoff.backoff.retry_at = Some(Instant::now() + Duration::from_secs(3600));
    assert_eq!(progress.deferred_cleanup_ids(), [cleanup_faulted]);
    assert_eq!(receiver.observed_count, 3);

    let (cleanup_unrelated, _, _) = fixture.intent_with_operation(Uuid::from_u128(4)).await;
    let state = fixture.state.clone();
    let mut cleanup_unrelated_submission = tokio::spawn(async move {
        let result = process_one_with_progress(&state, &mut progress).await;
        (result, progress)
    });
    receiver
        .observed_before_worker_exit(
            &mut cleanup_unrelated_submission,
            "cleanup-unrelated intent",
        )
        .await;
    assert_eq!(
        fixture.row(cleanup_unrelated).await,
        ("dispatching".into(), 1, false, false),
        "unrelated email processing continues while terminal cleanup is deferred"
    );
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    let (cleanup_unrelated_result, mut progress) = cleanup_unrelated_submission.await.unwrap();
    assert!(cleanup_unrelated_result.expect("unrelated email submission completes"));
    assert_eq!(
        fixture.row(cleanup_unrelated).await,
        ("submitted".into(), 1, true, true)
    );
    assert_eq!(
        fixture.row(cleanup_faulted).await,
        ("failed".into(), 1, false, false)
    );
    assert_eq!(
        progress.cleanup_backoff[0].backoff.next_delay,
        Some(Duration::from_secs(2)),
        "the deferred cleanup remains at its initial retry delay"
    );
    assert_eq!(progress.deferred_cleanup_ids(), [cleanup_faulted]);
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM email_verification_tokens WHERE id=$1 AND user_id=$2)",
    )
    .bind(cleanup_token)
    .bind(cleanup_user)
    .fetch_one(&fixture.setup)
    .await
    .unwrap());
    assert_eq!(receiver.observed_count, 4);

    progress
        .cleanup_backoff
        .iter_mut()
        .find(|deferred| deferred.operation_id == cleanup_faulted)
        .expect("cleanup remains deferred after unrelated progress")
        .backoff
        .retry_at = Some(Instant::now());
    assert!(!process_one_with_progress(&fixture.state, &mut progress)
        .await
        .unwrap());
    assert_eq!(
        fixture.row(cleanup_faulted).await,
        ("failed".into(), 1, false, false)
    );
    assert_eq!(
        progress.cleanup_backoff[0].backoff.next_delay,
        Some(Duration::from_secs(4)),
        "a second cleanup failure doubles the bounded delay"
    );
    assert_eq!(progress.deferred_cleanup_ids(), [cleanup_faulted]);
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM email_verification_tokens WHERE id=$1 AND user_id=$2)",
    )
    .bind(cleanup_token)
    .bind(cleanup_user)
    .fetch_one(&fixture.setup)
    .await
    .unwrap());

    fixture.remove_cleanup_failure().await;
    progress
        .cleanup_backoff
        .iter_mut()
        .find(|deferred| deferred.operation_id == cleanup_faulted)
        .expect("recoverable cleanup remains deferred")
        .backoff
        .retry_at = Some(Instant::now());
    assert!(process_one_with_progress(&fixture.state, &mut progress)
        .await
        .unwrap());
    assert_eq!(
        fixture.row(cleanup_faulted).await,
        ("failed".into(), 1, false, false),
        "cleanup preserves the SMTP failure and attempt history"
    );
    let (remaining_token, token_exists): (Option<Uuid>, bool) = sqlx::query_as(
        "SELECT verification_token_id,EXISTS( \
             SELECT 1 FROM email_verification_tokens WHERE id=$1 AND user_id=$2) \
         FROM administrative_email_intents WHERE operation_id=$3",
    )
    .bind(cleanup_token)
    .bind(cleanup_user)
    .bind(cleanup_faulted)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert_eq!(remaining_token, None);
    assert!(!token_exists);
    assert!(progress
        .cleanup_backoff
        .iter()
        .all(|deferred| deferred.operation_id != cleanup_faulted));
    assert_eq!(receiver.observed_count, 4);
    assert!(receiver.received.try_recv().is_err());
    receiver.finish().await;
}

#[tokio::test]
#[ignore = "requires its fresh, isolated S04 worker decryption-recovery database"]
async fn s04_worker_cancellation_and_decryption_recovery_preserve_eligible_intents() {
    let mut receiver = Receiver::start().await;
    let fixture = Fixture::new(receiver.port, S04_WORKER_DATABASE_CASES[6]).await;
    let (unreadable, unreadable_user, unreadable_token) =
        fixture.intent_with_operation(Uuid::from_u128(1)).await;
    let original_ciphertext: Vec<u8> = sqlx::query_scalar(
        "SELECT ciphertext FROM administrative_email_intents WHERE operation_id=$1",
    )
    .bind(unreadable)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    let wrong_key_hex = "00".repeat(32);
    let wrong_key = outbox_crypto::parse_key(&wrong_key_hex).unwrap();
    let mut wrong_key_state = fixture.state.clone();
    wrong_key_state.config.email_outbox_encryption_key = Sensitive::new(wrong_key_hex);
    let mut progress = WorkerProgress::default();

    assert!(!process_one_with_progress(&wrong_key_state, &mut progress)
        .await
        .unwrap());
    assert_eq!(
        fixture.row(unreadable).await,
        ("pending".into(), 0, false, false)
    );
    let encrypted_payload_after_failure: Vec<u8> = sqlx::query_scalar(
        "SELECT ciphertext FROM administrative_email_intents WHERE operation_id=$1",
    )
    .bind(unreadable)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert_eq!(encrypted_payload_after_failure, original_ciphertext);
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT used_at IS NULL AND expires_at>clock_timestamp() \
         FROM email_verification_tokens WHERE id=$1 AND user_id=$2",
    )
    .bind(unreadable_token)
    .bind(unreadable_user)
    .fetch_one(&fixture.setup)
    .await
    .unwrap());
    let (expired, _, expired_token) = fixture.intent_with_operation(Uuid::from_u128(2)).await;
    sqlx::query(
        "UPDATE email_verification_tokens \
         SET expires_at=clock_timestamp()-INTERVAL '1 second' WHERE id=$1",
    )
    .bind(expired_token)
    .execute(&fixture.setup)
    .await
    .unwrap();
    assert!(!process_one_with_progress(&wrong_key_state, &mut progress)
        .await
        .unwrap());
    assert_eq!(
        fixture.row(expired).await,
        ("cancelled".into(), 0, false, false),
        "an irreversibly expired token is canceled despite an unreadable payload"
    );
    assert!(!sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM email_verification_tokens WHERE id=$1)",
    )
    .bind(expired_token)
    .fetch_one(&fixture.setup)
    .await
    .unwrap());
    for _ in 0..3 {
        assert!(!process_one_with_progress(&wrong_key_state, &mut progress)
            .await
            .unwrap());
    }
    assert_eq!(receiver.observed_count, 0);

    for (operation_id, seconds) in [(Uuid::from_u128(5), 150.0), (Uuid::from_u128(6), 149.0)] {
        let (near_expiry, _, near_expiry_token) = fixture.intent_with_operation(operation_id).await;
        sqlx::query(
            "UPDATE email_verification_tokens \
             SET expires_at=clock_timestamp()+(interval '1 second' * $2::double precision) \
             WHERE id=$1",
        )
        .bind(near_expiry_token)
        .bind(seconds)
        .execute(&fixture.setup)
        .await
        .unwrap();
        let boundary: (bool, bool) = sqlx::query_as(
            "SELECT expires_at>clock_timestamp(), \
                    expires_at<=clock_timestamp()+INTERVAL '150 seconds' \
             FROM email_verification_tokens WHERE id=$1",
        )
        .bind(near_expiry_token)
        .fetch_one(&fixture.setup)
        .await
        .unwrap();
        assert_eq!(
            boundary,
            (true, true),
            "{seconds}s remaining is live but ineligible"
        );
        assert!(!process_one_with_progress(&wrong_key_state, &mut progress)
            .await
            .unwrap());
        assert_eq!(
            fixture.row(near_expiry).await,
            ("cancelled".into(), 0, false, false),
            "unreadable payload at {seconds}s remaining must be cancelled"
        );
        assert!(!sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM email_verification_tokens WHERE id=$1)",
        )
        .bind(near_expiry_token)
        .fetch_one(&fixture.setup)
        .await
        .unwrap());
    }

    let (unrelated, _, _) = fixture
        .intent_with_operation_and_key(Uuid::from_u128(3), Some(&wrong_key))
        .await;
    let state = wrong_key_state.clone();
    let mut unrelated_submission = tokio::spawn(async move {
        let result = process_one_with_progress(&state, &mut progress).await;
        (result, progress)
    });
    receiver
        .observed_before_worker_exit(&mut unrelated_submission, "unrelated intent")
        .await;
    assert_eq!(
        fixture.row(unrelated).await,
        ("dispatching".into(), 1, false, false),
        "a decryption failure does not pin unrelated eligible work"
    );
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    let (unrelated_result, mut progress) = unrelated_submission.await.unwrap();
    assert!(unrelated_result.expect("unrelated submission completes"));
    assert_eq!(
        fixture.row(unrelated).await,
        ("submitted".into(), 1, true, true)
    );
    assert_eq!(
        fixture.row(unreadable).await,
        ("pending".into(), 0, false, false)
    );

    wait_until_decryption_retry_due(&progress, unreadable).await;
    let mut restored_key_state = fixture.state.clone();
    restored_key_state.config.email_outbox_encryption_key =
        fixture.state.config.email_outbox_encryption_key.clone();
    let state = restored_key_state;
    let mut recovered_submission = tokio::spawn(async move {
        let result = process_one_with_progress(&state, &mut progress).await;
        (result, progress)
    });
    receiver
        .observed_before_worker_exit(&mut recovered_submission, "restored-key recovery")
        .await;
    assert_eq!(
        fixture.row(unreadable).await,
        ("dispatching".into(), 1, false, false)
    );
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    let (recovered_result, mut progress) = recovered_submission.await.unwrap();
    assert!(recovered_result.expect("restored encryption key allows recovery"));
    assert_eq!(
        fixture.row(unreadable).await,
        ("submitted".into(), 1, true, true)
    );
    let ciphertext_after_recovery: Vec<u8> = sqlx::query_scalar(
        "SELECT ciphertext FROM administrative_email_intents WHERE operation_id=$1",
    )
    .bind(unreadable)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert_eq!(ciphertext_after_recovery, original_ciphertext);
    assert_eq!(receiver.observed_count, 2);
    assert!(receiver.received.try_recv().is_err());
    assert!(!process_one_with_progress(&fixture.state, &mut progress)
        .await
        .unwrap());
    assert_eq!(receiver.observed_count, 2);

    let (cancelled_persistence, _, _) = fixture.intent_with_operation(Uuid::from_u128(4)).await;
    fixture
        .install_submission_ack_pause(cancelled_persistence)
        .await;
    let mut processing = Box::pin(process_one_with_progress(&fixture.state, &mut progress));
    tokio::select! {
        result = &mut processing => panic!(
            "submission must reach SMTP before the test acknowledges DATA: {result:?}"
        ),
        observed = receiver.received.recv() => {
            observed.expect("submission reaches the private SMTP receiver");
            receiver.observed_count += 1;
        },
    }
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    let mut pause_wait = Box::pin(tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let pause_started: bool = sqlx::query_scalar(
                "SELECT is_called FROM s04_worker_submission_ack_pause_attempts",
            )
            .fetch_one(&fixture.setup)
            .await
            .unwrap();
            if pause_started {
                break;
            }
            tokio::task::yield_now().await;
        }
    }));
    tokio::select! {
        result = &mut processing => panic!(
            "SMTP completion must remain pending in the controlled persistence pause: {result:?}"
        ),
        observed = &mut pause_wait => observed
            .expect("completion persistence enters the controlled pre-update pause"),
    }
    drop(pause_wait);
    drop(processing);
    assert_eq!(
        fixture.row(cancelled_persistence).await,
        ("dispatching".into(), 1, false, false),
        "canceling persistence leaves the durable claim for same-claim recovery"
    );
    assert!(progress.pending_completions.iter().any(|pending| {
        pending.operation_id == cancelled_persistence
            && pending.target.state == "submitted"
            && pending.target.category.is_none()
    }));

    fixture.remove_submission_ack_pause().await;
    fixture
        .install_submission_ack_pause(cancelled_persistence)
        .await;
    progress
        .pending_completions
        .iter_mut()
        .find(|pending| pending.operation_id == cancelled_persistence)
        .expect("the known SMTP result remains queued after cancellation")
        .backoff
        .retry_at = Some(std::time::Instant::now() - Duration::from_millis(1));
    let mut retrying = Box::pin(retry_pending_completion(&fixture.state, &mut progress));
    let mut retry_pause_wait = Box::pin(tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let pause_started: bool = sqlx::query_scalar(
                "SELECT is_called FROM s04_worker_submission_ack_pause_attempts",
            )
            .fetch_one(&fixture.setup)
            .await
            .unwrap();
            if pause_started {
                break;
            }
            tokio::task::yield_now().await;
        }
    }));
    tokio::select! {
        result = &mut retrying => panic!(
            "completion retry must remain pending in the controlled persistence pause: {result:?}"
        ),
        observed = &mut retry_pause_wait => observed
            .expect("completion retry enters the controlled pre-update pause"),
    }
    drop(retry_pause_wait);
    drop(retrying);
    assert_eq!(
        fixture.row(cancelled_persistence).await,
        ("dispatching".into(), 1, false, false),
        "canceling a completion retry keeps the same durable claim"
    );
    assert!(progress.pending_completions.iter().any(|pending| {
        pending.operation_id == cancelled_persistence
            && pending.target.state == "submitted"
            && pending.backoff.retry_at.is_some()
    }));
    fixture.remove_submission_ack_pause().await;
    progress
        .pending_completions
        .iter_mut()
        .find(|pending| pending.operation_id == cancelled_persistence)
        .expect("the known SMTP result remains queued after retry cancellation")
        .backoff
        .retry_at = Some(std::time::Instant::now() - Duration::from_millis(1));
    assert!(retry_pending_completion(&fixture.state, &mut progress)
        .await
        .unwrap());
    assert_eq!(
        fixture.row(cancelled_persistence).await,
        ("submitted".into(), 1, true, true),
        "same-process retry persists and finalizes the retained DATA 250"
    );
    assert_eq!(receiver.observed_count, 3);
    assert!(receiver.received.try_recv().is_err());
    receiver.finish().await;
}

async fn wait_until_decryption_retry_due(progress: &WorkerProgress, operation_id: Uuid) {
    let retry_at = progress
        .decryption_backoff
        .iter()
        .find(|deferred| deferred.operation_id == operation_id)
        .and_then(|deferred| deferred.backoff.retry_at)
        .expect("unreadable intent has a bounded decryption retry deadline");
    tokio::time::sleep_until(tokio::time::Instant::from_std(
        retry_at + Duration::from_millis(25),
    ))
    .await;
}

#[tokio::test]
#[ignore = "requires its fresh, isolated S04 worker near-expiry database"]
async fn s04_worker_cancels_insufficient_remaining_lifetime_before_smtp() {
    let mut receiver = Receiver::start().await;
    let fixture = Fixture::new(receiver.port, S04_WORKER_DATABASE_CASES[7]).await;
    let (insufficient, _, insufficient_token) =
        fixture.intent_with_operation(Uuid::from_u128(1)).await;
    let (sufficient, _, sufficient_token) = fixture.intent_with_operation(Uuid::from_u128(2)).await;
    sqlx::query(
        "UPDATE email_verification_tokens SET expires_at=clock_timestamp()+INTERVAL '149 seconds' \
         WHERE id=$1",
    )
    .bind(insufficient_token)
    .execute(&fixture.setup)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE email_verification_tokens SET expires_at=clock_timestamp()+INTERVAL '155 seconds' \
         WHERE id=$1",
    )
    .bind(sufficient_token)
    .execute(&fixture.setup)
    .await
    .unwrap();
    let lifetime_boundary: (bool, bool) = sqlx::query_as(
        "SELECT \
             (SELECT expires_at>clock_timestamp()+INTERVAL '150 seconds' \
              FROM email_verification_tokens WHERE id=$1), \
             (SELECT expires_at>clock_timestamp()+INTERVAL '150 seconds' \
              FROM email_verification_tokens WHERE id=$2)",
    )
    .bind(insufficient_token)
    .bind(sufficient_token)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert_eq!(lifetime_boundary, (false, true));

    process_one(&fixture.state).await.unwrap();
    assert_eq!(
        fixture.row(insufficient).await,
        ("cancelled".into(), 0, false, false)
    );
    assert!(!sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM email_verification_tokens WHERE id=$1)",
    )
    .bind(insufficient_token)
    .fetch_one(&fixture.setup)
    .await
    .unwrap());
    assert_eq!(receiver.observed_count, 0);
    assert!(receiver.received.try_recv().is_err());

    let state = fixture.state.clone();
    let dispatch = tokio::spawn(async move { process_one(&state).await });
    receiver.observed().await;
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    assert!(dispatch.await.unwrap().unwrap());
    assert_eq!(
        fixture.row(sufficient).await,
        ("submitted".into(), 1, true, true)
    );
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT used_at IS NULL AND expires_at>clock_timestamp() \
         FROM email_verification_tokens WHERE id=$1",
    )
    .bind(sufficient_token)
    .fetch_one(&fixture.setup)
    .await
    .unwrap());
    assert_eq!(receiver.observed_count, 1);
    assert!(receiver.received.try_recv().is_err());
    receiver.finish().await;
}
