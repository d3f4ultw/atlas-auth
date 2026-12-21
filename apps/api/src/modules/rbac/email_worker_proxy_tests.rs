//! Real PostgreSQL frame faults at the administrative submission marker boundary

use super::*;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

struct Fault {
    before_execution: bool,
    remaining_faults: AtomicUsize,
    targeted: AtomicUsize,
    completed: AtomicUsize,
    ready: AtomicUsize,
    errors: AtomicUsize,
}
struct Proxy {
    port: u16,
    fault: Arc<Fault>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}
impl Proxy {
    async fn start(
        options: &PgConnectOptions,
        before_execution: bool,
        fault_attempts: usize,
    ) -> Self {
        let host = parse_loopback_ip(options.get_host())
            .expect("isolated upstream must use literal loopback");
        let upstream = SocketAddr::new(host, options.get_port());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let fault = Arc::new(Fault {
            before_execution,
            remaining_faults: AtomicUsize::new(fault_attempts),
            targeted: AtomicUsize::new(0),
            completed: AtomicUsize::new(0),
            ready: AtomicUsize::new(0),
            errors: AtomicUsize::new(0),
        });
        let shared = fault.clone();
        let (stop, mut shutdown) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _=&mut shutdown=>break,
                    accepted=listener.accept()=>{let(client,_)=accepted.unwrap();let shared=shared.clone();connections.spawn(async move{let server=TcpStream::connect(upstream).await.unwrap();relay(client,server,shared).await;});},
                    _=connections.join_next(),if !connections.is_empty()=>{},
                }
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });
        Self {
            port,
            fault,
            stop: Some(stop),
            task,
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
                    .ssl_mode(PgSslMode::Disable)
                    .options([("statement_timeout", "5000"), ("lock_timeout", "2000")]),
            )
            .await
            .expect("private worker proxy runtime connection")
    }
    async fn finish(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = (&mut self.task).await;
    }
}

fn parse_loopback_ip(host: &str) -> Option<IpAddr> {
    let literal = host
        .strip_prefix('[')
        .and_then(|bracketed| bracketed.strip_suffix(']'))
        .unwrap_or(host);
    let address = literal.parse::<IpAddr>().ok()?;
    address.is_loopback().then_some(address)
}

#[test]
fn proxy_accepts_only_literal_loopback_hosts_including_bracketed_ipv6() {
    assert_eq!(
        parse_loopback_ip("127.0.0.1"),
        Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    );
    assert_eq!(
        parse_loopback_ip("::1"),
        Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
    );
    assert_eq!(
        parse_loopback_ip("[::1]"),
        Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
    );
    assert_eq!(parse_loopback_ip("203.0.113.12"), None);
    assert_eq!(parse_loopback_ip("localhost"), None);
    assert_eq!(parse_loopback_ip("[[::1]]"), None);
}
impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// Inspect bounded protocol frames without recording authentication or parameter bytes
async fn relay(client: TcpStream, server: TcpStream, fault: Arc<Fault>) {
    let (mut cr, mut cw) = client.into_split();
    let (mut sr, mut sw) = server.into_split();
    let targeted = Arc::new(AtomicBool::new(false));
    let frontend_target = targeted.clone();
    let frontend_fault = fault.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        let mut startup = true;
        let mut target_statement: Option<Vec<u8>> = None;
        let mut pending = Vec::new();
        let mut bytes = [0u8; 16384];
        loop {
            let n = cr.read(&mut bytes).await?;
            if n == 0 {
                break;
            }
            pending.extend_from_slice(&bytes[..n]);
            loop {
                if pending.len() < if startup { 4 } else { 5 } {
                    break;
                }
                let length = u32::from_be_bytes(if startup {
                    pending[..4].try_into().unwrap()
                } else {
                    pending[1..5].try_into().unwrap()
                }) as usize;
                assert!((4..=1024 * 1024).contains(&length));
                let frame = length + usize::from(!startup);
                if pending.len() < frame {
                    break;
                }
                let marker =
                    b"UPDATE administrative_email_intents SET state=$3,last_error_category=$4";
                if !startup && pending[0] == b'P' {
                    let body = &pending[5..frame];
                    let end = body
                        .iter()
                        .position(|byte| *byte == 0)
                        .expect("statement name terminator");
                    if body[end + 1..]
                        .windows(marker.len())
                        .any(|part| part == marker)
                    {
                        target_statement = Some(body[..end].to_vec());
                    }
                }
                if !startup && pending[0] == b'B' {
                    let body = &pending[5..frame];
                    let portal_end = body
                        .iter()
                        .position(|byte| *byte == 0)
                        .expect("portal name terminator");
                    let statement = &body[portal_end + 1..];
                    let statement_end = statement
                        .iter()
                        .position(|byte| *byte == 0)
                        .expect("bound statement name terminator");
                    if target_statement.as_deref() == Some(&statement[..statement_end])
                        && frontend_fault
                            .remaining_faults
                            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                                remaining.checked_sub(1)
                            })
                            .is_ok()
                    {
                        frontend_fault.targeted.fetch_add(1, Ordering::SeqCst);
                        if frontend_fault.before_execution {
                            return Ok::<(), std::io::Error>(());
                        }
                        frontend_target.store(true, Ordering::SeqCst);
                    }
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
        let mut withholding = false;
        let mut bytes = [0u8; 16384];
        loop {
            let n = sr.read(&mut bytes).await?;
            if n == 0 {
                break;
            }
            pending.extend_from_slice(&bytes[..n]);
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
                if targeted.load(Ordering::SeqCst) {
                    if pending[0] == b'C' {
                        if pending[5..frame] == *b"UPDATE 1\0" {
                            fault.completed.fetch_add(1, Ordering::SeqCst);
                        }
                        withholding = true;
                    }
                    if pending[0] == b'E' {
                        fault.errors.fetch_add(1, Ordering::SeqCst);
                        withholding = true;
                    }
                    if pending[0] == b'Z' && withholding {
                        fault.ready.fetch_add(1, Ordering::SeqCst);
                        return Ok::<(), std::io::Error>(());
                    }
                }
                if !withholding {
                    cw.write_all(&pending[..frame]).await?;
                }
                pending.drain(..frame);
            }
        }
        Ok::<(), std::io::Error>(())
    });
    let _ = tasks.join_next().await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL 19 and runtime identities"]
async fn s04_worker_database_acknowledgement_uncertainty_never_repeats_smtp() {
    let mut receiver = Receiver::start().await;
    let fixture = Fixture::new(receiver.port, super::S04_WORKER_DATABASE_CASES[4]).await;
    let options = fixture.runtime_options.clone();
    for (before_execution, fault_attempts) in [(false, 1), (true, 3)] {
        let accepted_messages_before = receiver.observed_count;
        let (operation, _, _) = fixture.intent().await;
        let proxy = Proxy::start(&options, before_execution, fault_attempts).await;
        let pool = proxy.pool(options.clone()).await;
        let mut state = fixture.state.clone();
        state.db = pool.clone();
        let processing = tokio::spawn(async move { process_one(&state).await });
        receiver.observed().await;
        receiver.reply.send(Some("250 accepted\r\n")).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(10), processing)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            proxy.fault.targeted.load(Ordering::SeqCst),
            fault_attempts,
            "the proxy faults each configured completion-write attempt"
        );
        eprintln!(
            "S04 marker wire outcome: before_execution={before_execution}, UPDATE1={}, ReadyForQuery={}, errors={}, state={}",
            proxy.fault.completed.load(Ordering::SeqCst),
            proxy.fault.ready.load(Ordering::SeqCst),
            proxy.fault.errors.load(Ordering::SeqCst),
            fixture.row(operation).await.0
        );
        if before_execution {
            assert_eq!(proxy.fault.completed.load(Ordering::SeqCst), 0);
            assert_eq!(proxy.fault.ready.load(Ordering::SeqCst), 0);
            assert!(result
                .expect("three bounded pre-execution failures leave the known outcome queued"));
            assert_eq!(
                fixture.row(operation).await,
                ("dispatching".into(), 1, false, false),
                "no completion update reached PostgreSQL after all bounded attempts failed"
            );
            fixture.advance_fixture_clock(operation, true).await;
            assert!(!process_one(&fixture.state).await.unwrap());
            assert_eq!(
                fixture.row(operation).await,
                ("dispatch_unknown".into(), 1, false, false),
                "lease recovery records uncertainty without replaying SMTP"
            );
        } else {
            assert_eq!(proxy.fault.completed.load(Ordering::SeqCst), 1);
            assert_eq!(proxy.fault.ready.load(Ordering::SeqCst), 1);
            assert!(result.expect("the executed update is reconciled through the same-claim probe"));
            assert_eq!(
                fixture.row(operation).await,
                ("submitted".into(), 1, true, true),
                "a response loss after UPDATE does not lose the accepted DATA outcome"
            );
        }
        assert_eq!(
            receiver.observed_count,
            accepted_messages_before + 1,
            "a database marker retry must not create a second SMTP submission"
        );
        assert!(!process_one(&fixture.state).await.unwrap());
        assert!(receiver.received.try_recv().is_err());
        pool.close().await;
        proxy.finish().await;
    }
    let completed_boundary_exchanges = receiver.observed_count;

    // DATA 250 remains locally recoverable when three immediate database updates fail
    let (accepted, _, _) = fixture.intent_with_operation(Uuid::from_u128(1)).await;
    let (queued_behind_acceptance, _, transient_token) =
        fixture.intent_with_operation(Uuid::from_u128(2)).await;
    let (unrelated, _, unrelated_token) = fixture.intent_with_operation(Uuid::from_u128(3)).await;
    fixture.install_submission_ack_failure(accepted).await;
    let state = fixture.state.clone();
    let processing = tokio::spawn(async move {
        let mut progress = WorkerProgress::default();
        let result = process_one_with_progress(&state, &mut progress).await;
        (result, progress)
    });
    receiver.observed().await;
    let first_claim: Option<Uuid> = sqlx::query_scalar(
        "SELECT claim_id FROM administrative_email_intents WHERE operation_id=$1",
    )
    .bind(accepted)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    let first_claim = first_claim.expect("SMTP dispatch must have a committed claim");
    receiver.reply.send(Some("250 accepted\r\n")).unwrap();
    let (first_result, mut progress) = tokio::time::timeout(Duration::from_secs(10), processing)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(progress.pending_completions.len(), 1);
    let retry_at = progress.pending_completions[0]
        .backoff
        .retry_at
        .expect("known DATA acceptance has a bounded same-claim retry deadline");
    let retry_was_already_due = retry_at <= std::time::Instant::now();
    assert!(first_result.expect("known DATA acceptance remains locally recoverable"));
    assert_eq!(
        fixture.row(accepted).await,
        ("dispatching".into(), 1, false, false)
    );
    let failed_updates: i64 =
        sqlx::query_scalar("SELECT last_value FROM s04_worker_submission_ack_attempts")
            .fetch_one(&fixture.setup)
            .await
            .unwrap();
    assert_eq!(
        failed_updates, 3,
        "three immediate database-only retries fail"
    );
    assert_eq!(progress.pending_completions.len(), 1);
    if retry_was_already_due {
        eprintln!(
            "S04 known DATA 250 retry deadline elapsed before the observer could inspect the queued intent; skip the pre-deadline check"
        );
    } else {
        assert_eq!(
            fixture.row(queued_behind_acceptance).await.0,
            "pending",
            "later eligible intent remains pending while the known result awaits its bounded retry"
        );
    }
    tokio::time::sleep_until(tokio::time::Instant::from_std(
        retry_at + Duration::from_millis(25),
    ))
    .await;
    assert!(process_one_with_progress(&fixture.state, &mut progress)
        .await
        .unwrap());
    assert!(progress.pending_completions.is_empty());
    assert_eq!(fixture.row(queued_behind_acceptance).await.0, "pending");
    assert_eq!(fixture.row(unrelated).await.0, "pending");
    let stored_claim: Option<Uuid> = sqlx::query_scalar(
        "SELECT claim_id FROM administrative_email_intents WHERE operation_id=$1",
    )
    .bind(accepted)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert_eq!(stored_claim, Some(first_claim));
    assert_eq!(
        fixture.row(accepted).await,
        ("submitted".into(), 1, true, true)
    );
    let attempted_updates: i64 =
        sqlx::query_scalar("SELECT last_value FROM s04_worker_submission_ack_attempts")
            .fetch_one(&fixture.setup)
            .await
            .unwrap();
    assert_eq!(
        attempted_updates, 4,
        "same claim retries only the DB update"
    );
    fixture.remove_submission_ack_failure().await;
    assert_eq!(receiver.observed_count, completed_boundary_exchanges + 1);
    assert!(receiver.received.try_recv().is_err());

    // A known DATA 451 survives database failures and lease recovery under its original claim
    fixture
        .install_transient_completion_failure(queued_behind_acceptance)
        .await;
    let state = fixture.state.clone();
    let processing = tokio::spawn(async move {
        let result = process_one_with_progress(&state, &mut progress).await;
        (result, progress)
    });
    receiver.observed().await;
    let transient_claim: Option<Uuid> = sqlx::query_scalar(
        "SELECT claim_id FROM administrative_email_intents WHERE operation_id=$1",
    )
    .bind(queued_behind_acceptance)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    let transient_claim = transient_claim.expect("transient DATA exchange must have a claim");
    receiver
        .reply
        .send(Some("451 temporary rejection\r\n"))
        .unwrap();
    let (transient_result, mut progress) =
        tokio::time::timeout(Duration::from_secs(10), processing)
            .await
            .unwrap()
            .unwrap();
    assert!(transient_result.expect("known DATA rejection remains locally recoverable"));
    assert_eq!(
        fixture.row(queued_behind_acceptance).await,
        ("dispatching".into(), 1, false, false)
    );
    let failed_transient_updates: i64 =
        sqlx::query_scalar("SELECT last_value FROM s04_worker_transient_completion_attempts")
            .fetch_one(&fixture.setup)
            .await
            .unwrap();
    assert_eq!(failed_transient_updates, 3);
    assert_eq!(progress.pending_completions.len(), 1);
    assert!(
        progress.pending_completions.len() < super::PENDING_COMPLETION_LIMIT,
        "one queued outcome leaves room for unrelated eligible work"
    );
    let queued_transient = progress
        .pending_completions
        .iter_mut()
        .find(|pending| {
            pending.operation_id == queued_behind_acceptance && pending.claim_id == transient_claim
        })
        .expect("DATA 451 completion remains queued under its original claim");
    assert_eq!(queued_transient.target.state, "retry_pending");
    assert_eq!(queued_transient.target.category, Some("smtp_transient"));
    queued_transient.backoff.retry_at = Some(std::time::Instant::now() + Duration::from_secs(30));
    assert_eq!(receiver.observed_count, completed_boundary_exchanges + 2);
    assert!(receiver.received.try_recv().is_err());

    // A queued outcome below capacity must not hold up an unrelated eligible intent
    let state = fixture.state.clone();
    let unrelated_processing = tokio::spawn(async move {
        let result = process_one_with_progress(&state, &mut progress).await;
        (result, progress)
    });
    receiver.observed().await;
    let unrelated_claim: Option<Uuid> = sqlx::query_scalar(
        "SELECT claim_id FROM administrative_email_intents WHERE operation_id=$1",
    )
    .bind(unrelated)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert!(unrelated_claim.is_some());
    receiver
        .reply
        .send(Some("250 unrelated accepted\r\n"))
        .unwrap();
    let (unrelated_result, mut progress) =
        tokio::time::timeout(Duration::from_secs(10), unrelated_processing)
            .await
            .unwrap()
            .unwrap();
    assert!(unrelated_result.expect("unrelated eligible SMTP work must make progress"));
    assert_eq!(
        fixture.row(unrelated).await,
        ("submitted".into(), 1, true, true),
        "unrelated DATA 250 must be submitted and finalized while op2 remains queued"
    );
    assert_eq!(progress.pending_completions.len(), 1);
    assert!(progress.pending_completions.len() < super::PENDING_COMPLETION_LIMIT);
    assert_eq!(
        fixture.row(queued_behind_acceptance).await,
        ("dispatching".into(), 1, false, false),
        "the unresolved transient result remains queued under its original claim"
    );
    let queued_transient = progress
        .pending_completions
        .iter()
        .find(|pending| pending.operation_id == queued_behind_acceptance)
        .expect("the transient completion remains queued while unrelated work progresses");
    assert_eq!(queued_transient.claim_id, transient_claim);
    assert!(queued_transient
        .backoff
        .retry_at
        .is_some_and(|retry_at| retry_at > std::time::Instant::now()));
    let unrelated_token_usable: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM email_verification_tokens \
         WHERE id=$1 AND used_at IS NULL AND expires_at > clock_timestamp())",
    )
    .bind(unrelated_token)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert!(
        unrelated_token_usable,
        "submitted verification code remains unused and unexpired for the recipient"
    );
    assert_eq!(receiver.observed_count, completed_boundary_exchanges + 3);
    assert!(receiver.received.try_recv().is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT last_value FROM s04_worker_transient_completion_attempts",
        )
        .fetch_one(&fixture.setup)
        .await
        .unwrap(),
        3,
        "only op2's three targeted completion writes were faulted"
    );
    fixture.remove_transient_completion_failure().await;

    fixture
        .advance_fixture_clock(queued_behind_acceptance, true)
        .await;
    super::recover_expired_claims(&fixture.state).await.unwrap();
    assert_eq!(
        sqlx::query_as::<_, (String, Option<String>, Option<Uuid>)>(
            "SELECT state,last_error_category,claim_id FROM administrative_email_intents \
             WHERE operation_id=$1",
        )
        .bind(queued_behind_acceptance)
        .fetch_one(&fixture.setup)
        .await
        .unwrap(),
        (
            "dispatch_unknown".into(),
            Some("lease_expired".into()),
            Some(transient_claim)
        ),
        "lease recovery must fence the same claim without discarding its process-local DATA result"
    );

    let queued_transient = progress
        .pending_completions
        .iter_mut()
        .find(|pending| pending.operation_id == queued_behind_acceptance)
        .expect("the lease-recovered transient outcome remains queued");
    assert_eq!(queued_transient.claim_id, transient_claim);
    queued_transient.backoff.retry_at = Some(std::time::Instant::now() - Duration::from_millis(1));
    assert!(process_one_with_progress(&fixture.state, &mut progress)
        .await
        .unwrap());
    assert!(progress.pending_completions.is_empty());
    let (state, attempts, claim, category, retry_is_scheduled): (
        String,
        i32,
        Option<Uuid>,
        Option<String>,
        bool,
    ) = sqlx::query_as(
        "SELECT state,attempt_count,claim_id,last_error_category, \
         next_attempt_at > clock_timestamp() \
         FROM administrative_email_intents WHERE operation_id=$1",
    )
    .bind(queued_behind_acceptance)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert_eq!(state, "retry_pending");
    assert_eq!(
        attempts, 1,
        "completion recovery must not consume another SMTP attempt"
    );
    assert_eq!(claim, Some(transient_claim));
    assert_eq!(category.as_deref(), Some("smtp_transient"));
    assert!(
        retry_is_scheduled,
        "retry must follow the bounded database backoff"
    );
    let token_usable: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM email_verification_tokens \
         WHERE id=$1 AND used_at IS NULL AND expires_at > clock_timestamp())",
    )
    .bind(transient_token)
    .fetch_one(&fixture.setup)
    .await
    .unwrap();
    assert!(
        token_usable,
        "transient DATA rejection must preserve the usable token"
    );
    assert!(!process_one_with_progress(&fixture.state, &mut progress)
        .await
        .unwrap());
    assert_eq!(receiver.observed_count, completed_boundary_exchanges + 3);
    assert!(receiver.received.try_recv().is_err());
    eprintln!(
        "S04 DB acknowledgement faults: 2 proxy boundary cases; DATA 250 recovered under its same claim after 3 DB update failures and finalized once; DATA 451 survived 3 DB update failures, allowed unrelated DATA 250 finalization, then became bounded retry_pending under its same claim after lease recovery; 5 SMTP DATA exchanges total"
    );
    receiver.finish().await;
}
