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
    armed: AtomicBool,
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
    async fn start(options: &PgConnectOptions, before_execution: bool) -> Self {
        let host: IpAddr = options
            .get_host()
            .parse()
            .expect("isolated upstream must use literal loopback");
        assert!(host.is_loopback());
        let upstream = SocketAddr::new(host, options.get_port());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let fault = Arc::new(Fault {
            before_execution,
            armed: AtomicBool::new(true),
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
                            .armed
                            .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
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
    let fixture = Fixture::new(receiver.port).await;
    let options: PgConnectOptions = std::env::var("DATABASE_URL")
        .expect("private isolated runtime URL required")
        .parse()
        .expect("valid private runtime options");
    for before_execution in [false, true] {
        let (operation, _, _) = fixture.intent().await;
        let proxy = Proxy::start(&options, before_execution).await;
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
        assert_eq!(proxy.fault.targeted.load(Ordering::SeqCst), 1);
        eprintln!("S04 marker wire outcome: before_execution={before_execution}, UPDATE1={}, ReadyForQuery={}, errors={}, state={}",proxy.fault.completed.load(Ordering::SeqCst),proxy.fault.ready.load(Ordering::SeqCst),proxy.fault.errors.load(Ordering::SeqCst),fixture.row(operation).await.0);
        if before_execution {
            assert!(
                result.is_err(),
                "nonexecuted submission marker must remain unestablished"
            );
            assert_eq!(proxy.fault.completed.load(Ordering::SeqCst), 0);
            assert_eq!(proxy.fault.ready.load(Ordering::SeqCst), 0);
            assert_eq!(
                fixture.row(operation).await,
                ("dispatching".into(), 1, false, false)
            );
            fixture.advance_fixture_clock(operation, true).await;
            process_one(&fixture.state).await.unwrap();
            assert_eq!(
                fixture.row(operation).await,
                ("dispatch_unknown".into(), 1, false, false)
            );
        } else {
            result.unwrap();
            assert_eq!(proxy.fault.completed.load(Ordering::SeqCst), 1);
            assert_eq!(proxy.fault.ready.load(Ordering::SeqCst), 1);
            assert_eq!(
                fixture.row(operation).await,
                ("submitted".into(), 1, true, true)
            );
        }
        assert!(!process_one(&fixture.state).await.unwrap());
        assert!(receiver.received.try_recv().is_err());
        pool.close().await;
        proxy.finish().await;
    }
    assert_eq!(receiver.observed_count, 2);
    eprintln!("S04 DB wire faults: 2 targeted marker attempts; 1 committed UPDATE/ReadyForQuery acknowledgement withheld; 1 pre-execution disconnect; 2 SMTP DATA completions without resend");
    receiver.finish().await;
}
