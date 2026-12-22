// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Connection limits and timeouts over plain sockets. `integration_tls.rs`
//! covers them over TLS.
//!
//! **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection,
//! SC-10 — Network Disconnect

use std::future::poll_fn;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, HttpBody};
use axum::extract::ConnectInfo;
use axum::routing::{get, post};
use pf_api_gateway::config::ConnectionConfig;
use pf_api_gateway::connections;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

/// Larger than what the sockets buffer.
const LARGE: usize = 64 * 1024 * 1024;

/// How long `/slow` takes.
const SLOW: Duration = Duration::from_secs(2);

/// Fails a test that hangs.
const PATIENCE: Duration = Duration::from_secs(15);

const LIMITS: ConnectionConfig = ConnectionConfig {
    header_read_timeout_secs: 60,
    idle_timeout_secs: 60,
    max_connections: 100,
    max_connections_per_client: 50,
};

struct Server {
    port: u16,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Server {
    async fn start(limits: ConnectionConfig) -> Self {
        Self::start_behind(limits, &[], Duration::ZERO).await
    }

    async fn start_behind(
        limits: ConnectionConfig,
        trusted_proxies: &[&str],
        shutdown_timeout: Duration,
    ) -> Self {
        // Reachable from two client addresses: 127.0.0.1 and ::1.
        let listener = TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let trusted_proxies = trusted_proxies.iter().map(|n| n.parse().unwrap()).collect();
        let app = Router::new()
            .route(
                "/",
                get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() }),
            )
            .route("/healthz", get(|| async { "ok" }))
            .route("/readyz", get(|| async { "ok" }))
            .route("/large", get(|| async { vec![0_u8; LARGE] }))
            .route("/echo", post(|body: String| async { body }))
            .route("/chunks", post(count_chunks))
            .route("/refuse", post(|| async { vec![0_u8; 1000] }))
            .route(
                "/slow",
                get(|| async {
                    sleep(SLOW).await;
                    "done"
                }),
            );
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let shutdown = async {
                // An error means that the test is over.
                let _ = stopped.await;
            };
            connections::serve(
                listener,
                app,
                &limits,
                trusted_proxies,
                shutdown,
                shutdown_timeout,
            )
            .await;
        });
        Self { port, stop, task }
    }

    async fn v4(&self) -> TcpStream {
        TcpStream::connect((Ipv4Addr::LOCALHOST, self.port))
            .await
            .unwrap()
    }

    async fn v6(&self) -> TcpStream {
        TcpStream::connect((Ipv6Addr::LOCALHOST, self.port))
            .await
            .unwrap()
    }
}

/// Answers with the number of pieces and bytes of the request body.
async fn count_chunks(mut body: Body) -> String {
    let (mut count, mut bytes) = (0, 0);
    while let Some(chunk) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        count += 1;
        bytes += chunk.unwrap().into_data().unwrap().len();
    }
    format!("{count} chunks, {bytes} bytes")
}

async fn send(stream: &mut TcpStream, path: &str) {
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
}

/// Reads what has arrived. Empty if the server closed the connection.
async fn receive(stream: &mut TcpStream) -> String {
    let mut buf = [0; 4096];
    let read = timeout(PATIENCE, stream.read(&mut buf)).await;
    let n = read.expect("no answer, and still open").unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// Requests `path`, and checks the status.
async fn expect(stream: &mut TcpStream, path: &str, status: u16) -> String {
    send(stream, path).await;
    let response = receive(stream).await;
    assert!(
        response.starts_with(&format!("HTTP/1.1 {status}")),
        "{path}: {response:?}"
    );
    response
}

/// Waits until the server closes the connection.
async fn closed(stream: &mut TcpStream) {
    assert_eq!(receive(stream).await, "");
}

/// **NIST 800-53 Rev 5:** SC-10 — Network Disconnect
/// Evidence: sending headers slowly does not keep a connection open.
#[tokio::test]
async fn nist_sc10_slow_headers_are_cut_off() {
    let server = Server::start(ConnectionConfig {
        header_read_timeout_secs: 1,
        ..LIMITS
    })
    .await;

    let mut silent = server.v4().await;
    let start = Instant::now();
    closed(&mut silent).await;
    assert!(start.elapsed() >= Duration::from_millis(900));

    // The same holds for a later request on the connection.
    let mut slow = server.v4().await;
    expect(&mut slow, "/", 200).await;
    let trickle = async {
        while slow.write_all(b"X").await.is_ok() {
            sleep(Duration::from_millis(200)).await;
        }
    };
    timeout(PATIENCE, trickle).await.expect("still open");
}

/// **NIST 800-53 Rev 5:** SC-10 — Network Disconnect
/// Evidence: an idle connection is closed, but later than the header timeout.
#[tokio::test]
async fn nist_sc10_idle_connections_are_closed() {
    let server = Server::start(ConnectionConfig {
        header_read_timeout_secs: 1,
        idle_timeout_secs: 3,
        ..LIMITS
    })
    .await;
    let mut stream = server.v4().await;
    let local = stream.local_addr().unwrap();
    let response = expect(&mut stream, "/", 200).await;
    assert!(
        response.contains(&format!("127.0.0.1]:{}", local.port())),
        "{response}"
    );

    sleep(Duration::from_millis(1500)).await;
    expect(&mut stream, "/", 200).await;
    let start = Instant::now();
    closed(&mut stream).await;
    assert!(start.elapsed() >= Duration::from_millis(2900));
}

/// **NIST 800-53 Rev 5:** SC-10 — Network Disconnect
/// Evidence: a client that stops reading or sending is cut off, while a slow
/// handler is not.
#[tokio::test]
async fn nist_sc10_stalled_clients_are_cut_off() {
    let server = Server::start(ConnectionConfig {
        idle_timeout_secs: 1,
        ..LIMITS
    })
    .await;

    let not_reading = async {
        let mut stream = server.v4().await;
        send(&mut stream, "/large").await;
        sleep(Duration::from_secs(4)).await;
        let mut received = Vec::new();
        let _ = timeout(PATIENCE, stream.read_to_end(&mut received))
            .await
            .expect("still open");
        assert!(received.starts_with(b"HTTP/1.1 200"));
        assert!(received.len() < LARGE);
    };
    let not_sending = async {
        let mut stream = server.v4().await;
        stream
            .write_all(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\n\r\nabc")
            .await
            .unwrap();
        let response = receive(&mut stream).await;
        assert!(response.starts_with("HTTP/1.1 4"), "{response:?}");
        closed(&mut stream).await;
    };
    let slow_handler = async {
        expect(&mut server.v4().await, "/slow", 200).await;
    };
    tokio::join!(not_reading, not_sending, slow_handler);
}

/// **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection
/// Evidence: a client at its limit is refused, and neither blocks others nor
/// the health probes, not even from its own address.
#[tokio::test]
async fn nist_sc5_connections_are_limited_per_client() {
    let server = Server::start(ConnectionConfig {
        max_connections_per_client: 2,
        ..LIMITS
    })
    .await;
    let mut held = [server.v4().await, server.v4().await];
    for stream in &mut held {
        expect(stream, "/", 200).await;
    }

    let mut refused = server.v4().await;
    let response = expect(&mut refused, "/", 503).await;
    assert!(response.contains("connection: close"), "{response}");
    closed(&mut refused).await;
    // The path must match exactly.
    expect(&mut server.v4().await, "/healthz/../", 503).await;

    for path in ["/healthz", "/readyz"] {
        let mut probe = server.v4().await;
        expect(&mut probe, path, 200).await;
        closed(&mut probe).await;
        expect(&mut server.v6().await, path, 200).await;
    }
    expect(&mut server.v6().await, "/", 200).await;

    // The connections for probes are limited too.
    let mut silent = Vec::new();
    for _ in 0..16 {
        silent.push(server.v4().await);
    }
    let start = Instant::now();
    closed(&mut server.v4().await).await;
    assert!(start.elapsed() < Duration::from_secs(3));
    closed(&mut silent[0]).await;

    drop(held);
    sleep(Duration::from_millis(200)).await;
    expect(&mut server.v4().await, "/", 200).await;
}

/// **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection
/// Evidence: the total holds for all clients together, trusted proxies
/// included, and leaves the health probes reachable.
#[tokio::test]
async fn nist_sc5_connections_are_limited_in_total() {
    let limits = ConnectionConfig {
        max_connections: 3,
        max_connections_per_client: 1,
        ..LIMITS
    };
    let server = Server::start_behind(limits, &["127.0.0.0/8"], Duration::ZERO).await;
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut stream = server.v4().await;
        expect(&mut stream, "/", 200).await;
        held.push(stream);
    }
    expect(&mut server.v4().await, "/", 503).await;
    expect(&mut server.v6().await, "/", 503).await;
    expect(&mut server.v4().await, "/healthz", 200).await;
    expect(&mut server.v6().await, "/readyz", 200).await;

    held.pop();
    sleep(Duration::from_millis(200)).await;
    expect(&mut server.v6().await, "/", 200).await;
}

/// **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection
/// Evidence: large headers are refused, and so is HTTP/2.
#[tokio::test]
async fn nist_sc5_only_small_http1_requests_are_read() {
    let server = Server::start(LIMITS).await;
    let mut stream = server.v4().await;
    let request = format!("GET / HTTP/1.1\r\nCookie: {}\r\n\r\n", "x".repeat(40_000));
    // The server can answer before it has read everything.
    let _ = stream.write_all(request.as_bytes()).await;
    let response = receive(&mut stream).await;
    assert!(
        response.is_empty() || response.starts_with("HTTP/1.1 431"),
        "{response:?}"
    );

    let mut stream = server.v4().await;
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .unwrap();
    let response = receive(&mut stream).await;
    assert!(
        response.is_empty() || response.starts_with("HTTP/1.1 4"),
        "{response:?}"
    );
}

/// Shutdown closes idle connections, lets requests finish, and gives up on
/// stalled ones after the timeout.
#[tokio::test]
async fn shutdown_waits_for_requests_but_not_forever() {
    let grace = SLOW + Duration::from_secs(2);
    let server = Server::start_behind(LIMITS, &[], grace).await;
    let mut idle = server.v4().await;
    expect(&mut idle, "/", 200).await;
    let mut busy = server.v4().await;
    send(&mut busy, "/slow").await;
    let mut stalled = server.v4().await;
    send(&mut stalled, "/large").await;
    sleep(Duration::from_millis(300)).await;

    let start = Instant::now();
    server.stop.send(()).unwrap();
    closed(&mut idle).await;
    assert!(start.elapsed() < Duration::from_secs(1));
    let response = receive(&mut busy).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");

    timeout(PATIENCE, server.task).await.unwrap().unwrap();
    assert!(start.elapsed() >= grace);
    let refused = TcpStream::connect((Ipv4Addr::LOCALHOST, server.port)).await;
    assert!(refused.is_err());
}

/// **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection
/// Evidence: a body sent byte by byte does not reach the handler as thousands of
/// pieces that each keep a buffer alive.
#[tokio::test]
async fn nist_sc5_tiny_body_segments_are_merged() {
    let server = Server::start(LIMITS).await;
    let mut stream = server.v4().await;
    stream.set_nodelay(true).unwrap();
    stream
        .write_all(b"POST /chunks HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2000\r\n\r\n")
        .await
        .unwrap();
    for _ in 0..2000 {
        stream.write_all(b"x").await.unwrap();
        tokio::task::yield_now().await;
    }
    let response = receive(&mut stream).await;
    assert!(response.ends_with("1 chunks, 2000 bytes"), "{response:?}");

    let head = "POST /chunks HTTP/1.1\r\nHost: localhost\r\nContent-Length: 500000\r\n\r\n";
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&vec![b'x'; 500_000]).await.unwrap();
    let response = receive(&mut stream).await;
    assert!(response.ends_with(" 500000 bytes"), "{response:?}");
}

/// **NIST 800-53 Rev 5:** SC-10 — Network Disconnect
/// Evidence: a byte now and then does not keep a transfer open.
#[tokio::test]
async fn nist_sc10_trickled_bodies_are_cut_off() {
    let server = Server::start(ConnectionConfig {
        idle_timeout_secs: 2,
        ..LIMITS
    })
    .await;
    let mut stream = server.v4().await;
    stream
        .write_all(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99\r\n\r\n")
        .await
        .unwrap();
    let start = Instant::now();
    let (mut reader, mut writer) = stream.split();
    let trickle = async {
        while writer.write_all(b"x").await.is_ok() {
            sleep(Duration::from_millis(300)).await;
        }
        std::future::pending::<()>().await;
    };
    let mut buf = [0; 64];
    let read = tokio::select! {
        read = timeout(PATIENCE, reader.read(&mut buf)) => read.expect("still open").unwrap(),
        () = trickle => unreachable!(),
    };
    assert!(buf[..read].starts_with(b"HTTP/1.1 4"));
    assert!(start.elapsed() < Duration::from_secs(5));
}

/// A request sent during a download does not cut the download off.
#[tokio::test]
async fn pipelined_requests_do_not_interrupt_a_response() {
    let server = Server::start(ConnectionConfig {
        header_read_timeout_secs: 1,
        ..LIMITS
    })
    .await;
    let mut stream = server.v4().await;
    send(&mut stream, "/large").await;
    let mut buf = vec![0; LARGE / 8];
    stream.read_exact(&mut buf).await.unwrap();
    send(&mut stream, "/").await;
    let mut received = buf.len();
    // Slower than the header timeout.
    for _ in 0..7 {
        sleep(Duration::from_millis(400)).await;
        stream.read_exact(&mut buf).await.expect("cut off");
        received += buf.len();
    }
    assert_eq!(received, LARGE);
    let rest = timeout(PATIENCE, async {
        let mut text = String::new();
        while !text.contains("127.0.0.1") {
            let part = receive(&mut stream).await;
            assert!(!part.is_empty(), "closed before the second response");
            text.push_str(&part);
        }
        text
    });
    assert!(rest.await.unwrap().contains("HTTP/1.1 200"));
}

/// **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection
/// Evidence: requests whose body is not read cannot be piled up on a connection
/// without taking the responses.
#[tokio::test]
async fn nist_sc5_unread_bodies_end_the_connection() {
    let server = Server::start(LIMITS).await;
    let request = |path: &str| {
        format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\n\
             Content-Length: 5\r\n\r\nabcde"
        )
    };

    // With and without a response body.
    for path in ["/refuse", "/healthz"] {
        let mut stream = server.v4().await;
        stream.write_all(request(path).as_bytes()).await.unwrap();
        let response = receive(&mut stream).await;
        assert!(response.contains("connection: close"), "{response:?}");

        let mut stream = server.v4().await;
        let batch = request(path).repeat(100);
        let flood = async { while stream.write_all(batch.as_bytes()).await.is_ok() {} };
        timeout(Duration::from_secs(5), flood)
            .await
            .expect("still accepted");
    }

    // A connection whose request bodies are read stays open.
    let mut stream = server.v4().await;
    for _ in 0..2 {
        let request = "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nabcde";
        stream.write_all(request.as_bytes()).await.unwrap();
        let response = receive(&mut stream).await;
        assert!(response.ends_with("abcde"), "{response:?}");
        assert!(!response.contains("connection: close"), "{response:?}");
    }
}
