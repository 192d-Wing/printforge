// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Serves HTTP/1.1 with limits on what a client can hold open.
//!
//! `axum::serve` has neither timeouts nor a connection limit, so this module
//! drives hyper itself. A connection is closed when
//!
//! - the headers of a request take too long to arrive,
//! - it stays idle between requests, or
//! - the client stops reading a response or sending a request body, or does so
//!   too slowly.
//!
//! Open connections are limited in total and per client address. Connections
//! above a limit may only ask for the health probes, on a few reserved
//! connections with a short time limit. So the kubelet still gets an answer when
//! a client that shares its address, for example behind a NAT, is at its limit.
//! A client that keeps filling the reserve from that address can still block it.
//!
//! **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection,
//! SC-10 — Network Disconnect

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::{Future, poll_fn};
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, Response, StatusCode, header};
use axum::response::IntoResponse;
use axum::serve::Listener;
use axum::{BoxError, Router};
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, Sleep, sleep_until};
use tower::Service;
use tracing::{debug, warn};

use crate::config::ConnectionConfig;

/// Largest request head in bytes. The read buffer can grow to about twice as
/// much. hyper's default of about 400 KiB would let few connections use up the
/// memory.
const MAX_HEAD_SIZE: usize = 32 * 1024;

/// Connections above the limits that may ask for the health probes.
const PROBE_CONNECTIONS: usize = 64;

/// How many of these one address can use, trusted proxies included.
const PROBE_CONNECTIONS_PER_PEER: usize = 16;

/// How long such a connection has to send the headers. Short, so that silent
/// connections do not block the reserve.
const PROBE_HEAD_TIMEOUT: Duration = Duration::from_secs(1);

/// How long such a connection can stay open.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The paths it can ask for.
const PROBE_PATHS: [&str; 2] = ["/healthz", "/readyz"];

/// Bytes per second below which a transfer is closed, after a start-up time as
/// long as the idle timeout. Otherwise a byte now and then would keep a
/// connection open.
const MIN_TRANSFER_RATE: u64 = 4 * 1024;

/// Request bodies are passed on in pieces of at least this size.
const BODY_CHUNK_SIZE: usize = 16 * 1024;

/// Open files needed for other things, such as database connections.
#[cfg(unix)]
const OTHER_FILES: usize = 256;

/// How often refused connections are summarized in the log.
const SUMMARY_INTERVAL: Duration = Duration::from_mins(1);

/// Counts what each client address holds, so that one client cannot use up
/// everything. IPv6 clients are counted per /64.
pub(crate) struct PeerLimit {
    max: usize,
    /// Exempt, because clients behind a proxy share its address.
    trusted_proxies: Vec<IpNet>,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

impl PeerLimit {
    pub(crate) fn new(max: usize, trusted_proxies: Vec<IpNet>) -> Arc<Self> {
        Arc::new(Self {
            max,
            trusted_proxies,
            counts: Mutex::default(),
        })
    }

    /// Counts one more for `peer` until the returned guard is dropped, or
    /// returns `None` if the peer is at the limit.
    pub(crate) fn enter(self: &Arc<Self>, peer: IpAddr) -> Option<PeerGuard> {
        let peer = peer.to_canonical();
        if self.trusted_proxies.iter().any(|net| net.contains(&peer)) {
            return Some(PeerGuard(None));
        }
        let key = match peer {
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.segments();
                Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0).into()
            }
            v4 @ IpAddr::V4(_) => v4,
        };
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(key).or_default();
        if *count >= self.max {
            return None;
        }
        *count += 1;
        Some(PeerGuard(Some((Arc::clone(self), key))))
    }
}

/// Holds a client's place in a [`PeerLimit`]. Empty for a trusted proxy.
pub(crate) struct PeerGuard(Option<(Arc<PeerLimit>, IpAddr)>);

impl Drop for PeerGuard {
    fn drop(&mut self) {
        let Some((limit, key)) = &self.0 else { return };
        let mut counts = limit.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(key) {
            *count -= 1;
            if *count == 0 {
                counts.remove(key);
            }
        }
    }
}

/// A limit in total and per client address.
struct Slots {
    total: Arc<Semaphore>,
    by_peer: Arc<PeerLimit>,
}

impl Slots {
    fn new(total: usize, per_peer: usize, trusted_proxies: Vec<IpNet>) -> Self {
        Self {
            total: Arc::new(Semaphore::new(total)),
            by_peer: PeerLimit::new(per_peer, trusted_proxies),
        }
    }

    fn enter(&self, peer: IpAddr) -> Option<(PeerGuard, OwnedSemaphorePermit)> {
        let guard = self.by_peer.enter(peer)?;
        let permit = Arc::clone(&self.total).try_acquire_owned().ok()?;
        Some((guard, permit))
    }
}

/// What a connection is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Waiting for the rest of a request's headers.
    Head,
    /// A handler is working on the request.
    Handling,
    /// Sending the response.
    Sending,
    /// hyper has the end of the response, but may not have sent it yet.
    Flushing,
    /// Between requests.
    Idle,
}

/// When a transfer that began at `began` is too slow or has stalled.
fn transfer_deadline(began: Instant, progress: Instant, bytes: u64, idle: Duration) -> Instant {
    let earned = Duration::from_secs(bytes / MIN_TRANSFER_RATE);
    (progress + idle).min(began + idle + earned)
}

#[derive(Debug, Clone, Copy)]
struct State {
    phase: Phase,
    /// When the phase began.
    began: Instant,
    /// When the client last took a part of the response.
    progress: Instant,
    /// How much of the response it took.
    sent: u64,
}

impl State {
    fn new(phase: Phase) -> Self {
        let now = Instant::now();
        Self {
            phase,
            began: now,
            progress: now,
            sent: 0,
        }
    }
}

/// Decides when a connection has been waiting for its client for too long.
///
/// hyper's own header timeout is not used: it also runs between requests, so
/// the idle timeout could not be longer than it.
struct Activity {
    head_timeout: Duration,
    idle_timeout: Duration,
    state: Mutex<State>,
    /// Since when a write has been waiting for the client. Kept apart from the
    /// phase, because a new request does not end the wait.
    blocked: Mutex<Option<Instant>>,
}

impl Activity {
    /// A new connection owes its first request within the header timeout.
    fn new(head_timeout: Duration, idle_timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            head_timeout,
            idle_timeout,
            state: Mutex::new(State::new(Phase::Head)),
            blocked: Mutex::default(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn begin(&self, phase: Phase) {
        *self.state() = State::new(phase);
    }

    /// The first bytes after an idle time start a request. Later ones do not
    /// extend the header timeout, so sending them slowly does not help.
    fn received(&self) {
        let mut state = self.state();
        if state.phase == Phase::Idle {
            *state = State::new(Phase::Head);
        }
    }

    /// Notes whether a write or flush has to wait for the client.
    fn blocked(&self, waiting: bool) {
        let mut blocked = self.blocked.lock().unwrap_or_else(PoisonError::into_inner);
        if !waiting {
            *blocked = None;
        } else if blocked.is_none() {
            *blocked = Some(Instant::now());
        }
    }

    fn sent(&self, bytes: usize) {
        let mut state = self.state();
        state.progress = Instant::now();
        state.sent += bytes as u64;
    }

    fn body_done(&self) {
        self.state().phase = Phase::Flushing;
    }

    fn flushed(&self) {
        let mut state = self.state();
        if state.phase == Phase::Flushing {
            *state = State::new(Phase::Idle);
        }
    }

    /// When to close the connection. A handler is only interrupted if the client
    /// does not take an earlier response.
    fn deadline(&self) -> Option<Instant> {
        let blocked = *self.blocked.lock().unwrap_or_else(PoisonError::into_inner);
        let blocked = blocked.map(|since| since + self.idle_timeout);
        let state = *self.state();
        let phase = match state.phase {
            Phase::Head => Some(state.began + self.head_timeout),
            Phase::Handling => None,
            Phase::Sending | Phase::Flushing => Some(transfer_deadline(
                state.began,
                state.progress,
                state.sent,
                self.idle_timeout,
            )),
            Phase::Idle => Some(state.began + self.idle_timeout),
        };
        blocked.into_iter().chain(phase).min()
    }
}

/// Reports a connection's reads and writes to its [`Activity`].
struct TrackedIo<I> {
    io: I,
    activity: Arc<Activity>,
}

impl<I: AsyncRead + Unpin> AsyncRead for TrackedIo<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            self.activity.received();
        }
        Poll::Ready(Ok(()))
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for TrackedIo<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write(cx, buf);
        self.activity.blocked(result.is_pending());
        let written = ready!(result)?;
        self.activity.sent(written);
        Poll::Ready(Ok(written))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.activity.blocked(result.is_pending());
        let written = ready!(result)?;
        self.activity.sent(written);
        Poll::Ready(Ok(written))
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.io).poll_flush(cx);
        self.activity.blocked(result.is_pending());
        ready!(result)?;
        self.activity.flushed();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// A response body. hyper drops it when it has taken all of it, or gave up.
struct TrackedBody {
    body: Body,
    activity: Arc<Activity>,
}

impl HttpBody for TrackedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for TrackedBody {
    fn drop(&mut self) {
        self.activity.body_done();
    }
}

/// A request body that fails if the client sends it too slowly.
///
/// hyper returns each network read as a slice of its larger buffer, and
/// handlers keep the slices until the body is complete. A body sent byte by byte
/// would so take thousands of times its size, which the body limit does not see.
/// This copies the data into full chunks. Trailers are dropped; nothing reads
/// them.
struct RequestBody<B: HttpBody> {
    body: B,
    ended: bool,
    /// Set when this is dropped after all of the body was read.
    complete: Arc<AtomicBool>,
    chunk: Vec<u8>,
    idle_timeout: Duration,
    /// When a handler first asked for the body, and when data last arrived.
    began: Option<(Instant, Instant)>,
    received: u64,
    timer: Pin<Box<Sleep>>,
}

impl<B: HttpBody> Drop for RequestBody<B> {
    fn drop(&mut self) {
        if self.ended || self.body.is_end_stream() {
            self.complete.store(true, Ordering::Relaxed);
        }
    }
}

impl<B: HttpBody> RequestBody<B> {
    fn new(body: B, idle_timeout: Duration, complete: Arc<AtomicBool>) -> Self {
        Self {
            body,
            ended: false,
            complete,
            chunk: Vec::new(),
            idle_timeout,
            began: None,
            received: 0,
            timer: Box::pin(sleep_until(Instant::now())),
        }
    }

    fn take_chunk(&mut self) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let mut chunk = std::mem::take(&mut self.chunk);
        chunk.shrink_to_fit();
        Poll::Ready(Some(Ok(Frame::data(chunk.into()))))
    }
}

impl<B> HttpBody for RequestBody<B>
where
    B: HttpBody<Data = Bytes, Error: Into<BoxError>> + Unpin,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let now = Instant::now();
        let (began, mut progress) = this.began.unwrap_or((now, now));
        this.began = Some((began, progress));
        while let Poll::Ready(frame) = Pin::new(&mut this.body).poll_frame(cx) {
            match frame {
                Some(Ok(frame)) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    progress = Instant::now();
                    this.began = Some((began, progress));
                    this.received += data.len() as u64;
                    this.chunk.extend_from_slice(&data);
                    if this.chunk.len() >= BODY_CHUNK_SIZE {
                        return this.take_chunk();
                    }
                }
                Some(Err(e)) => return Poll::Ready(Some(Err(e.into()))),
                None => {
                    this.ended = true;
                    if this.chunk.is_empty() {
                        return Poll::Ready(None);
                    }
                    return this.take_chunk();
                }
            }
        }
        let deadline = transfer_deadline(began, progress, this.received, this.idle_timeout);
        if this.timer.deadline() != deadline {
            this.timer.as_mut().reset(deadline);
        }
        ready!(this.timer.as_mut().poll(cx));
        let error = io::Error::new(io::ErrorKind::TimedOut, "the request body came too slowly");
        Poll::Ready(Some(Err(error.into())))
    }

    fn is_end_stream(&self) -> bool {
        self.chunk.is_empty() && self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let inner = self.body.size_hint();
        let held = self.chunk.len() as u64;
        let mut hint = SizeHint::new();
        if let Some(upper) = inner.upper() {
            hint.set_upper(upper + held);
        }
        hint.set_lower(inner.lower() + held);
        hint
    }
}

/// HTTP/1.1 only, as the TLS listener offers nothing else either.
fn http() -> http1::Builder {
    let mut builder = http1::Builder::new();
    builder
        .max_buf_size(MAX_HEAD_SIZE)
        // Without this, a head that is read at once may exceed the buffer size.
        .max_header_size(MAX_HEAD_SIZE)
        // `Activity` does this for clients.
        .header_read_timeout(None);
    builder
}

/// Passes a request to `app`, with the peer address for the rate limiter and
/// the audit trail.
async fn call(mut app: Router, peer: SocketAddr, mut request: Request<Body>) -> Response<Body> {
    request.extensions_mut().insert(ConnectInfo(peer));
    // A router is always ready, and never fails.
    let Ok(response) = app.call(request).await;
    response
}

/// Serves requests until either side closes the connection, a timeout passes,
/// or `draining` changes and the current request is done.
async fn serve_client<I>(
    io: I,
    peer: SocketAddr,
    app: Router,
    head_timeout: Duration,
    idle_timeout: Duration,
    mut draining: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin,
{
    let activity = Activity::new(head_timeout, idle_timeout);
    let service = service_fn(|request: Request<Incoming>| {
        activity.begin(Phase::Handling);
        let complete = Arc::new(AtomicBool::new(false));
        let request = request
            .map(|body| Body::new(RequestBody::new(body, idle_timeout, Arc::clone(&complete))));
        let response = call(app.clone(), peer, request);
        let activity = Arc::clone(&activity);
        async move {
            let mut response = response.await;
            // hyper would skip the rest of the body and take the next request
            // before the client has read this response. Responses could then
            // pile up, and each request would restart the timeouts.
            if !complete.load(Ordering::Relaxed) {
                response
                    .headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
            activity.begin(Phase::Sending);
            Ok::<_, Infallible>(response.map(|body| TrackedBody { body, activity }))
        }
    });
    let io = TokioIo::new(TrackedIo {
        io,
        activity: Arc::clone(&activity),
    });
    let mut connection = pin!(http().serve_connection(io, service));
    let mut timer = pin!(sleep_until(Instant::now()));

    let mut closing = false;
    loop {
        let finished = poll_fn(|cx| {
            if let Poll::Ready(result) = connection.as_mut().poll(cx) {
                if let Err(e) = result {
                    debug!(%peer, error = %e, "connection failed");
                }
                return Poll::Ready(());
            }
            // The phase changes only while the connection is polled.
            let Some(deadline) = activity.deadline() else {
                return Poll::Pending;
            };
            if timer.deadline() != deadline {
                timer.as_mut().reset(deadline);
            }
            ready!(timer.as_mut().poll(cx));
            debug!(%peer, "connection closed: the client took too long");
            Poll::Ready(())
        });
        tokio::select! {
            () = finished => return,
            _ = draining.changed(), if !closing => {
                closing = true;
                connection.as_mut().graceful_shutdown();
            }
        }
    }
}

/// Answers one request for a health probe, and refuses any other.
async fn serve_probe<I>(io: I, peer: SocketAddr, app: Router)
where
    I: AsyncRead + AsyncWrite + Unpin,
{
    let service = service_fn(|request: Request<Incoming>| {
        let app = app.clone();
        async move {
            let response = if PROBE_PATHS.contains(&request.uri().path()) {
                call(app, peer, request.map(Body::new)).await
            } else {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, "1")],
                    "too many connections",
                )
                    .into_response()
            };
            Ok::<_, Infallible>(response)
        }
    });
    let connection = http()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(PROBE_HEAD_TIMEOUT)
        .serve_connection(TokioIo::new(io), service);
    let _ = tokio::time::timeout(PROBE_TIMEOUT, connection).await;
}

/// Serves `app` on `listener` until `shutdown` completes. Requests in flight
/// then get `shutdown_timeout` to finish, so that a stalled client cannot block
/// shutdown.
///
/// Addresses in `trusted_proxies` are exempt from the limit per client, but not
/// from the total.
///
/// **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection
pub async fn serve<L>(
    mut listener: L,
    app: Router,
    limits: &ConnectionConfig,
    trusted_proxies: Vec<IpNet>,
    shutdown: impl Future<Output = ()>,
    shutdown_timeout: Duration,
) where
    L: Listener<Addr = SocketAddr>,
{
    let head_timeout = Duration::from_secs(limits.header_read_timeout_secs.into());
    let idle_timeout = Duration::from_secs(limits.idle_timeout_secs.into());
    let probes = Slots::new(PROBE_CONNECTIONS, PROBE_CONNECTIONS_PER_PEER, Vec::new());
    let clients = Slots::new(
        limits.max_connections.into(),
        limits.max_connections_per_client.into(),
        trusted_proxies,
    );

    let (drain, draining) = watch::channel(false);
    let mut connections = JoinSet::new();
    let mut refused: u64 = 0;
    let mut summary = tokio::time::interval(SUMMARY_INTERVAL);
    let mut shutdown = pin!(shutdown);
    loop {
        let (io, peer) = tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => accepted,
            Some(_) = connections.join_next() => continue,
            _ = summary.tick() => {
                // One line per interval: a line per connection would let
                // clients flood the log.
                if refused > 0 {
                    warn!(count = refused, "SC-5: connections above the limits");
                    refused = 0;
                }
                continue;
            }
        };
        let app = app.clone();
        if let Some(slot) = clients.enter(peer.ip()) {
            let draining = draining.clone();
            connections.spawn(async move {
                serve_client(io, peer, app, head_timeout, idle_timeout, draining).await;
                drop(slot);
            });
            continue;
        }
        refused += 1;
        if let Some(slot) = probes.enter(peer.ip()) {
            connections.spawn(async move {
                serve_probe(io, peer, app).await;
                drop(slot);
            });
        }
    }

    drop(listener);
    let _ = drain.send(true);
    let finish = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(shutdown_timeout, finish)
        .await
        .is_err()
    {
        warn!("closing connections that did not finish in time");
        connections.shutdown().await;
    }
}

/// Raises the limit on open files as far as allowed, and warns if it is too low
/// for the connection limits. Container runtimes often start with only 1024.
#[cfg(unix)]
pub(crate) fn raise_open_file_limit(limits: &ConnectionConfig) {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    let limit = getrlimit(Resource::Nofile);
    if limit.current != limit.maximum {
        let raised = Rlimit {
            current: limit.maximum,
            maximum: limit.maximum,
        };
        if let Err(e) = setrlimit(Resource::Nofile, raised) {
            warn!(error = %e, "SC-5: cannot raise the limit on open files");
        }
    }
    let needed = usize::from(limits.max_connections)
        + PROBE_CONNECTIONS
        + crate::tls::MAX_PENDING_HANDSHAKES
        + OTHER_FILES;
    if let Some(available) = getrlimit(Resource::Nofile).current
        && available < needed as u64
    {
        warn!(
            available,
            needed, "SC-5: too few open files are allowed for the connection limits"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_sc5_clients_are_counted_per_address() {
        // NIST 800-53 Rev 5: SC-5 — Denial-of-Service Protection
        let limit = PeerLimit::new(2, vec!["10.0.0.0/8".parse().unwrap()]);
        let enter = |s: &str| limit.enter(s.parse().unwrap());
        let guards = [enter("2001:db8::1"), enter("2001:db8::2")];
        assert!(guards.iter().all(Option::is_some));
        assert!(enter("2001:db8::ffff").is_none());
        assert!(enter("2001:db8:0:1::1").is_some());

        let _v4 = [enter("192.0.2.1"), enter("::ffff:192.0.2.1")];
        assert!(enter("192.0.2.1").is_none());

        let proxied: Vec<_> = (0..9).map(|_| enter("::ffff:10.0.0.1")).collect();
        assert!(proxied.iter().all(Option::is_some));

        drop(guards);
        assert!(enter("2001:db8::ffff").is_some());
        assert_eq!(limit.counts.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_full_total_does_not_leak_the_place_of_the_client() {
        let slots = Slots::new(1, 5, Vec::new());
        let peer = "192.0.2.1".parse().unwrap();
        let held = slots.enter(peer).unwrap();
        assert!(slots.enter(peer).is_none());
        drop(held);
        assert!(slots.by_peer.counts.lock().unwrap().is_empty());
        assert!(slots.enter(peer).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn nist_sc10_slow_bytes_do_not_extend_the_header_timeout() {
        // NIST 800-53 Rev 5: SC-10 — Network Disconnect
        let head = Duration::from_secs(10);
        let idle = Duration::from_secs(75);
        let step = Duration::from_secs(4);
        let start = Instant::now();
        let activity = Activity::new(head, idle);
        tokio::time::advance(step).await;
        activity.received();
        assert_eq!(activity.deadline(), Some(start + head));

        activity.begin(Phase::Handling);
        assert_eq!(activity.deadline(), None);

        // Progress on the response counts; more input does not.
        activity.begin(Phase::Sending);
        let sending = Instant::now();
        tokio::time::advance(step).await;
        activity.received();
        assert_eq!(activity.deadline(), Some(sending + idle));
        activity.sent(1024 * 1024);
        assert_eq!(activity.deadline(), Some(sending + step + idle));

        // Input during the last part of a response does not start a request.
        activity.body_done();
        activity.received();
        assert_eq!(activity.deadline(), Some(sending + step + idle));

        activity.flushed();
        tokio::time::advance(step).await;
        activity.received();
        assert_eq!(activity.deadline(), Some(Instant::now() + head));
    }

    #[tokio::test(start_paused = true)]
    async fn nist_sc10_a_byte_now_and_then_is_too_slow() {
        // NIST 800-53 Rev 5: SC-10 — Network Disconnect
        let idle = Duration::from_secs(75);
        let start = Instant::now();
        let activity = Activity::new(idle, idle);
        activity.begin(Phase::Sending);
        tokio::time::advance(Duration::from_secs(70)).await;
        activity.sent(1);
        assert_eq!(activity.deadline(), Some(start + idle));
        activity.sent(usize::try_from(MIN_TRANSFER_RATE).unwrap() * 20);
        assert_eq!(
            activity.deadline(),
            Some(start + idle + Duration::from_secs(20))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn nist_sc10_new_requests_do_not_excuse_a_blocked_write() {
        // NIST 800-53 Rev 5: SC-10 — Network Disconnect
        let idle = Duration::from_secs(75);
        let start = Instant::now();
        let activity = Activity::new(idle, idle);
        activity.begin(Phase::Sending);
        activity.blocked(true);
        tokio::time::advance(Duration::from_secs(70)).await;
        activity.begin(Phase::Handling);
        activity.blocked(true);
        assert_eq!(activity.deadline(), Some(start + idle));
        activity.blocked(false);
        assert_eq!(activity.deadline(), None);
    }
}
