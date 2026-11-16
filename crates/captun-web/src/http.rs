//! The web server: the app's pages, signing in, the commands and the event
//! stream, with the defences an admin page reachable over a network needs.
//!
//! - **Other websites:** every request that changes anything is a POST with
//!   a header no other site's page can send without asking first (and it is
//!   never allowed), and an `Origin` of this page when the browser gives one.
//!   The session cookie is `HttpOnly` and `SameSite=Strict`.
//! - **DNS rebinding:** the `Host` must be an address, "localhost", or a name
//!   given on the command line, never a name some other site points here.
//! - **Signing in:** see [`crate::auth`]. Until a password is set, only this
//!   computer itself may set one.
//! - **Size and time:** before signing in a body may hold a few KiB, after
//!   it 8 MiB, each read into the types it is for. Connections are capped in
//!   all and per address, and headers, bodies, answers and a visitor taking
//!   what is sent each have a time limit (the event stream excepted, which
//!   lasts as long as its page), so a visitor holding connections cannot
//!   keep the admin out.

use std::{
    collections::HashMap,
    convert::Infallible,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited, combinators::BoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::{Frame, Incoming},
    header::{self, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
    sync::{broadcast, mpsc},
};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::{
    api::{self, ApiError, Code},
    auth::{Auth, AuthError, MIN_PASSWORD, visitor},
    service::{Service, frame},
};

const COOKIE: &str = "captun_session";
/// A command's body, settings included.
const MAX_BODY: usize = 8 << 20;
/// A body before signing in, and the password forms': a password (at most
/// 1 KiB) and a little JSON around it.
const MAX_FORM_BODY: usize = 8 << 10;
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const TLS_TIMEOUT: Duration = Duration::from_secs(10);
/// What one page's event stream may have waiting to be sent. A page further
/// behind has its stream ended rather than kept in memory: its browser opens
/// a new one, and the page asks again for what it shows.
const STREAM_FRAMES: usize = 256;
const STREAM_BYTES: usize = 8 << 20;
/// The page may load only itself.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// How much a visitor may hold, and for how long.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Connections open at once, in all.
    pub(crate) connections: usize,
    /// Connections open at once from one visitor (an IPv6 one by its /64).
    pub(crate) per_address: usize,
    /// For a request's body to arrive.
    pub(crate) body: Duration,
    /// For any answer but the event stream's, which comes at once and then
    /// lasts as long as its page. Longer than the service's own limit on a
    /// command (30 s), so its words come first.
    pub(crate) answer: Duration,
    /// For a visitor to take what is sent to it.
    pub(crate) write: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 256,
            per_address: 16,
            body: Duration::from_secs(30),
            answer: Duration::from_secs(60),
            write: Duration::from_secs(30),
        }
    }
}

#[derive(Debug)]
pub(crate) struct State {
    pub(crate) auth: Arc<Auth>,
    pub(crate) service: Arc<Service>,
    pub(crate) assets: PathBuf,
    /// Names besides addresses and "localhost" this server answers to.
    pub(crate) hostnames: Vec<String>,
    /// Only devices on this computer's own networks are answered.
    pub(crate) local_only: bool,
    pub(crate) limits: Limits,
}

type Body = BoxBody<Bytes, Infallible>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Serves `listener` (over TLS with `tls`) until the program stops.
pub(crate) async fn serve(listener: TcpListener, tls: Option<TlsAcceptor>, state: Arc<State>) {
    let limits = state.limits;
    let slots = Arc::new(tokio::sync::Semaphore::new(limits.connections));
    let per_address = Arc::new(PerAddress::default());
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                warn!("cannot accept a connection: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        // Before anything is read from it, the handshake included.
        if state.local_only && !on_own_networks(peer.ip()) {
            debug!(%peer, "turned away: not on this computer's networks");
            continue;
        }
        let Some(place) = per_address.enter(peer.ip(), limits.per_address) else {
            debug!(%peer, "turned away: too many connections from this address");
            continue;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            debug!(%peer, "turned away: too many connections");
            continue;
        };
        let (state, tls) = (state.clone(), tls.clone());
        tokio::spawn(async move {
            let _held = (slot, place);
            let stream = Watched::new(stream, limits.write);
            let secure = tls.is_some();
            let service = service_fn(move |req| {
                let state = state.clone();
                async move { Ok::<_, Infallible>(answer(req, peer.ip(), secure, &state).await) }
            });
            let mut builder = http1::Builder::new();
            // Also how long a connection may wait idle for its next request.
            builder.timer(TokioTimer::new()).header_read_timeout(HEADER_TIMEOUT);
            let result = match tls {
                Some(acceptor) => match tokio::time::timeout(TLS_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(stream)) => builder.serve_connection(TokioIo::new(stream), service).await,
                    _ => return,
                },
                None => builder.serve_connection(TokioIo::new(stream), service).await,
            };
            if let Err(e) = result {
                debug!(%peer, "connection ended: {e}");
            }
        });
    }
}

/// Connections open from each visitor (see [`visitor`]).
#[derive(Debug, Default)]
struct PerAddress(Mutex<HashMap<IpAddr, usize>>);

impl PerAddress {
    /// A place for one more connection from `ip`, unless it has `limit` open.
    fn enter(self: &Arc<Self>, ip: IpAddr, limit: usize) -> Option<AddressPlace> {
        let who = visitor(ip);
        let mut open = lock(&self.0);
        let count = open.get(&who).copied().unwrap_or(0);
        if count >= limit {
            return None;
        }
        open.insert(who, count + 1);
        Some(AddressPlace { table: self.clone(), who })
    }

    #[cfg(test)]
    fn open(&self, ip: IpAddr) -> usize {
        lock(&self.0).get(&visitor(ip)).copied().unwrap_or(0)
    }
}

/// One connection's place in [`PerAddress`], given back when dropped.
struct AddressPlace {
    table: Arc<PerAddress>,
    who: IpAddr,
}

impl Drop for AddressPlace {
    fn drop(&mut self) {
        let mut open = lock(&self.table.0);
        if let Some(count) = open.get_mut(&self.who) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                open.remove(&self.who);
            }
        }
    }
}

/// A connection whose visitor must take what is sent: a write that cannot
/// go on for `limit` (a page that stopped reading, a frozen tab's event
/// stream) ends the connection instead of holding its place for ever.
struct Watched<S> {
    inner: S,
    limit: Duration,
    stalled: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> Watched<S> {
    fn new(inner: S, limit: Duration) -> Self {
        Self { inner, limit, stalled: None }
    }

    /// `done`, or an error once writing has waited `limit` without going on.
    fn watch<T>(&mut self, cx: &mut Context<'_>, done: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if done.is_ready() {
            self.stalled = None;
            return done;
        }
        let limit = self.limit;
        let stalled = self.stalled.get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        if stalled.as_mut().poll(cx).is_ready() {
            self.stalled = None;
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "the visitor stopped taking what was sent")));
        }
        Poll::Pending
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let done = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.watch(cx, done)
    }

    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let done = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.watch(cx, done)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let done = Pin::new(&mut this.inner).poll_flush(cx);
        this.watch(cx, done)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let done = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.watch(cx, done)
    }
}

/// Whether `peer` is an address only this computer's own networks reach:
/// this computer itself, private and link-local ranges, carrier NAT space.
/// One from the internet is not, whatever router or firewall let it through.
fn on_own_networks(peer: IpAddr) -> bool {
    captun_platform::reach::is_private(peer)
}

/// [`handle`]'s answer, within the time an answer may take. The event
/// stream's comes at once; what it sends afterwards has no such limit.
async fn answer(req: Request<Incoming>, peer: IpAddr, secure: bool, state: &State) -> Response<Body> {
    match tokio::time::timeout(state.limits.answer, handle(req, peer, secure, state)).await {
        Ok(response) => response,
        Err(_) => {
            let mut response = error(StatusCode::SERVICE_UNAVAILABLE, &ApiError::new(Code::Timeout, "Captun took too long to answer. Try again."));
            harden(response.headers_mut());
            response
        }
    }
}

async fn handle(req: Request<Incoming>, peer: IpAddr, secure: bool, state: &State) -> Response<Body> {
    let mut response = match req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).and_then(host_name) {
        Some(host) if host_allowed(&host, &state.hostnames) => {
            let path = req.uri().path().to_string();
            if let Some(rest) = path.strip_prefix("/api/") {
                let rest = rest.to_string();
                api_route(req, &rest, peer, secure, state).await
            } else if req.method() == Method::GET || req.method() == Method::HEAD {
                static_file(&state.assets, &path).await
            } else {
                text(StatusCode::METHOD_NOT_ALLOWED, "Not allowed.")
            }
        }
        _ => text(StatusCode::MISDIRECTED_REQUEST, "Captun does not answer to this address."),
    };
    harden(response.headers_mut());
    response
}

/// The host part of a `Host` header, lower case: "[::1]:7373" gives "::1".
fn host_name(value: &str) -> Option<String> {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() {
        return None;
    }
    if let Some(rest) = value.strip_prefix('[') {
        return rest.find(']').map(|end| rest[..end].to_string());
    }
    Some(match value.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host.to_string(),
        _ => value,
    })
}

/// Addresses and "localhost" always; other names only when given. A page of
/// another site whose name is pointed here (DNS rebinding) sends its own.
fn host_allowed(host: &str, hostnames: &[String]) -> bool {
    host == "localhost" || host.parse::<IpAddr>().is_ok() || hostnames.iter().any(|n| n == host)
}

/// Whether `origin` ("https://host:port") is this page, the `Host` asked for.
fn same_origin(origin: &HeaderValue, host: Option<&HeaderValue>) -> bool {
    let (Ok(origin), Some(Ok(host))) = (origin.to_str(), host.map(HeaderValue::to_str)) else { return false };
    let authority = origin.split_once("://").map_or("", |(_, rest)| rest);
    !authority.is_empty() && authority.eq_ignore_ascii_case(host.trim())
}

fn session_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE)
        .map(|(_, value)| value.to_string())
}

async fn api_route(req: Request<Incoming>, rest: &str, peer: IpAddr, secure: bool, state: &State) -> Response<Body> {
    let method = req.method().clone();
    if method == Method::POST {
        let from_page = req.headers().get("x-captun-request").is_some_and(|v| v.as_bytes() == b"1");
        let origin_ok = req.headers().get(header::ORIGIN).is_none_or(|o| same_origin(o, req.headers().get(header::HOST)));
        if !from_page || !origin_ok {
            return error(StatusCode::FORBIDDEN, &ApiError::new(Code::Unauthorized, "Refused: this did not come from Captun's own page."));
        }
    } else if method != Method::GET {
        return text(StatusCode::METHOD_NOT_ALLOWED, "Not allowed.");
    }
    let token = session_token(req.headers());
    let signed_in = token.as_deref().is_some_and(|t| state.auth.session(t));
    match (method, rest) {
        (Method::GET, "session") => json_ok(&json!({
            "signed_in": signed_in,
            "setup_needed": !state.auth.is_set(),
            "can_set_up": !state.auth.is_set() && peer.is_loopback(),
            "min_password": MIN_PASSWORD,
            "version": env!("CARGO_PKG_VERSION"),
        })),
        (Method::POST, "setup") => setup(req, peer, secure, state).await,
        (Method::POST, "login") => login(req, peer, secure, state).await,
        (Method::POST, "logout") => {
            if let Some(token) = &token {
                state.auth.end_session(token);
            }
            let mut response = json_ok(&json!({ "signed_in": false }));
            set_cookie(&mut response, "", secure, 0);
            response
        }
        _ if !signed_in => error(StatusCode::UNAUTHORIZED, &ApiError::new(Code::Unauthorized, "Sign in first.")),
        (Method::POST, "password") => change_password(req, peer, secure, state).await,
        (Method::GET, "events") => events(state, token.unwrap_or_default()),
        (Method::POST, call) if call.starts_with("call/") => {
            let command = &call["call/".len()..];
            match read_body(req.into_body(), MAX_BODY, state.limits.body).await {
                Ok(body) => match api::call(&state.service, command, &body).await {
                    Ok(answer) => json_text(answer),
                    Err(e) => error(status_for(e.code), &e),
                },
                Err(response) => *response,
            }
        }
        _ => error(StatusCode::NOT_FOUND, &ApiError::new(Code::NotFound, "There is no such request.")),
    }
}

fn status_for(code: Code) -> StatusCode {
    match code {
        Code::BadRequest | Code::InvalidConfig => StatusCode::BAD_REQUEST,
        Code::Unauthorized => StatusCode::FORBIDDEN,
        Code::NotFound => StatusCode::NOT_FOUND,
        Code::Unsupported => StatusCode::NOT_IMPLEMENTED,
        Code::NotConnected | Code::Transport => StatusCode::SERVICE_UNAVAILABLE,
        Code::Timeout => StatusCode::GATEWAY_TIMEOUT,
        Code::HotspotFailed | Code::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// A request's body: at most `limit` bytes, within the time a body may take.
/// One said up front to be larger is refused before anything is read.
async fn read_body<B>(body: B, limit: usize, within: Duration) -> Result<Bytes, Box<Response<Body>>>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let too_big = || Box::new(error(StatusCode::PAYLOAD_TOO_LARGE, &ApiError::new(Code::BadRequest, "That request is too large.")));
    let said = body.size_hint().lower();
    if u64::try_from(limit).is_ok_and(|limit| said > limit) {
        return Err(too_big());
    }
    match tokio::time::timeout(within, Limited::new(body, limit).collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(e)) if e.is::<LengthLimitError>() => Err(too_big()),
        Ok(Err(_)) => Err(Box::new(error(StatusCode::BAD_REQUEST, &ApiError::new(Code::BadRequest, "The request was cut short.")))),
        Err(_) => Err(Box::new(error(StatusCode::REQUEST_TIMEOUT, &ApiError::new(Code::Timeout, "The request took too long to arrive.")))),
    }
}

/// What the sign-in and first-password forms send. Only the password is
/// kept: anything else in the body is skipped, not stored.
#[derive(Default, Deserialize)]
struct PasswordForm {
    #[serde(default)]
    password: String,
}

/// What the change-password form sends.
#[derive(Default, Deserialize)]
struct NewPasswordForm {
    #[serde(default)]
    current: String,
    #[serde(default)]
    password: String,
}

/// A password form: a few KiB at most, read into its fields and let go of
/// before the password is checked.
async fn read_form<T: DeserializeOwned + Default>(req: Request<Incoming>, state: &State) -> Result<T, Box<Response<Body>>> {
    let bytes = read_body(req.into_body(), MAX_FORM_BODY, state.limits.body).await?;
    if bytes.trim_ascii().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(&bytes).map_err(|e| Box::new(error(StatusCode::BAD_REQUEST, &ApiError::new(Code::BadRequest, format!("Not valid JSON: {e}")))))
}

async fn setup(req: Request<Incoming>, peer: IpAddr, secure: bool, state: &State) -> Response<Body> {
    if state.auth.is_set() {
        return error(StatusCode::CONFLICT, &ApiError::new(Code::BadRequest, "The admin password is set already."));
    }
    if !peer.is_loopback() {
        return error(
            StatusCode::FORBIDDEN,
            &ApiError::new(
                Code::Unauthorized,
                "Set the admin password on the computer Captun runs on, or start the web version with CAPTUN_WEB_PASSWORD.",
            ),
        );
    }
    let form: PasswordForm = match read_form(req, state).await {
        Ok(form) => form,
        Err(response) => return *response,
    };
    match state.auth.set_initial(&form.password) {
        Ok(true) => signed_in(state, secure),
        Ok(false) => error(StatusCode::CONFLICT, &ApiError::new(Code::BadRequest, "The admin password is set already.")),
        Err(e) => auth_error(&e),
    }
}

async fn login(req: Request<Incoming>, peer: IpAddr, secure: bool, state: &State) -> Response<Body> {
    // An address that has to wait, or a flood, is turned away unread.
    if let Err(e) = state.auth.ready(peer) {
        return auth_error(&e);
    }
    let form: PasswordForm = match read_form(req, state).await {
        Ok(form) => form,
        Err(response) => return *response,
    };
    match state.auth.check(form.password, peer).await {
        Ok(true) => signed_in(state, secure),
        Ok(false) => error(StatusCode::UNAUTHORIZED, &ApiError::new(Code::Unauthorized, "That password is not right.")),
        Err(e) => auth_error(&e),
    }
}

async fn change_password(req: Request<Incoming>, peer: IpAddr, secure: bool, state: &State) -> Response<Body> {
    if let Err(e) = state.auth.ready(peer) {
        return auth_error(&e);
    }
    let form: NewPasswordForm = match read_form(req, state).await {
        Ok(form) => form,
        Err(response) => return *response,
    };
    match state.auth.check(form.current, peer).await {
        Ok(true) => match state.auth.set(&form.password) {
            // Every other session ends with the old password.
            Ok(()) => signed_in(state, secure),
            Err(e) => auth_error(&e),
        },
        Ok(false) => error(StatusCode::FORBIDDEN, &ApiError::new(Code::Unauthorized, "The current password is not right.")),
        Err(e) => auth_error(&e),
    }
}

fn auth_error(e: &AuthError) -> Response<Body> {
    let retry_after = |response: &mut Response<Body>, wait: Duration| {
        if let Ok(value) = HeaderValue::from_str(&wait.as_secs().max(1).to_string()) {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
    };
    match e {
        AuthError::Wait(wait) => {
            let mut response = error(StatusCode::TOO_MANY_REQUESTS, &ApiError::new(Code::Unauthorized, e.to_string()));
            retry_after(&mut response, *wait);
            response
        }
        AuthError::Busy => {
            let mut response = error(StatusCode::TOO_MANY_REQUESTS, &ApiError::new(Code::Unauthorized, e.to_string()));
            retry_after(&mut response, Duration::from_secs(1));
            response
        }
        AuthError::Rejected(_) => error(StatusCode::BAD_REQUEST, &ApiError::new(Code::BadRequest, e.to_string())),
        AuthError::Io(_) => error(StatusCode::INTERNAL_SERVER_ERROR, &ApiError::new(Code::Internal, e.to_string())),
    }
}

/// A new session, in a cookie the page's scripts cannot read.
fn signed_in(state: &State, secure: bool) -> Response<Body> {
    let Some(token) = state.auth.start_session() else {
        return error(StatusCode::INTERNAL_SERVER_ERROR, &ApiError::new(Code::Internal, "No session could be started."));
    };
    let mut response = json_ok(&json!({ "signed_in": true }));
    set_cookie(&mut response, &token, secure, 7 * 24 * 3600);
    response
}

fn set_cookie(response: &mut Response<Body>, token: &str, secure: bool, max_age: u64) {
    let secure = if secure { "; Secure" } else { "" };
    let cookie = format!("{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}");
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
}

/// How an event stream keeps going: a comment now and then so nothing on
/// the way closes it, and a look at its session on a timer of its own.
#[derive(Clone, Copy, Debug)]
struct Pace {
    keepalive: Duration,
    session: Duration,
}

const PACE: Pace = Pace { keepalive: Duration::from_secs(20), session: Duration::from_secs(5) };

/// The service's events as they come, and how the connection to it stands,
/// for as long as the page stays open, keeps up, and its session lasts.
fn events(state: &State, token: String) -> Response<Body> {
    let status = serde_json::to_string(&state.service.status()).unwrap_or_default();
    let auth = state.auth.clone();
    let body = event_stream(frame("connection", &status), state.service.subscribe(), move || auth.session(&token), PACE);
    let mut response = Response::new(body.boxed());
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// An event stream's body: `first`, then `events` as they come. It ends
/// when `signed_in` stops saying so, and when the page falls behind (the
/// shared events moved on without it, or its own queue is full): what it
/// missed is gone, so rather than go on without it, it ends, and the page,
/// opening a new one, asks again for what it shows.
fn event_stream(first: Bytes, mut events: broadcast::Receiver<Bytes>, signed_in: impl Fn() -> bool + Send + 'static, pace: Pace) -> ChannelBody {
    let (tx, rx) = mpsc::channel::<Bytes>(STREAM_FRAMES);
    let queued = Arc::new(AtomicUsize::new(0));
    let outbox = Outbox { tx, queued: queued.clone() };
    tokio::spawn(async move {
        if !outbox.offer(first) {
            return;
        }
        let mut keepalive = tokio::time::interval_at(tokio::time::Instant::now() + pace.keepalive, pace.keepalive);
        let mut session = tokio::time::interval_at(tokio::time::Instant::now() + pace.session, pace.session);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        session.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let next = tokio::select! {
                event = events.recv() => match event {
                    Ok(frame) => frame,
                    Err(broadcast::error::RecvError::Lagged(missed)) => {
                        debug!(missed, "an event stream fell behind: ended so its page asks again");
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                _ = keepalive.tick() => Bytes::from_static(b": keep-alive\n\n"),
                _ = session.tick() => {
                    // A session that ended (signed out, a new password) ends its stream.
                    if signed_in() {
                        continue;
                    }
                    break;
                }
                () = outbox.tx.closed() => break,
            };
            if !outbox.offer(next) {
                debug!("an event stream's page is not keeping up: ended so it asks again");
                break;
            }
        }
    });
    ChannelBody { frames: rx, queued }
}

/// One page's frames waiting to be sent, counted in bytes too.
struct Outbox {
    tx: mpsc::Sender<Bytes>,
    queued: Arc<AtomicUsize>,
}

impl Outbox {
    /// Queues `frame`, unless the page has gone or is too far behind. An
    /// empty queue takes any frame, however big.
    fn offer(&self, frame: Bytes) -> bool {
        let len = frame.len();
        let queued = self.queued.load(Ordering::Acquire);
        if queued > 0 && queued.saturating_add(len) > STREAM_BYTES {
            return false;
        }
        self.queued.fetch_add(len, Ordering::AcqRel);
        if self.tx.try_send(frame).is_err() {
            self.queued.fetch_sub(len, Ordering::AcqRel);
            return false;
        }
        true
    }
}

/// A body fed from a channel: an event stream.
struct ChannelBody {
    frames: mpsc::Receiver<Bytes>,
    /// Bytes queued and not yet taken (see [`Outbox`]).
    queued: Arc<AtomicUsize>,
}

impl std::fmt::Debug for ChannelBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelBody")
    }
}

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        this.frames.poll_recv(cx).map(|next| {
            next.map(|bytes| {
                this.queued.fetch_sub(bytes.len(), Ordering::AcqRel);
                Ok(Frame::data(bytes))
            })
        })
    }
}

/// A file of the built pages, or the app's page for any other path (its
/// pages have no addresses of their own). Nothing outside `root` is served.
async fn static_file(root: &Path, path: &str) -> Response<Body> {
    let relative = path.trim_start_matches('/');
    let mut file = root.to_path_buf();
    for part in relative.split('/').filter(|p| !p.is_empty()) {
        if part == "." || part == ".." || part.contains(['\\', '%', ':', '\0']) {
            return text(StatusCode::NOT_FOUND, "Not found.");
        }
        file.push(part);
    }
    let is_file = tokio::fs::metadata(&file).await.is_ok_and(|m| m.is_file());
    let file = if is_file {
        file
    } else if relative.is_empty() || Path::new(relative).extension().is_none() {
        root.join("index.html")
    } else {
        return text(StatusCode::NOT_FOUND, "Not found.");
    };
    let Ok(bytes) = tokio::fs::read(&file).await else {
        return text(StatusCode::NOT_FOUND, "The web version's pages are missing. Build them (npm run build) and pass --assets.");
    };
    let mut response = Response::new(Full::new(Bytes::from(bytes)).boxed());
    let headers = response.headers_mut();
    if let Ok(kind) = HeaderValue::from_str(content_type(&file)) {
        headers.insert(header::CONTENT_TYPE, kind);
    }
    // Built files carry a hash in their names; the page itself is always asked again.
    let cache = if relative.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    response
}

fn content_type(file: &Path) -> &'static str {
    match file.extension().and_then(|e| e.to_str()).unwrap_or_default() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "json" | "webmanifest" => "application/json",
        _ => "application/octet-stream",
    }
}

fn harden(headers: &mut HeaderMap) {
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
    headers.insert("permissions-policy", HeaderValue::from_static("camera=(), microphone=(), geolocation=()"));
}

fn json_ok(value: &Value) -> Response<Body> {
    json_text(value.to_string())
}

fn json_text(text: String) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from(text)).boxed());
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn error(status: StatusCode, e: &ApiError) -> Response<Body> {
    let mut response = json_ok(&serde_json::to_value(e).unwrap_or_default());
    *response.status_mut() = status;
    response
}

fn text(status: StatusCode, message: &'static str) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from_static(message.as_bytes())).boxed());
    *response.status_mut() = status;
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    response
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, net::SocketAddr, sync::atomic::AtomicBool};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn only_addresses_localhost_and_given_names_are_answered() {
        let names = vec!["captun.lan".to_string()];
        let allowed = |h: &str| host_name(h).is_some_and(|h| host_allowed(&h, &names));
        for good in ["127.0.0.1:7373", "localhost:7373", "[::1]:7373", "192.168.88.2:7373", "192.168.88.2", "CAPTUN.lan:7373"] {
            assert!(allowed(good), "{good}");
        }
        for bad in ["evil.example:7373", "evil.example", "localhost.evil.example", "", "captun.lan.evil.example"] {
            assert!(!allowed(bad), "{bad}");
        }
    }

    /// Started by the native app, the web version answers this computer's
    /// own networks only, whatever a router forwards to it.
    #[test]
    fn addresses_from_the_internet_are_not_on_this_computers_networks() {
        for near in ["127.0.0.1", "192.168.1.23", "10.73.0.14", "172.20.5.5", "100.64.0.9", "169.254.3.3", "::1", "fe80::1c2b", "fd12::5", "::ffff:192.168.137.20"] {
            assert!(on_own_networks(near.parse().unwrap()), "{near}");
        }
        for far in ["8.8.8.8", "203.0.113.9", "172.32.0.1", "2001:db8::1", "::ffff:1.1.1.1"] {
            assert!(!on_own_networks(far.parse().unwrap()), "{far}");
        }
    }

    #[test]
    fn only_this_page_may_send_changes() {
        let host = HeaderValue::from_static("192.168.88.2:7373");
        assert!(same_origin(&HeaderValue::from_static("https://192.168.88.2:7373"), Some(&host)));
        assert!(!same_origin(&HeaderValue::from_static("https://evil.example"), Some(&host)));
        assert!(!same_origin(&HeaderValue::from_static("null"), Some(&host)));
        assert!(!same_origin(&HeaderValue::from_static("https://192.168.88.2:7373"), None));
    }

    #[test]
    fn the_session_cookie_is_found_among_others() {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_static("theme=dark; captun_session=abc123; other=1"));
        assert_eq!(session_token(&headers).as_deref(), Some("abc123"));
        headers.insert(header::COOKIE, HeaderValue::from_static("captun_sessionx=nope"));
        assert_eq!(session_token(&headers), None);
    }

    #[tokio::test]
    async fn files_outside_the_pages_are_never_served() {
        let root = std::env::temp_dir().join(format!("captun-web-assets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("assets")).unwrap();
        std::fs::write(root.join("index.html"), "<!doctype html>app").unwrap();
        std::fs::write(root.join("assets/app-1234.js"), "js").unwrap();
        let body = |r: Response<Body>| async move { String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap() };
        assert_eq!(body(static_file(&root, "/").await).await, "<!doctype html>app");
        assert_eq!(body(static_file(&root, "/devices").await).await, "<!doctype html>app", "the app's own routes");
        assert_eq!(body(static_file(&root, "/assets/app-1234.js").await).await, "js");
        for bad in ["/../secret.txt", "/assets/../../x.js", "/%2e%2e/x", "/C:/Windows/win.ini", "/assets/missing.js"] {
            assert_eq!(static_file(&root, bad).await.status(), StatusCode::NOT_FOUND, "{bad}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    // ---- The server itself, on loopback ----

    const PASSWORD: &str = "correct horse battery";

    struct Running {
        addr: SocketAddr,
        state: Arc<State>,
        dir: PathBuf,
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// The web server on a loopback port of its own, with a password set and
    /// no service to talk to.
    async fn running(name: &str, limits: Limits) -> Running {
        let dir = std::env::temp_dir().join(format!("captun-web-http-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), "<!doctype html>app").unwrap();
        let auth = Arc::new(Auth::load(&dir).unwrap());
        auth.set(PASSWORD).unwrap();
        let service = Service::new(captun_ipc::Endpoint::new("not-used"), dir.join("no-key"));
        let state = Arc::new(State { auth, service, assets: dir.clone(), hostnames: Vec::new(), local_only: false, limits });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, None, state.clone()));
        Running { addr, state, dir }
    }

    /// Sends `request` as it is; the answer's status line, or `None` when the
    /// connection was closed without one.
    async fn ask(addr: SocketAddr, request: &str) -> Option<String> {
        let mut stream = tokio::net::TcpStream::connect(addr).await.ok()?;
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut answer)).await.ok()?.ok()?;
        String::from_utf8_lossy(&answer).lines().next().map(str::to_owned)
    }

    fn post(addr: SocketAddr, path: &str, length: usize, body: &str) -> String {
        format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nx-captun-request: 1\r\ncontent-type: application/json\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}"
        )
    }

    fn sign_in(addr: SocketAddr, password: &str) -> String {
        let body = json!({ "password": password }).to_string();
        post(addr, "/api/login", body.len(), &body)
    }

    #[tokio::test]
    async fn a_sign_in_larger_than_a_few_kib_is_refused_unread() {
        let server = running("big-sign-in", Limits::default()).await;
        // Said up front: refused before a byte of it is sent.
        for length in [MAX_FORM_BODY + 1, 8 << 20, usize::MAX / 2] {
            let answer = ask(server.addr, &post(server.addr, "/api/login", length, "")).await.unwrap();
            assert!(answer.starts_with("HTTP/1.1 413"), "{length}: {answer}");
        }
        assert!(ask(server.addr, &sign_in(server.addr, PASSWORD)).await.unwrap().starts_with("HTTP/1.1 200"), "nothing counted against it");
    }

    /// A body that is bigger than it said, or never ends, or never comes.
    struct Drip {
        chunks: VecDeque<Bytes>,
        then_hang: bool,
    }

    impl hyper::body::Body for Drip {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            let this = self.get_mut();
            match this.chunks.pop_front() {
                Some(chunk) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
                None if this.then_hang => Poll::Pending,
                None => Poll::Ready(None),
            }
        }
    }

    #[tokio::test]
    async fn a_body_is_read_up_to_its_limit_and_its_time() {
        let drip = |sizes: &[usize], then_hang| Drip { chunks: sizes.iter().map(|&n| Bytes::from(vec![b' '; n])).collect(), then_hang };
        let status = |r: Result<Bytes, Box<Response<Body>>>| r.map(|b| b.len()).map_err(|r| r.status());
        let quick = Duration::from_millis(100);
        assert_eq!(status(read_body(drip(&[3000, 3000], false), MAX_FORM_BODY, quick).await), Ok(6000));
        assert_eq!(status(read_body(drip(&[4096; 3], false), MAX_FORM_BODY, quick).await), Err(StatusCode::PAYLOAD_TOO_LARGE), "no length said");
        assert_eq!(status(read_body(drip(&[100], true), MAX_FORM_BODY, quick).await), Err(StatusCode::REQUEST_TIMEOUT), "never ends");
        assert_eq!(status(read_body(Full::new(Bytes::from(vec![b' '; 9000])), MAX_FORM_BODY, quick).await), Err(StatusCode::PAYLOAD_TOO_LARGE));
    }

    #[tokio::test]
    async fn a_body_that_never_comes_is_given_up_on() {
        let limits = Limits { body: Duration::from_millis(200), ..Limits::default() };
        let server = running("no-body", limits).await;
        let answer = ask(server.addr, &post(server.addr, "/api/login", 40, "")).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
    }

    #[tokio::test]
    async fn an_answer_that_takes_too_long_is_given_up_on() {
        let limits = Limits { answer: Duration::from_millis(200), ..Limits::default() };
        let server = running("slow-answer", limits).await;
        // Another sign-in is being checked, for longer than an answer may take.
        let turn = server.state.auth.hold_turn().await;
        let answer = ask(server.addr, &sign_in(server.addr, PASSWORD)).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
        // The sign-in given up on gave its place back, and counted nothing.
        assert!(server.state.auth.ready(IpAddr::from([127, 0, 0, 1])).is_ok());
        drop(turn);
        let session = format!("GET /api/session HTTP/1.1\r\nHost: {}\r\nconnection: close\r\n\r\n", server.addr);
        assert!(ask(server.addr, &session).await.unwrap().starts_with("HTTP/1.1 200"), "other answers are quick");
    }

    #[tokio::test]
    async fn one_address_cannot_hold_every_connection() {
        let limits = Limits { per_address: 2, ..Limits::default() };
        let server = running("per-address", limits).await;
        let session = format!("GET /api/session HTTP/1.1\r\nHost: {}\r\nconnection: close\r\n\r\n", server.addr);
        // Two connections that send nothing hold this address's places.
        let first = tokio::net::TcpStream::connect(server.addr).await.unwrap();
        let _second = tokio::net::TcpStream::connect(server.addr).await.unwrap();
        let mut held = false;
        for _ in 0..100 {
            if ask(server.addr, &session).await.is_none() {
                held = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(held, "a third is turned away");
        drop(first);
        let mut answered = None;
        for _ in 0..100 {
            answered = ask(server.addr, &session).await;
            if answered.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(answered.is_some_and(|a| a.starts_with("HTTP/1.1 200")), "a place is free again");
    }

    #[test]
    fn connections_are_counted_per_visitor() {
        let table = Arc::new(PerAddress::default());
        let one: IpAddr = "192.0.2.20".parse().unwrap();
        let same_64: IpAddr = "2001:db8:9:9::1".parse().unwrap();
        let places: Vec<_> = (0..3).map(|_| table.enter(one, 3).unwrap()).collect();
        assert!(table.enter(one, 3).is_none());
        assert!(table.enter("192.0.2.21".parse().unwrap(), 3).is_some(), "another address is not held");
        let v6 = [table.enter(same_64, 2).unwrap(), table.enter("2001:db8:9:9:ffff::2".parse().unwrap(), 2).unwrap()];
        assert!(table.enter("2001:db8:9:9:1234::3".parse().unwrap(), 2).is_none(), "an IPv6 /64 is one visitor");
        drop(places);
        drop(v6);
        assert_eq!((table.open(one), table.open(same_64)), (0, 0), "each place is given back");
        assert!(lock(&table.0).is_empty(), "and forgotten");
    }

    #[tokio::test]
    async fn a_visitor_that_stops_taking_what_is_sent_is_let_go() {
        let (near, mut far) = tokio::io::duplex(1024);
        let mut watched = Watched::new(near, Duration::from_millis(100));
        let sent = tokio::time::timeout(Duration::from_secs(5), watched.write_all(&[0u8; 64 << 10])).await.unwrap();
        assert_eq!(sent.unwrap_err().kind(), io::ErrorKind::TimedOut);
        // One that does take it is not let go, however slowly it reads.
        let mut watched = Watched::new(watched.inner, Duration::from_millis(300));
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let mut total = 0;
            loop {
                tokio::time::sleep(Duration::from_millis(5)).await;
                match far.read(&mut buf).await.unwrap() {
                    0 => return total,
                    n => total += n,
                }
            }
        });
        watched.write_all(&[0u8; 64 << 10]).await.unwrap();
        watched.shutdown().await.unwrap();
        assert!(reader.await.unwrap() >= 64 << 10);
    }

    // ---- Event streams ----

    const SLOW: Pace = Pace { keepalive: Duration::from_secs(3600), session: Duration::from_secs(3600) };

    async fn whole(body: ChannelBody) -> Bytes {
        tokio::time::timeout(Duration::from_secs(5), body.collect()).await.expect("the stream ended").unwrap().to_bytes()
    }

    #[tokio::test]
    async fn a_stream_that_falls_behind_is_ended() {
        let (events, rx) = broadcast::channel(4);
        let body = event_stream(frame("connection", "{}"), rx, || true, SLOW);
        // More than the shared queue holds, before the stream takes any.
        for n in 0..10 {
            events.send(frame("ipc", &n.to_string())).unwrap();
        }
        assert_eq!(whole(body).await, frame("connection", "{}"), "ended, not gone on with events missing");
        assert_eq!(events.receiver_count(), 0);
    }

    #[tokio::test]
    async fn a_stream_whose_page_does_not_keep_up_is_ended() {
        let (events, rx) = broadcast::channel(16);
        let body = event_stream(frame("connection", "{}"), rx, || true, SLOW);
        // Recorded-connection batches can be 1 MiB; the page takes none.
        let batch = Bytes::from(vec![b'x'; 1 << 20]);
        for _ in 0..(STREAM_BYTES >> 20) + 2 {
            if events.send(batch.clone()).is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(events.receiver_count(), 0, "the stream gave up");
        let sent = whole(body).await;
        assert!(sent.len() <= STREAM_BYTES + 64, "{} bytes held at most", sent.len());

        // A page that falls behind by many small frames, too.
        let (events, rx) = broadcast::channel(16);
        let body = event_stream(frame("connection", "{}"), rx, || true, SLOW);
        for n in 0..STREAM_FRAMES + 8 {
            if events.send(frame("ipc", &n.to_string())).is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(events.receiver_count(), 0);
        drop(body);
    }

    async fn next(body: &mut ChannelBody) -> Bytes {
        let frame = tokio::time::timeout(Duration::from_secs(5), body.frame()).await.expect("a frame came");
        frame.expect("the stream goes on").unwrap().into_data().unwrap()
    }

    #[tokio::test]
    async fn a_stream_that_keeps_up_gets_every_event() {
        let (events, rx) = broadcast::channel(4);
        let mut body = event_stream(frame("connection", "{}"), rx, || true, SLOW);
        assert_eq!(next(&mut body).await, frame("connection", "{}"));
        // Many more than the shared queue holds, taken as they come.
        for n in 0..50 {
            events.send(frame("ipc", &n.to_string())).unwrap();
            assert_eq!(next(&mut body).await, frame("ipc", &n.to_string()));
        }
        assert_eq!(events.receiver_count(), 1, "still open");
    }

    #[tokio::test]
    async fn a_stream_ends_soon_after_its_session_does() {
        let (events, rx) = broadcast::channel::<Bytes>(4);
        let signed_in = Arc::new(AtomicBool::new(true));
        let still = signed_in.clone();
        let pace = Pace { keepalive: Duration::from_secs(3600), session: Duration::from_millis(30) };
        let body = event_stream(frame("connection", "{}"), rx, move || still.load(Ordering::Relaxed), pace);
        signed_in.store(false, Ordering::Relaxed);
        // No event and no keep-alive needed for it to notice.
        assert_eq!(whole(body).await, frame("connection", "{}"));
        drop(events);
    }

    #[tokio::test]
    async fn a_stream_whose_page_went_ends_at_once() {
        let (events, rx) = broadcast::channel::<Bytes>(4);
        let body = event_stream(frame("connection", "{}"), rx, || true, SLOW);
        tokio::task::yield_now().await;
        assert_eq!(events.receiver_count(), 1);
        drop(body);
        for _ in 0..100 {
            if events.receiver_count() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the stream is still there");
    }
}
