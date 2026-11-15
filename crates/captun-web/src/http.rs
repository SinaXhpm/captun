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
//! - **Size:** bodies are capped, headers must arrive within a time limit,
//!   and connections are capped.

use std::{
    convert::Infallible,
    net::IpAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::{Frame, Incoming},
    header::{self, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{Map, Value, json};
use tokio::{
    net::TcpListener,
    sync::{broadcast, mpsc},
};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::{
    api::{self, ApiError, Code},
    auth::{Auth, AuthError, MIN_PASSWORD},
    service::{Service, frame},
};

const COOKIE: &str = "captun_session";
const MAX_BODY: usize = 8 << 20;
const MAX_CONNECTIONS: usize = 256;
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const TLS_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVE: Duration = Duration::from_secs(20);
/// The page may load only itself.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

#[derive(Debug)]
pub(crate) struct State {
    pub(crate) auth: Arc<Auth>,
    pub(crate) service: Arc<Service>,
    pub(crate) assets: PathBuf,
    /// Names besides addresses and "localhost" this server answers to.
    pub(crate) hostnames: Vec<String>,
    /// Only devices on this computer's own networks are answered.
    pub(crate) local_only: bool,
}

type Body = BoxBody<Bytes, Infallible>;

/// Serves `listener` (over TLS with `tls`) until the program stops.
pub(crate) async fn serve(listener: TcpListener, tls: Option<TlsAcceptor>, state: Arc<State>) {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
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
        let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
        let (state, tls) = (state.clone(), tls.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let secure = tls.is_some();
            let service = service_fn(move |req| {
                let state = state.clone();
                async move { Ok::<_, Infallible>(handle(req, peer.ip(), secure, &state).await) }
            });
            let mut builder = http1::Builder::new();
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

/// Whether `peer` is an address only this computer's own networks reach:
/// this computer itself, private and link-local ranges, carrier NAT space.
/// One from the internet is not, whatever router or firewall let it through.
fn on_own_networks(peer: IpAddr) -> bool {
    captun_platform::reach::is_private(peer)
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
            match read_json(req).await {
                Ok(args) => match api::call(&state.service, command, &args).await {
                    Ok(value) => json_ok(&value),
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

async fn read_json(req: Request<Incoming>) -> Result<Map<String, Value>, Box<Response<Body>>> {
    let too_big = || Box::new(error(StatusCode::PAYLOAD_TOO_LARGE, &ApiError::new(Code::BadRequest, "That request is too large.")));
    let bytes = match Limited::new(req.into_body(), MAX_BODY).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => return Err(too_big()),
    };
    if bytes.is_empty() {
        return Ok(Map::new());
    }
    serde_json::from_slice(&bytes).map_err(|e| Box::new(error(StatusCode::BAD_REQUEST, &ApiError::new(Code::BadRequest, format!("Not valid JSON: {e}")))))
}

fn password_field(body: &Map<String, Value>, name: &str) -> String {
    body.get(name).and_then(Value::as_str).unwrap_or_default().to_string()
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
    let body = match read_json(req).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    match state.auth.set_initial(&password_field(&body, "password")) {
        Ok(true) => signed_in(state, secure),
        Ok(false) => error(StatusCode::CONFLICT, &ApiError::new(Code::BadRequest, "The admin password is set already.")),
        Err(e) => auth_error(&e),
    }
}

async fn login(req: Request<Incoming>, peer: IpAddr, secure: bool, state: &State) -> Response<Body> {
    let body = match read_json(req).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    match state.auth.check(password_field(&body, "password"), peer).await {
        Ok(true) => signed_in(state, secure),
        Ok(false) => error(StatusCode::UNAUTHORIZED, &ApiError::new(Code::Unauthorized, "That password is not right.")),
        Err(e) => auth_error(&e),
    }
}

async fn change_password(req: Request<Incoming>, peer: IpAddr, secure: bool, state: &State) -> Response<Body> {
    let body = match read_json(req).await {
        Ok(body) => body,
        Err(response) => return *response,
    };
    match state.auth.check(password_field(&body, "current"), peer).await {
        Ok(true) => match state.auth.set(&password_field(&body, "password")) {
            // Every other session ends with the old password.
            Ok(()) => signed_in(state, secure),
            Err(e) => auth_error(&e),
        },
        Ok(false) => error(StatusCode::FORBIDDEN, &ApiError::new(Code::Unauthorized, "The current password is not right.")),
        Err(e) => auth_error(&e),
    }
}

fn auth_error(e: &AuthError) -> Response<Body> {
    match e {
        AuthError::Wait(wait) => {
            let mut response = error(StatusCode::TOO_MANY_REQUESTS, &ApiError::new(Code::Unauthorized, e.to_string()));
            if let Ok(value) = HeaderValue::from_str(&wait.as_secs().max(1).to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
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

/// The service's events as they come, and how the connection to it stands,
/// for as long as the page stays open and its session lasts.
fn events(state: &State, token: String) -> Response<Body> {
    let (tx, rx) = mpsc::channel::<Bytes>(64);
    let mut events = state.service.subscribe();
    let status = serde_json::to_string(&state.service.status()).unwrap_or_default();
    let auth = state.auth.clone();
    tokio::spawn(async move {
        if tx.send(Bytes::copy_from_slice(frame("connection", &status).as_bytes())).await.is_err() {
            return;
        }
        let mut keepalive = tokio::time::interval(KEEPALIVE);
        keepalive.tick().await;
        loop {
            let next = tokio::select! {
                event = events.recv() => match event {
                    Ok(frame) => Bytes::copy_from_slice(frame.as_bytes()),
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                _ = keepalive.tick() => {
                    // A session that ended (signed out, a new password) ends its stream.
                    if !auth.session(&token) {
                        break;
                    }
                    Bytes::from_static(b": keep-alive\n\n")
                }
            };
            if tx.send(next).await.is_err() {
                break;
            }
        }
    });
    let mut response = Response::new(ChannelBody(rx).boxed());
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// A body fed from a channel: an event stream.
struct ChannelBody(mpsc::Receiver<Bytes>);

impl std::fmt::Debug for ChannelBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelBody")
    }
}

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|next| next.map(|bytes| Ok(Frame::data(bytes))))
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
    let mut response = Response::new(Full::new(Bytes::from(value.to_string())).boxed());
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
}
