//! A proxy inbound: a SOCKS5 and HTTP proxy server on a port, which
//! terminates incoming proxy connections and feeds each one into the same
//! policy-and-relay path the packet engine uses.
//!
//! This is how traffic that is *not* captured at the IP layer still flows
//! through per-client egress, limits and accounting. It has two uses:
//!
//! - **Reverse tethering:** a phone's system HTTP proxy, reached over its
//!   USB link, with every flow attributed to the phone's stand-in address
//!   ([`InboundClient::One`]).
//! - **A proxy server for a network:** other devices point their proxy
//!   setting at this computer, and each flow is attributed to the address it
//!   came from ([`InboundClient::Peer`]), so every device is decided on its
//!   own, as devices on the hotspot are.
//!
//! It takes SOCKS5 CONNECT (RFC 1928) and HTTP: CONNECT tunnels, which carry
//! HTTPS, and plain requests (`GET http://…`), each forwarded as one
//! connection that closes with its answer. SOCKS5's UDP is not carried. A
//! name and password can be asked for (RFC 1929 for SOCKS5, `Basic` for
//! HTTP); both travel in the clear, as those protocols have it, so they keep
//! the neighbours out rather than keep a secret on a network others watch.
//!
//! A client is told its connection is made before the flow is decided: the
//! rules may go by the name the client says next (TLS's SNI), which it only
//! says once it believes it is connected. A flow the rules then refuse is
//! closed.

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use captun_core::TargetAddr;
use captun_outbound::PrefixedStream;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tracing::{debug, info, warn};

use crate::{
    control::{FlowControl, FlowWatch},
    dispatch::Dispatcher,
    engine::EngineHandle,
    flow::serve_tcp,
    limits::{Full, TurnAways},
    meter::TrafficMeter,
};

/// The longest request head read before it must have ended: room for the
/// cookies of a plain request.
const MAX_HTTP_HEAD: usize = 64 * 1024;
/// Wrong names or passwords from one address before it has to wait.
const FREE_TRIES: u32 = 5;
/// How long it then waits.
const LOCKED_FOR: Duration = Duration::from_secs(60);
/// The most addresses whose wrong tries are remembered.
const MAX_REMEMBERED: usize = 4096;
/// How long finding where a connection goes may take (a name's lookup).
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(20);
/// How long what a refused HTTP client still sends is waited out, so that
/// the refusal reaches it.
const LINGER: Duration = Duration::from_millis(500);
/// The pause after a connection could not be taken.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);
/// How long a connection may be quiet before the system asks whether the
/// client is still there, and how often it asks again; Linux and macOS give
/// up after [`KEEPALIVE_PROBES`] unanswered, Windows after ten. A client that
/// went away while both sides were quiet then gives its place back.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(not(windows))]
const KEEPALIVE_PROBES: u32 = 3;

/// Which proxy handshakes the inbound accepts. Both are on by default; the
/// first byte of a connection tells them apart (`0x05` is SOCKS5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboundProtocols {
    pub socks5: bool,
    /// HTTP: CONNECT tunnels and plain requests.
    pub http: bool,
}

impl Default for InboundProtocols {
    fn default() -> Self {
        Self { socks5: true, http: true }
    }
}

/// Whose flows an inbound's connections are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundClient {
    /// One device's, whatever address they arrive from: its stand-in
    /// address, so the dispatcher applies that device's policy. Reverse
    /// tethering names the phone this way.
    One(IpAddr),
    /// The device at the address each connection comes from.
    Peer,
}

/// The name and password a proxy client has to give.
#[derive(Clone)]
pub struct InboundLogin {
    username: String,
    password: String,
    /// What an HTTP client sends for them: both, in base64.
    basic: String,
}

impl InboundLogin {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        let (username, password) = (username.into(), password.into());
        let basic = STANDARD.encode(format!("{username}:{password}"));
        Self { username, password, basic }
    }
}

impl std::fmt::Debug for InboundLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the password, nor what holds it.
        f.debug_struct("InboundLogin").field("username", &self.username).finish_non_exhaustive()
    }
}

/// Says whether a connection from an address is answered at all.
pub type Accepts = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// Where a connection goes, being found (see [`Resolve`]).
pub type Resolving = Pin<Box<dyn Future<Output = io::Result<TargetAddr>> + Send>>;

/// Turns what a client asked for into where its flow goes, before the flow
/// is decided. Given the address the flow is attributed to and what was
/// asked: a name can be looked up the way the device itself would look it
/// up, so that the flow is then decided by the address it leads to, as a
/// flow the device opens itself is. An error refuses the connection:
/// `PermissionDenied` is told to the client as not allowed, any other as a
/// destination that cannot be reached.
pub type Resolve = Arc<dyn Fn(IpAddr, TargetAddr) -> Resolving + Send + Sync>;

/// How an inbound listener attributes and accepts its flows.
#[derive(Clone)]
pub struct InboundConfig {
    pub client: InboundClient,
    pub protocols: InboundProtocols,
    /// The name and password to ask for; `None` asks for none.
    pub login: Option<InboundLogin>,
    /// Which addresses are answered; the rest are closed before anything is
    /// read from them. `None` answers every one.
    pub accepts: Option<Accepts>,
    /// See [`Resolve`]. `None` leaves a name to the outbound, which looks
    /// it up wherever the flow comes out.
    pub resolve: Option<Resolve>,
    /// The most connections served at once; more are closed as they come.
    /// Each holds two sockets, so twice this many open files.
    pub max_connections: usize,
    /// The most of them from one address.
    pub max_per_address: usize,
    /// Of them, the most at once that have not said yet where they go, and
    /// the most of those from one address, so clients that connect and say
    /// nothing cannot hold every place.
    pub max_handshakes: usize,
    pub max_handshakes_per_address: usize,
    /// How long a connection gets to say where it wants to go.
    pub handshake_timeout: Duration,
}

impl std::fmt::Debug for InboundConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundConfig")
            .field("client", &self.client)
            .field("protocols", &self.protocols)
            .field("login", &self.login)
            .field("accepts", &self.accepts.is_some())
            .field("resolve", &self.resolve.is_some())
            .field("max_connections", &self.max_connections)
            .field("max_per_address", &self.max_per_address)
            .field("max_handshakes", &self.max_handshakes)
            .field("max_handshakes_per_address", &self.max_handshakes_per_address)
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

impl InboundConfig {
    /// An inbound whose every flow is the device's at `client_ip` (its
    /// stand-in address), with no name or password asked.
    pub fn new(client_ip: IpAddr) -> Self {
        Self::of(InboundClient::One(client_ip), (1024, 1024), (256, 256))
    }

    /// An inbound for a network: each flow is the device's at the address
    /// it came from, and no one address can take every connection. Its
    /// 4096 connections hold 8192 open files at most, which the service's
    /// raised limit leaves room for beside the engine's.
    pub fn for_network() -> Self {
        Self::of(InboundClient::Peer, (4096, 512), (256, 32))
    }

    /// Connections in all and per address, and of them, handshakes.
    fn of(client: InboundClient, connections: (usize, usize), handshakes: (usize, usize)) -> Self {
        Self {
            client,
            protocols: InboundProtocols::default(),
            login: None,
            accepts: None,
            resolve: None,
            max_connections: connections.0,
            max_per_address: connections.1,
            max_handshakes: handshakes.0,
            max_handshakes_per_address: handshakes.1,
            // A proxy client says where it goes as soon as it connects.
            handshake_timeout: Duration::from_secs(10),
        }
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// How many connections are open, from each address and in all; or of
/// them, how many are still in their handshake.
#[derive(Debug, Default)]
struct Open(Mutex<OpenBooks>);

#[derive(Debug, Default)]
struct OpenBooks {
    by_address: HashMap<IpAddr, usize>,
    all: usize,
}

/// One connection's place, given back when dropped.
struct Place {
    open: Arc<Open>,
    from: IpAddr,
}

/// Which limit left no place for a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoPlace {
    All,
    Address,
}

impl Open {
    /// A place for one more connection from `from`, unless that address has
    /// `per_address` already, or all of them `all`.
    fn take(self: &Arc<Self>, from: IpAddr, per_address: usize, all: usize) -> Result<Place, NoPlace> {
        let mut books = locked(&self.0);
        if books.all >= all {
            return Err(NoPlace::All);
        }
        let count = books.by_address.get(&from).copied().unwrap_or(0);
        if count >= per_address {
            return Err(NoPlace::Address);
        }
        books.by_address.insert(from, count + 1);
        books.all += 1;
        Ok(Place { open: self.clone(), from })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut books = locked(&self.open.0);
        books.all = books.all.saturating_sub(1);
        match books.by_address.get_mut(&self.from) {
            Some(count) if *count > 1 => *count -= 1,
            _ => drop(books.by_address.remove(&self.from)),
        }
    }
}

/// Asks the system to check on a connection that stays quiet (see
/// [`KEEPALIVE_IDLE`]).
fn keep_alive(stream: &TcpStream) -> io::Result<()> {
    let keepalive = socket2::TcpKeepalive::new().with_time(KEEPALIVE_IDLE).with_interval(KEEPALIVE_INTERVAL);
    #[cfg(not(windows))]
    let keepalive = keepalive.with_retries(KEEPALIVE_PROBES);
    socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)
}

/// Wrong names and passwords, by where they came from: after
/// [`FREE_TRIES`] with less than [`LOCKED_FOR`] between them, an address is
/// not answered for that long.
#[derive(Debug, Default)]
struct WrongTries(Mutex<HashMap<IpAddr, (u32, Instant)>>);

impl WrongTries {
    /// What tries are counted under: the address, or for IPv6 its network,
    /// in which one device can take any number of addresses.
    fn key(from: IpAddr) -> IpAddr {
        match from {
            IpAddr::V4(_) => from,
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
        }
    }

    /// Whether `from` has to wait before it is answered again.
    fn locked(&self, from: IpAddr, now: Instant) -> bool {
        let mut all = locked(&self.0);
        if let Some((count, until)) = all.get(&Self::key(from)) {
            return *count >= FREE_TRIES && now < *until;
        }
        // With as many remembered as there is room for, one more could not
        // be counted: it waits until some are forgotten.
        if all.len() >= MAX_REMEMBERED {
            all.retain(|_, (_, until)| now < *until);
        }
        all.len() >= MAX_REMEMBERED
    }

    /// Counts a wrong name or password from `from`.
    fn count(&self, from: IpAddr, now: Instant) {
        let mut all = locked(&self.0);
        let key = Self::key(from);
        if !all.contains_key(&key) && all.len() >= MAX_REMEMBERED {
            return;
        }
        let (count, until) = all.entry(key).or_insert((0, now));
        // Those of long ago are forgotten.
        if now >= *until {
            *count = 0;
        }
        *count += 1;
        *until = now + LOCKED_FOR;
    }
}

/// Serves proxy connections from `listener` until the returned handle is
/// dropped, which also ends the connections open then. Each connection is
/// classified by `dispatcher` and relayed through the chosen egress, with
/// traffic recorded in `meter`, exactly as for packet flows.
pub fn serve_inbound(
    listener: TcpListener,
    config: InboundConfig,
    dispatcher: Arc<dyn Dispatcher>,
    meter: Arc<TrafficMeter>,
    control: FlowControl,
) -> EngineHandle {
    let turned_away = Arc::new(TurnAways::default());
    EngineHandle::spawn(accept_loop(listener, config, dispatcher, meter, control, turned_away.clone()), turned_away)
}

async fn accept_loop(
    listener: TcpListener,
    config: InboundConfig,
    dispatcher: Arc<dyn Dispatcher>,
    meter: Arc<TrafficMeter>,
    control: FlowControl,
    turned_away: Arc<TurnAways>,
) {
    info!(client = ?config.client, login = config.login.is_some(), "proxy inbound started");
    let config = Arc::new(config);
    let (open, handshakes) = (Arc::new(Open::default()), Arc::new(Open::default()));
    let wrong = Arc::new(WrongTries::default());
    // Dropped with this task, which ends every connection with it.
    let mut connections = JoinSet::new();
    let mut failing = false;
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            // Those that ended are cleared away as they do.
            Some(_) = connections.join_next() => continue,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            // A connection that went away before it was taken, or the system
            // short of something for a moment: the next may be fine. Said
            // once, however long it lasts.
            Err(e) => {
                if !std::mem::replace(&mut failing, true) {
                    warn!("proxy inbound: a connection could not be taken: {e}");
                }
                tokio::time::sleep(ACCEPT_PAUSE).await;
                continue;
            }
        };
        failing = false;
        let from = peer.ip().to_canonical();
        // Before anything is read from it.
        if config.accepts.as_ref().is_some_and(|accepts| !accepts(from)) {
            debug!(%peer, "proxy inbound: turned away, not an address it answers");
            continue;
        }
        // Turned away for want of room: closed unread, counted, and said
        // in the log once a minute at most.
        let place = match open.take(from, config.max_per_address, config.max_connections) {
            Ok(place) => place,
            Err(NoPlace::All) => {
                turned_away.note(Full::Proxy, &config.max_connections);
                continue;
            }
            Err(NoPlace::Address) => {
                turned_away.note(Full::ProxyAddress, &from);
                continue;
            }
        };
        let unfinished = match handshakes.take(from, config.max_handshakes_per_address, config.max_handshakes) {
            Ok(place) => place,
            Err(NoPlace::All) => {
                turned_away.note(Full::ProxyHandshakes, &config.max_handshakes);
                continue;
            }
            Err(NoPlace::Address) => {
                turned_away.note(Full::ProxyAddressHandshakes, &from);
                continue;
            }
        };
        // What it relays is mostly small and waited for.
        let _ = stream.set_nodelay(true);
        if let Err(e) = keep_alive(&stream) {
            debug!(%peer, "proxy inbound: the system does not check on quiet connections: {e}");
        }
        let (config, dispatcher, meter, wrong) = (config.clone(), dispatcher.clone(), meter.clone(), wrong.clone());
        // Taken as the connection is accepted, as the packet engine does for
        // its flows: resets and rechecks from now on reach it.
        let watch = control.watch();
        connections.spawn(async move {
            let _place = place;
            if let Err(e) = handle_conn(stream, from, &config, dispatcher, meter, watch, &wrong, unfinished).await {
                debug!(%peer, "proxy inbound connection ended: {e}");
            }
        });
    }
}

/// Serves one accepted connection; `unfinished` is its place among those
/// that have not said yet where they go.
#[allow(clippy::too_many_arguments)]
async fn handle_conn(
    mut stream: TcpStream,
    from: IpAddr,
    config: &InboundConfig,
    dispatcher: Arc<dyn Dispatcher>,
    meter: Arc<TrafficMeter>,
    mut watch: FlowWatch,
    wrong: &WrongTries,
    unfinished: Place,
) -> io::Result<()> {
    let asking = tokio::time::timeout(config.handshake_timeout, handshake(&mut stream, from, config, wrong));
    let asked = watch.until_reset(asking).await?.map_err(|_| timed_out("no proxy request in time"))??;
    drop(unfinished);
    let Some(Request { destination, replay, reply }) = asked else {
        return Ok(());
    };
    let client_ip = match config.client {
        InboundClient::One(ip) => ip,
        InboundClient::Peer => from,
    };
    let destination = match &config.resolve {
        Some(resolve) => {
            let resolving = tokio::time::timeout(RESOLVE_TIMEOUT, resolve(client_ip, destination));
            let resolved = watch.until_reset(resolving).await?.unwrap_or_else(|_| Err(timed_out("no destination found in time")));
            match resolved {
                Ok(destination) => destination,
                Err(e) => {
                    reply.refuse(&mut stream, e.kind() == io::ErrorKind::PermissionDenied).await?;
                    return Err(e);
                }
            }
        }
        None => destination,
    };
    reply.accept(&mut stream).await?;
    // What was read past the proxy's own request goes on to the destination
    // first: a plain request as the website is to get it, or what a client
    // sent on the heels of its CONNECT.
    serve_tcp(PrefixedStream::new(replay, stream), client_ip, destination, dispatcher, meter, watch).await
}

fn timed_out(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, what)
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// A flow a connection asked for.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    destination: TargetAddr,
    /// What to send to the destination first.
    replay: Vec<u8>,
    /// How the client is told what became of it.
    reply: Reply,
}

/// What a connection's proxy request came to.
#[derive(Debug, PartialEq, Eq)]
enum Asked {
    Go(Request),
    /// A wrong name or password; it was told so.
    WrongLogin,
    /// Answered (or not worth an answer) without a flow to relay.
    Nothing,
}

/// How a client is told whether its connection is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    Socks5,
    HttpConnect,
    /// A plain HTTP request: the website's answer is the answer.
    HttpRequest,
}

impl Reply {
    async fn accept<S>(self, stream: &mut S) -> io::Result<()>
    where
        S: AsyncWriteExt + Unpin,
    {
        match self {
            Self::Socks5 => reply_socks5(stream, 0x00).await,
            Self::HttpConnect => stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await,
            Self::HttpRequest => Ok(()),
        }
    }

    /// `not_allowed`: refused by the rules, rather than not found.
    async fn refuse<S>(self, stream: &mut S, not_allowed: bool) -> io::Result<()>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin,
    {
        match (self, not_allowed) {
            // "Connection not allowed by ruleset", "host unreachable".
            (Self::Socks5, true) => reply_socks5(stream, 0x02).await,
            (Self::Socks5, false) => reply_socks5(stream, 0x04).await,
            (_, true) => refuse_http(stream, "403 Forbidden", "", "Captun does not let this device open that.\n").await,
            (_, false) => refuse_http(stream, "502 Bad Gateway", "", "Captun could not find that website.\n").await,
        }
    }
}

/// Reads the proxy request, SOCKS5 or HTTP, and returns the flow it asks
/// for, or `None` when it was answered without a flow to relay.
async fn handshake(
    stream: &mut TcpStream,
    from: IpAddr,
    config: &InboundConfig,
    wrong: &WrongTries,
) -> io::Result<Option<Request>> {
    // An address that keeps guessing is not answered for a while.
    if config.login.is_some() && wrong.locked(from, Instant::now()) {
        return Ok(None);
    }
    let mut first = [0u8; 1];
    if stream.peek(&mut first).await? == 0 {
        return Ok(None);
    }
    let asked = if first[0] == 0x05 {
        if !config.protocols.socks5 {
            return Ok(None);
        }
        socks5_handshake(stream, config.login.as_ref()).await?
    } else {
        if !config.protocols.http {
            return Ok(None);
        }
        http_handshake(stream, config.login.as_ref()).await?
    };
    match asked {
        Asked::Go(request) => Ok(Some(request)),
        Asked::WrongLogin => {
            wrong.count(from, Instant::now());
            Ok(None)
        }
        Asked::Nothing => Ok(None),
    }
}

/// Whether two byte strings are the same, taking as long whatever they hold:
/// how far a wrong password was right must not show in the time it takes.
fn same(a: &[u8], b: &[u8]) -> bool {
    let mut differ = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        differ |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    differ == 0
}

/// Performs the SOCKS5 (RFC 1928) handshake up to a CONNECT request, asking
/// for `login` (RFC 1929) when there is one. The request is not answered
/// here: see [`Reply`].
async fn socks5_handshake<S>(stream: &mut S, login: Option<&InboundLogin>) -> io::Result<Asked>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    // Greeting: VER, NMETHODS, METHODS...
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(invalid("not a socks5 greeting"));
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    stream.read_exact(&mut methods).await?;
    // No sign-in (0x00), or a name and password (0x02) when one is asked.
    let method = if login.is_some() { 0x02 } else { 0x00 };
    if !methods.contains(&method) {
        // No acceptable methods.
        stream.write_all(&[0x05, 0xff]).await?;
        return Ok(Asked::Nothing);
    }
    stream.write_all(&[0x05, method]).await?;

    if let Some(login) = login {
        // VER (1), ULEN, UNAME, PLEN, PASSWD.
        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x01 {
            return Err(invalid("not a socks5 name and password"));
        }
        let mut username = vec![0u8; usize::from(head[1])];
        stream.read_exact(&mut username).await?;
        let mut len = [0u8; 1];
        stream.read_exact(&mut len).await?;
        let mut password = vec![0u8; usize::from(len[0])];
        stream.read_exact(&mut password).await?;
        // Both looked at, whichever is wrong.
        let right = same(&username, login.username.as_bytes()) & same(&password, login.password.as_bytes());
        stream.write_all(&[0x01, u8::from(!right)]).await?;
        if !right {
            return Ok(Asked::WrongLogin);
        }
    }

    // Request: VER, CMD, RSV, ATYP, ADDR, PORT.
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Err(invalid("bad socks5 request"));
    }
    let destination = match req[3] {
        0x01 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), u16::from_be_bytes([b[4], b[5]])))
        }
        0x04 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&b[..16]);
            let ip = Ipv6Addr::from(octets);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), u16::from_be_bytes([b[16], b[17]])))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut rest).await?;
            let (host, port) = rest.split_at(usize::from(len[0]));
            let host = std::str::from_utf8(host).map_err(|_| invalid("socks5 domain is not utf-8"))?;
            let port = u16::from_be_bytes([port[0], port[1]]);
            TargetAddr::parse_with_default_port(host, port).map_err(|_| invalid("invalid socks5 domain"))?
        }
        _ => {
            reply_socks5(stream, 0x08).await?; // address type not supported
            return Ok(Asked::Nothing);
        }
    };

    if req[1] != 0x01 {
        reply_socks5(stream, 0x07).await?; // command not supported
        return Ok(Asked::Nothing);
    }
    Ok(Asked::Go(Request { destination, replay: Vec::new(), reply: Reply::Socks5 }))
}

/// Sends a SOCKS5 reply with the given status and a zero bound address.
async fn reply_socks5<S>(stream: &mut S, status: u8) -> io::Result<()>
where
    S: AsyncWriteExt + Unpin,
{
    stream.write_all(&[0x05, status, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await
}

/// Reads an HTTP request head: up to and with the empty line that ends it,
/// and whatever came after it in the same reads. `None` for a connection
/// closed before it sent any.
async fn read_http_head<S>(stream: &mut S) -> io::Result<Option<(Vec<u8>, Vec<u8>)>>
where
    S: AsyncReadExt + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return if buf.is_empty() { Ok(None) } else { Err(invalid("http request head cut short")) };
        }
        // The end may lie across two reads.
        let from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(at) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(from + at + 4);
            return Ok(Some((buf, rest)));
        }
        if buf.len() > MAX_HTTP_HEAD {
            return Err(invalid("http request head too large"));
        }
    }
}

/// Answers an HTTP request that is not carried, and closes so that the
/// answer arrives: a connection closed with something of the client's still
/// unread is reset by some systems, which can take the answer with it.
async fn refuse_http<S>(stream: &mut S, status: &str, headers: &str, body: &str) -> io::Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let answer = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(answer.as_bytes()).await?;
    stream.shutdown().await?;
    let mut unread = [0u8; 1024];
    let rest = async { while matches!(stream.read(&mut unread).await, Ok(n) if n > 0) {} };
    let _ = tokio::time::timeout(LINGER, rest).await;
    Ok(())
}

/// The value of header `name` among an HTTP head's header lines.
fn header<'a>(lines: &[&'a str], name: &str) -> Option<&'a str> {
    lines.iter().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

/// Reads an HTTP proxy request, asking for `login` when there is one. A
/// CONNECT becomes a tunnel; a plain request is turned into the request the
/// website itself gets, to be sent there first. Neither is answered here:
/// see [`Reply`].
async fn http_handshake<S>(stream: &mut S, login: Option<&InboundLogin>) -> io::Result<Asked>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    const BAD: &str = "400 Bad Request";
    let Some((head, rest)) = read_http_head(stream).await? else { return Ok(Asked::Nothing) };
    let Ok(text) = std::str::from_utf8(&head) else {
        refuse_http(stream, BAD, "", "").await?;
        return Ok(Asked::Nothing);
    };
    let mut lines = text.split("\r\n");
    let Some((method, target, version)) = request_line(lines.next().unwrap_or_default()) else {
        refuse_http(stream, BAD, "", "").await?;
        return Ok(Asked::Nothing);
    };
    let headers: Vec<&str> = lines.filter(|line| !line.is_empty()).collect();

    // Opened like a website, in a browser's address bar.
    if target.starts_with('/') {
        let how = "This is Captun's proxy server, not a website. To use it, enter this address and port as the proxy in a device's network settings.\n";
        refuse_http(stream, BAD, "", how).await?;
        return Ok(Asked::Nothing);
    }

    if let Some(login) = login {
        // "Basic" in any case, then the name and password in base64.
        let given = header(&headers, "proxy-authorization").and_then(|value| {
            let (scheme, credentials) = value.split_once(' ')?;
            scheme.eq_ignore_ascii_case("basic").then_some(credentials.trim())
        });
        if !given.is_some_and(|given| same(given.as_bytes(), login.basic.as_bytes())) {
            let ask = "Proxy-Authenticate: Basic realm=\"Captun\"\r\n";
            refuse_http(stream, "407 Proxy Authentication Required", ask, "").await?;
            // A request without any is a browser's first; only a wrong one counts.
            return Ok(if given.is_some() { Asked::WrongLogin } else { Asked::Nothing });
        }
    }

    let request = if method.eq_ignore_ascii_case("CONNECT") {
        TargetAddr::parse_with_default_port(target, 443)
            .ok()
            .map(|destination| Request { destination, replay: rest, reply: Reply::HttpConnect })
    } else {
        plain_request(method, target, version, &headers).map(|(destination, mut request)| {
            // What of its body came with the head.
            request.extend_from_slice(&rest);
            Request { destination, replay: request, reply: Reply::HttpRequest }
        })
    };
    match request {
        Some(request) => Ok(Asked::Go(request)),
        None => {
            refuse_http(stream, BAD, "", "").await?;
            Ok(Asked::Nothing)
        }
    }
}

/// An HTTP request's first line: its method, what it asks for, and its
/// version. `None` for a line that is not one of HTTP/1.
fn request_line(line: &str) -> Option<(&str, &str, &str)> {
    let mut parts = line.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    let whole = parts.next().is_none() && !method.is_empty() && !target.is_empty() && version.starts_with("HTTP/1.");
    whole.then_some((method, target, version))
}

/// A plain HTTP request to a proxy (`GET http://host/path HTTP/1.1`), as
/// where it goes and the request head the website itself is to get: the
/// path alone in its first line, the website named as the link names it,
/// nothing that was meant for the proxy (`Proxy-Connection`,
/// `Proxy-Authorization`), and the website asked to close the connection
/// after its answer, so that the next request, which may be for another
/// website, comes on a connection of its own. `None` for what is not such
/// a request.
fn plain_request(method: &str, target: &str, version: &str, headers: &[&str]) -> Option<(TargetAddr, Vec<u8>)> {
    const SCHEME: &str = "http://";
    let scheme = target.get(..SCHEME.len())?;
    if !scheme.eq_ignore_ascii_case(SCHEME) {
        return None;
    }
    let after_scheme = &target[SCHEME.len()..];
    let (authority, path) = match after_scheme.find(['/', '?']) {
        Some(at) => after_scheme.split_at(at),
        None => (after_scheme, ""),
    };
    // A name and password in the link are not sent on this way.
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let destination = TargetAddr::parse_with_default_port(host, 80).ok()?;
    let slash = if path.starts_with('/') { "" } else { "/" };

    let mut request = format!("{method} {slash}{path} {version}\r\nHost: {host}\r\n");
    for line in headers {
        // A header line carried on from the one before could bring back what
        // is left out here.
        if line.starts_with([' ', '\t']) {
            return None;
        }
        let (name, _) = line.split_once(':')?;
        let name = name.trim();
        let left_out = ["host", "connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate"];
        if left_out.iter().any(|own| name.eq_ignore_ascii_case(own)) {
            continue;
        }
        request.push_str(line);
        request.push_str("\r\n");
    }
    request.push_str("Connection: close\r\n\r\n");
    Some((destination, request.into_bytes()))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use captun_core::{EgressId, MacAddr};
    use captun_outbound::{Direct, Outbound};
    use tokio::net::TcpListener as StdTcpListener;

    use super::*;
    use crate::dispatch::{FlowAction, FlowRequest, Forward};

    fn direct() -> Arc<dyn Outbound> {
        Arc::new(Direct::new(EgressId::new("direct"), None))
    }

    /// Forwards everything directly, and remembers what it was asked.
    #[derive(Default)]
    struct MockDispatcher {
        seen: Mutex<Vec<(IpAddr, TargetAddr)>>,
    }

    impl MockDispatcher {
        /// Whose flow the last one was, and where it went.
        fn last(&self) -> (IpAddr, TargetAddr) {
            self.seen.lock().unwrap().last().cloned().expect("no flow was decided")
        }

        fn decided(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
    }

    impl Dispatcher for MockDispatcher {
        fn needs_domain(&self) -> bool {
            false
        }

        fn dispatch(&self, request: &FlowRequest<'_>) -> FlowAction {
            self.seen.lock().unwrap().push((request.client_ip, request.destination.clone()));
            FlowAction::Forward(Forward { client: None, outbound: direct(), down_kbps: None, up_kbps: None })
        }
    }

    /// A local TCP echo that plays the upstream destination.
    async fn tcp_echo() -> SocketAddr {
        let listener = StdTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    /// A local website: answers each connection's request with "hello" and
    /// closes, and hands on what it was sent (head, then a body as long as
    /// the head says).
    async fn website() -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let listener = StdTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (requests, received) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let requests = requests.clone();
                tokio::spawn(async move {
                    let (head, mut body) = read_http_head(&mut s).await.unwrap().unwrap();
                    let head = String::from_utf8(head).unwrap();
                    let length = header(&head.split("\r\n").collect::<Vec<_>>(), "content-length").map_or(0, |v| v.parse().unwrap());
                    while body.len() < length {
                        let mut more = [0u8; 256];
                        let n = s.read(&mut more).await.unwrap();
                        assert_ne!(n, 0, "the body was cut short");
                        body.extend_from_slice(&more[..n]);
                    }
                    let _ = requests.send(head + &String::from_utf8(body).unwrap());
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello").await;
                });
            }
        });
        (addr, received)
    }

    /// The address every one-device inbound of these tests names.
    const STAND_IN: &str = "10.9.9.9";

    async fn start(config: InboundConfig) -> (SocketAddr, Arc<MockDispatcher>, EngineHandle) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dispatcher = Arc::new(MockDispatcher::default());
        let handle = serve_inbound(listener, config, dispatcher.clone(), Arc::new(TrafficMeter::new()), FlowControl::new());
        (addr, dispatcher, handle)
    }

    async fn start_inbound() -> (SocketAddr, Arc<MockDispatcher>, EngineHandle) {
        start(InboundConfig::new(STAND_IN.parse().unwrap())).await
    }

    fn with_login(mut config: InboundConfig) -> InboundConfig {
        config.login = Some(InboundLogin::new("sara", "open sesame"));
        config
    }

    /// `Basic` and "sara:open sesame" in base64.
    const RIGHT: &str = "Basic c2FyYTpvcGVuIHNlc2FtZQ==";
    /// "sara:guess".
    const WRONG: &str = "Basic c2FyYTpndWVzcw==";

    /// Reads an HTTP answer's head.
    async fn answer_head(c: &mut TcpStream) -> String {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            c.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        String::from_utf8(head).unwrap()
    }

    /// Everything the other side sends until it closes.
    async fn all(c: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).await.unwrap();
        String::from_utf8(buf).unwrap()
    }

    async fn round_trip(c: &mut TcpStream) {
        c.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
    }

    /// Whether the inbound closed `c` within a second.
    async fn closed(c: &mut TcpStream) -> bool {
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(1), c.read(&mut buf)).await;
        matches!(read, Ok(Ok(0) | Err(_)))
    }

    /// A connection through the inbound to `echo`, tunnel made and tried.
    async fn tunnel(inbound: SocketAddr, echo: SocketAddr) -> TcpStream {
        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(format!("CONNECT {echo} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        assert!(answer_head(&mut c).await.starts_with("HTTP/1.1 200"));
        round_trip(&mut c).await;
        c
    }

    /// A SOCKS5 greeting offering `methods`; the method the inbound picks.
    async fn socks5_greet(c: &mut TcpStream, methods: &[u8]) -> u8 {
        let mut greeting = vec![0x05, methods.len() as u8];
        greeting.extend_from_slice(methods);
        c.write_all(&greeting).await.unwrap();
        let mut picked = [0u8; 2];
        c.read_exact(&mut picked).await.unwrap();
        assert_eq!(picked[0], 0x05);
        picked[1]
    }

    /// A SOCKS5 name and password; whether they were taken.
    async fn socks5_login(c: &mut TcpStream, username: &str, password: &str) -> bool {
        let mut login = vec![0x01, username.len() as u8];
        login.extend_from_slice(username.as_bytes());
        login.push(password.len() as u8);
        login.extend_from_slice(password.as_bytes());
        c.write_all(&login).await.unwrap();
        let mut answer = [0u8; 2];
        c.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer[0], 0x01);
        answer[1] == 0x00
    }

    /// A SOCKS5 CONNECT to `name`; the status it is answered with.
    async fn socks5_connect_name(c: &mut TcpStream, name: &str, port: u16) -> u8 {
        let mut request = vec![0x05, 0x01, 0x00, 0x03, name.len() as u8];
        request.extend_from_slice(name.as_bytes());
        request.extend_from_slice(&port.to_be_bytes());
        c.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        c.read_exact(&mut reply).await.unwrap();
        reply[1]
    }

    /// A SOCKS5 CONNECT to the IPv4 address `to`; the status it is answered with.
    async fn socks5_connect(c: &mut TcpStream, to: SocketAddr) -> u8 {
        let SocketAddr::V4(v4) = to else { panic!("ipv4") };
        let mut request = vec![0x05, 0x01, 0x00, 0x01];
        request.extend_from_slice(&v4.ip().octets());
        request.extend_from_slice(&v4.port().to_be_bytes());
        c.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        c.read_exact(&mut reply).await.unwrap();
        reply[1]
    }

    #[tokio::test]
    async fn socks5_connect_relays_to_the_requested_ipv4() {
        let echo = tcp_echo().await;
        let (inbound, dispatcher, _handle) = start_inbound().await;

        let mut c = TcpStream::connect(inbound).await.unwrap();
        assert_eq!(socks5_greet(&mut c, &[0x00]).await, 0x00);
        assert_eq!(socks5_connect(&mut c, echo).await, 0x00, "socks5 success");

        c.write_all(b"ping through socks").await.unwrap();
        let mut got = [0u8; 18];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping through socks");

        // Counted against the one device the inbound stands for, whatever
        // address the connection came from.
        assert_eq!(dispatcher.last(), (STAND_IN.parse().unwrap(), TargetAddr::Ip(echo)));
    }

    #[tokio::test]
    async fn socks5_rejects_when_no_auth_method_offered() {
        let (inbound, _dispatcher, _handle) = start_inbound().await;
        let mut c = TcpStream::connect(inbound).await.unwrap();
        // Offer only username/password (0x02), which is not asked for here.
        assert_eq!(socks5_greet(&mut c, &[0x02]).await, 0xff);
    }

    #[tokio::test]
    async fn socks5_refuses_what_it_does_not_carry() {
        let (inbound, dispatcher, _handle) = start_inbound().await;
        // UDP ASSOCIATE (0x03): "command not supported".
        let mut c = TcpStream::connect(inbound).await.unwrap();
        assert_eq!(socks5_greet(&mut c, &[0x00]).await, 0x00);
        c.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut reply = [0u8; 10];
        c.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x07);
        assert!(closed(&mut c).await);
        assert_eq!(dispatcher.decided(), 0);
    }

    #[tokio::test]
    async fn http_connect_tunnels_to_the_target() {
        let echo = tcp_echo().await;
        let (inbound, dispatcher, _handle) = start_inbound().await;

        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes()).await.unwrap();
        assert!(answer_head(&mut c).await.starts_with("HTTP/1.1 200"));

        c.write_all(b"after connect").await.unwrap();
        let mut got = [0u8; 13];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"after connect");

        assert_eq!(dispatcher.last().1, TargetAddr::Ip(echo));
    }

    /// A client that does not wait for the answer to its CONNECT loses
    /// nothing of what it sent with it.
    #[tokio::test]
    async fn what_came_with_a_connect_goes_on_to_the_destination() {
        let echo = tcp_echo().await;
        let (inbound, _dispatcher, _handle) = start_inbound().await;
        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(format!("CONNECT {echo} HTTP/1.1\r\n\r\nearly").as_bytes()).await.unwrap();
        assert!(answer_head(&mut c).await.starts_with("HTTP/1.1 200"));
        let mut got = [0u8; 5];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"early");
    }

    #[tokio::test]
    async fn a_plain_http_request_reaches_the_website_as_a_website_expects_it() {
        let (site, mut received) = website().await;
        let (inbound, dispatcher, _handle) = start_inbound().await;

        let mut c = TcpStream::connect(inbound).await.unwrap();
        let request = format!(
            "POST http://{site}/form?x=1 HTTP/1.1\r\nHost: elsewhere.example\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: {RIGHT}\r\nConnection: keep-alive\r\nUser-Agent: test\r\nContent-Length: 4\r\n\r\nda"
        );
        c.write_all(request.as_bytes()).await.unwrap();
        // The rest of the body follows on its own.
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.write_all(b"ta").await.unwrap();

        // The website's own answer comes back, and the connection ends with it.
        assert_eq!(all(&mut c).await, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
        let got = received.recv().await.unwrap();
        // The path alone, the website named as the link named it, nothing
        // that was for the proxy, and the connection closed after the answer.
        let expected =
            format!("POST /form?x=1 HTTP/1.1\r\nHost: {site}\r\nUser-Agent: test\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata");
        assert_eq!(got, expected);
        assert_eq!(dispatcher.last().1, TargetAddr::Ip(site));
    }

    #[test]
    fn a_plain_request_is_rewritten_for_the_website() {
        let rewritten = |line: &str, headers: &[&str]| {
            let (method, target, version) = request_line(line)?;
            plain_request(method, target, version, headers).map(|(to, request)| (to.to_string(), String::from_utf8(request).unwrap()))
        };
        // No port: 80. No path: "/". A name and password in the link stay here.
        assert_eq!(
            rewritten("GET http://sara:secret@Example.com HTTP/1.1", &["Accept: */*"]),
            Some(("example.com:80".into(), "GET / HTTP/1.1\r\nHost: Example.com\r\nAccept: */*\r\nConnection: close\r\n\r\n".into()))
        );
        assert_eq!(
            rewritten("GET HTTP://example.com:8080?q=1 HTTP/1.0", &[]),
            Some(("example.com:8080".into(), "GET /?q=1 HTTP/1.0\r\nHost: example.com:8080\r\nConnection: close\r\n\r\n".into()))
        );
        assert_eq!(rewritten("GET http://[::1]:81/a HTTP/1.1", &[]).map(|(to, _)| to), Some("[::1]:81".into()));
        // Not a request a proxy carries this way.
        for line in [
            "GET https://example.com/ HTTP/1.1",
            "GET ftp://example.com/ HTTP/1.1",
            "GET /index.html HTTP/1.1",
            "GET http://example.com/ HTTP/2",
            "GET http://example.com/ HTTP/1.1 extra",
            "GET http:///nowhere HTTP/1.1",
            "GET http://exa mple.com/ HTTP/1.1",
            "GET",
            "",
        ] {
            assert_eq!(rewritten(line, &[]), None, "{line:?}");
        }
        // A header carried on from the line before could bring the proxy's
        // password to the website; a line that is no header at all is refused too.
        assert_eq!(rewritten("GET http://example.com/ HTTP/1.1", &["Proxy-Authorization: Basic", " c2VjcmV0"]), None);
        assert_eq!(rewritten("GET http://example.com/ HTTP/1.1", &["no header"]), None);
    }

    #[tokio::test]
    async fn what_is_not_a_proxy_request_is_told_so() {
        let (inbound, dispatcher, _handle) = start_inbound().await;
        // Opened like a website.
        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: 192.168.1.5:7374\r\n\r\n").await.unwrap();
        let answer = all(&mut c).await;
        assert!(answer.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{answer}");
        assert!(answer.contains("This is Captun's proxy server, not a website."), "{answer}");
        // HTTPS is asked for with CONNECT, never as a plain request.
        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(b"GET https://example.com/ HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(all(&mut c).await.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        // Not a request line, not a host, not HTTP/1.
        for line in ["CONNECT not a host HTTP/1.1", "CONNECT exa_mple!:443 HTTP/1.1", "CONNECT example.com:443 HTTP/2", "CONNECT example.com:443"] {
            let mut c = TcpStream::connect(inbound).await.unwrap();
            c.write_all(format!("{line}\r\n\r\n").as_bytes()).await.unwrap();
            assert!(all(&mut c).await.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{line}");
        }
        assert_eq!(dispatcher.decided(), 0);
    }

    #[tokio::test]
    async fn a_request_head_is_read_whole_however_it_arrives() {
        let (mut ours, mut theirs) = tokio::io::duplex(64);
        let sending = tokio::spawn(async move {
            // The empty line that ends it comes in two pieces.
            theirs.write_all(b"GET http://a/ HTTP/1.1\r\nA: b\r\n\r").await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            theirs.write_all(b"\nbody").await.unwrap();
            theirs
        });
        let (head, rest) = read_http_head(&mut ours).await.unwrap().unwrap();
        assert_eq!(head, b"GET http://a/ HTTP/1.1\r\nA: b\r\n\r\n");
        assert_eq!(rest, b"body");
        drop(sending.await.unwrap());

        // Closed before a word: nothing. Closed mid-head, or a head without end: an error.
        let (mut ours, theirs) = tokio::io::duplex(64);
        drop(theirs);
        assert_eq!(read_http_head(&mut ours).await.unwrap(), None);
        let (mut ours, mut theirs) = tokio::io::duplex(64);
        theirs.write_all(b"GET http://a/ HT").await.unwrap();
        drop(theirs);
        assert_eq!(read_http_head(&mut ours).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
        let (mut ours, mut theirs) = tokio::io::duplex(1024);
        let flood = tokio::spawn(async move { while theirs.write_all(&[b'a'; 1024]).await.is_ok() {} });
        assert_eq!(read_http_head(&mut ours).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
        drop(ours);
        flood.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_asks_for_the_name_and_password() {
        let echo = tcp_echo().await;
        let (inbound, dispatcher, _handle) = start(with_login(InboundConfig::new(STAND_IN.parse().unwrap()))).await;

        // A client that offers none is told there is no way in.
        let mut c = TcpStream::connect(inbound).await.unwrap();
        assert_eq!(socks5_greet(&mut c, &[0x00]).await, 0xff);

        // The wrong password, and the wrong name with the right password.
        for (username, password) in [("sara", "guess"), ("sarah", "open sesame"), ("", "")] {
            let mut c = TcpStream::connect(inbound).await.unwrap();
            assert_eq!(socks5_greet(&mut c, &[0x00, 0x02]).await, 0x02);
            assert!(!socks5_login(&mut c, username, password).await, "{username:?} {password:?}");
            assert!(closed(&mut c).await, "left open after a wrong password");
        }
        assert_eq!(dispatcher.decided(), 0);

        let mut c = TcpStream::connect(inbound).await.unwrap();
        assert_eq!(socks5_greet(&mut c, &[0x00, 0x02]).await, 0x02);
        assert!(socks5_login(&mut c, "sara", "open sesame").await);
        assert_eq!(socks5_connect(&mut c, echo).await, 0x00);
        round_trip(&mut c).await;
    }

    #[tokio::test]
    async fn http_asks_for_the_name_and_password() {
        let echo = tcp_echo().await;
        let (site, mut received) = website().await;
        let (inbound, dispatcher, _handle) = start(with_login(InboundConfig::new(STAND_IN.parse().unwrap()))).await;

        // None given, as a browser's first request: asked for.
        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(format!("CONNECT {echo} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        let answer = all(&mut c).await;
        assert!(answer.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Captun\"\r\n"), "{answer}");
        // A wrong one, and another way of signing in than the one asked for.
        for given in [WRONG, "Bearer c2FyYTpvcGVuIHNlc2FtZQ==", "Basic"] {
            let mut c = TcpStream::connect(inbound).await.unwrap();
            c.write_all(format!("GET http://{site}/ HTTP/1.1\r\nProxy-Authorization: {given}\r\n\r\n").as_bytes()).await.unwrap();
            assert!(all(&mut c).await.starts_with("HTTP/1.1 407 "), "{given}");
        }
        assert_eq!(dispatcher.decided(), 0);

        // The right one, however the header is written.
        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(format!("CONNECT {echo} HTTP/1.1\r\nproxy-authorization: basic  c2FyYTpvcGVuIHNlc2FtZQ==\r\n\r\n").as_bytes()).await.unwrap();
        assert!(answer_head(&mut c).await.starts_with("HTTP/1.1 200"));
        round_trip(&mut c).await;
        // And it stays with the proxy.
        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(format!("GET http://{site}/ HTTP/1.1\r\nProxy-Authorization: {RIGHT}\r\n\r\n").as_bytes()).await.unwrap();
        assert!(all(&mut c).await.ends_with("hello"));
        assert!(!received.recv().await.unwrap().to_ascii_lowercase().contains("authorization"));
    }

    #[tokio::test]
    async fn an_address_that_keeps_guessing_is_not_answered_for_a_while() {
        let echo = tcp_echo().await;
        let (inbound, _dispatcher, _handle) = start(with_login(InboundConfig::new(STAND_IN.parse().unwrap()))).await;
        for _ in 0..FREE_TRIES {
            let mut c = TcpStream::connect(inbound).await.unwrap();
            c.write_all(format!("CONNECT {echo} HTTP/1.1\r\nProxy-Authorization: {WRONG}\r\n\r\n").as_bytes()).await.unwrap();
            assert!(all(&mut c).await.starts_with("HTTP/1.1 407 "));
        }
        // Not even the right password now, over either protocol.
        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(format!("CONNECT {echo} HTTP/1.1\r\nProxy-Authorization: {RIGHT}\r\n\r\n").as_bytes()).await.unwrap();
        assert!(closed(&mut c).await, "answered while it has to wait");
        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        assert!(closed(&mut c).await, "answered while it has to wait");
    }

    #[test]
    fn wrong_tries_are_counted_by_address_and_forgotten_in_time() {
        let wrong = WrongTries::default();
        let start = Instant::now();
        let (guesser, other): (IpAddr, IpAddr) = ("192.168.1.7".parse().unwrap(), "192.168.1.8".parse().unwrap());
        for i in 0..FREE_TRIES {
            assert!(!wrong.locked(guesser, start), "locked after {i} tries");
            wrong.count(guesser, start);
        }
        assert!(wrong.locked(guesser, start));
        assert!(wrong.locked(guesser, start + LOCKED_FOR - Duration::from_secs(1)));
        assert!(!wrong.locked(other, start), "another address pays for it");
        // The wait over, it starts with a clean slate.
        let later = start + LOCKED_FOR;
        assert!(!wrong.locked(guesser, later));
        wrong.count(guesser, later);
        assert!(!wrong.locked(guesser, later));

        // A few wrong tries far apart never add up.
        let slow: IpAddr = "192.168.1.9".parse().unwrap();
        for i in 0..20 {
            let now = start + (LOCKED_FOR + Duration::from_secs(1)) * i;
            assert!(!wrong.locked(slow, now));
            wrong.count(slow, now);
        }

        // One device's many IPv6 addresses count as one.
        let v6 = |host: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, host));
        for host in 0..FREE_TRIES as u16 {
            wrong.count(v6(host), start);
        }
        assert!(wrong.locked(v6(999), start));
        assert!(!wrong.locked(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1)), start), "another network");
    }

    #[test]
    fn more_guessers_than_can_be_remembered_wait_rather_than_go_uncounted() {
        let wrong = WrongTries::default();
        let start = Instant::now();
        let address = |i: usize| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i as u32));
        for i in 0..MAX_REMEMBERED {
            wrong.count(address(i), start);
        }
        let newcomer = address(MAX_REMEMBERED);
        assert!(wrong.locked(newcomer, start), "one more than is remembered was let in");
        assert!(!wrong.locked(address(0), start), "one try does not lock");
        // Once those are forgotten there is room again.
        assert!(!wrong.locked(newcomer, start + LOCKED_FOR));
    }

    #[test]
    fn a_wrong_password_takes_as_long_whatever_it_shares_with_the_right_one() {
        assert!(same(b"open sesame", b"open sesame"));
        assert!(same(b"", b""));
        for wrong in [&b"open sesam"[..], b"open sesame!", b"Open sesame", b"", b"xpen sesame"] {
            assert!(!same(wrong, b"open sesame"), "{wrong:?}");
            assert!(!same(b"open sesame", wrong), "{wrong:?}");
        }
    }

    #[test]
    fn a_login_never_shows_its_password() {
        let shown = format!("{:?}", with_login(InboundConfig::for_network()));
        assert!(shown.contains("sara"), "{shown}");
        assert!(!shown.contains("sesame") && !shown.contains("c2FyYTpvcGVuIHNlc2FtZQ"), "{shown}");
    }

    #[tokio::test]
    async fn an_inbound_for_a_network_tells_devices_apart_by_address() {
        let echo = tcp_echo().await;
        let (inbound, dispatcher, _handle) = start(InboundConfig::for_network()).await;
        let _c = tunnel(inbound, echo).await;
        assert_eq!(dispatcher.last(), (IpAddr::V4(Ipv4Addr::LOCALHOST), TargetAddr::Ip(echo)));
    }

    #[tokio::test]
    async fn addresses_it_does_not_answer_are_closed_unread() {
        let mut config = InboundConfig::for_network();
        config.accepts = Some(Arc::new(|from: IpAddr| !from.is_loopback()));
        let (inbound, dispatcher, _handle) = start(config).await;
        let mut c = TcpStream::connect(inbound).await.unwrap();
        // Whether this is sent before or after the close does not matter.
        let _ = c.write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n").await;
        assert!(closed(&mut c).await);
        assert_eq!(dispatcher.decided(), 0);
    }

    #[tokio::test]
    async fn one_address_cannot_take_every_connection() {
        let echo = tcp_echo().await;
        let mut config = InboundConfig::for_network();
        config.max_per_address = 2;
        let (inbound, _dispatcher, handle) = start(config).await;
        let first = tunnel(inbound, echo).await;
        let _second = tunnel(inbound, echo).await;
        let mut third = TcpStream::connect(inbound).await.unwrap();
        assert!(closed(&mut third).await, "a third connection was served");
        // A place freed is a place to take.
        drop(first);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _third = tunnel(inbound, echo).await;
        // Counted, and not as the server being full.
        let seen = handle.turned_away();
        assert_eq!((seen.proxy_address_full, seen.total()), (1, 1));
        assert!(!seen.full_within(Duration::from_secs(60)));
    }

    #[tokio::test]
    async fn no_more_connections_than_it_may_serve_at_once() {
        let echo = tcp_echo().await;
        let mut config = InboundConfig::for_network();
        config.max_connections = 1;
        let (inbound, _dispatcher, handle) = start(config).await;
        let first = tunnel(inbound, echo).await;
        let mut second = TcpStream::connect(inbound).await.unwrap();
        assert!(closed(&mut second).await, "a second connection was served");
        // The server is full, and says so.
        let seen = handle.turned_away();
        assert_eq!((seen.proxy_full, seen.total()), (1, 1));
        assert!(seen.full_within(Duration::from_secs(60)));
        // Until a connection ends.
        drop(first);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _second = tunnel(inbound, echo).await;
    }

    /// Connections that say nothing hold places of their own, so they
    /// cannot keep out those that do: one address's, and all of them.
    #[tokio::test]
    async fn connections_that_say_nothing_yet_have_a_cap_of_their_own() {
        let echo = tcp_echo().await;
        for (per_address, all) in [(2, 256), (32, 2)] {
            let mut config = InboundConfig::for_network();
            (config.max_handshakes_per_address, config.max_handshakes) = (per_address, all);
            let (inbound, _dispatcher, handle) = start(config).await;
            let mut quiet = [TcpStream::connect(inbound).await.unwrap(), TcpStream::connect(inbound).await.unwrap()];
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut third = TcpStream::connect(inbound).await.unwrap();
            assert!(closed(&mut third).await, "a third connection saying nothing was taken");

            // Once one of them says where it goes, there is room again,
            // and what it asked for is served.
            quiet[0].write_all(format!("CONNECT {echo} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
            assert!(answer_head(&mut quiet[0]).await.starts_with("HTTP/1.1 200"));
            round_trip(&mut quiet[0]).await;
            let _fourth = tunnel(inbound, echo).await;

            let seen = handle.turned_away();
            let counted = if all == 2 { seen.proxy_handshakes_full } else { seen.proxy_address_handshakes_full };
            assert_eq!((counted, seen.total()), (1, 1), "{seen:?}");
            assert_eq!(seen.full_within(Duration::from_secs(60)), all == 2);
        }
    }

    #[test]
    fn a_network_inbound_serves_4096_connections_and_waits_10_s_for_a_request() {
        let config = InboundConfig::for_network();
        assert_eq!((config.max_connections, config.max_per_address), (4096, 512));
        assert_eq!((config.max_handshakes, config.max_handshakes_per_address), (256, 32));
        assert_eq!(config.handshake_timeout, Duration::from_secs(10));
    }

    #[tokio::test]
    async fn the_system_checks_on_quiet_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let socket = socket2::SockRef::from(&accepted);
        assert!(!socket.keepalive().unwrap());
        keep_alive(&accepted).unwrap();
        assert!(socket.keepalive().unwrap());
        #[cfg(not(windows))]
        {
            assert_eq!(socket.keepalive_time().unwrap(), KEEPALIVE_IDLE);
            assert_eq!(socket.keepalive_interval().unwrap(), KEEPALIVE_INTERVAL);
            assert_eq!(socket.keepalive_retries().unwrap(), KEEPALIVE_PROBES);
        }
    }

    #[tokio::test]
    async fn a_connection_that_says_nothing_is_closed_in_time() {
        let mut config = InboundConfig::for_network();
        config.handshake_timeout = Duration::from_millis(100);
        let (inbound, _dispatcher, _handle) = start(config).await;
        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(b"CONNECT example.com:443 HTT").await.unwrap();
        assert!(closed(&mut c).await);
    }

    #[tokio::test]
    async fn stopping_the_inbound_ends_its_connections() {
        let echo = tcp_echo().await;
        let (inbound, _dispatcher, handle) = start_inbound().await;
        let mut c = tunnel(inbound, echo).await;
        let mut waiting = TcpStream::connect(inbound).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(handle);
        assert!(closed(&mut c).await, "a tunnel outlived its inbound");
        assert!(closed(&mut waiting).await, "a connection still saying where to outlived its inbound");
    }

    /// Looks names up as the service would for a device: one leads to
    /// `site`, one the rules block, the rest do not exist.
    fn resolve_to(site: SocketAddr, asked: Arc<Mutex<Vec<(IpAddr, TargetAddr)>>>) -> Resolve {
        Arc::new(move |client: IpAddr, destination: TargetAddr| -> Resolving {
            asked.lock().unwrap().push((client, destination.clone()));
            Box::pin(async move {
                match destination {
                    TargetAddr::Domain(name, port) if name == "site.test" => Ok(TargetAddr::Ip(SocketAddr::new(site.ip(), port))),
                    TargetAddr::Domain(name, _) if name == "blocked.test" => {
                        Err(io::Error::new(io::ErrorKind::PermissionDenied, "blocked by a rule"))
                    }
                    TargetAddr::Domain(..) => Err(io::Error::new(io::ErrorKind::NotFound, "no such name")),
                    address @ TargetAddr::Ip(_) => Ok(address),
                }
            })
        })
    }

    #[tokio::test]
    async fn a_name_is_looked_up_before_the_flow_is_decided() {
        let echo = tcp_echo().await;
        let (site, _received) = website().await;
        let asked = Arc::new(Mutex::new(Vec::new()));
        let mut config = InboundConfig::for_network();
        config.resolve = Some(resolve_to(echo, asked.clone()));
        let (inbound, dispatcher, _handle) = start(config).await;
        let port = echo.port();
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // The flow is decided by the address the name leads to.
        let mut c = TcpStream::connect(inbound).await.unwrap();
        assert_eq!(socks5_greet(&mut c, &[0x00]).await, 0x00);
        assert_eq!(socks5_connect_name(&mut c, "site.test", port).await, 0x00);
        round_trip(&mut c).await;
        assert_eq!(dispatcher.last(), (localhost, TargetAddr::Ip(echo)));
        assert_eq!(asked.lock().unwrap().last().cloned(), Some((localhost, TargetAddr::Domain("site.test".into(), port))));

        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(format!("CONNECT Site.Test:{port} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        assert!(answer_head(&mut c).await.starts_with("HTTP/1.1 200"));
        round_trip(&mut c).await;

        // An address goes through the same step, and comes out as it went in.
        let mut c = TcpStream::connect(inbound).await.unwrap();
        c.write_all(format!("GET http://{site}/ HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        assert!(all(&mut c).await.ends_with("hello"));
        assert_eq!(asked.lock().unwrap().last().cloned(), Some((localhost, TargetAddr::Ip(site))));
        let decided = dispatcher.decided();
        assert_eq!(decided, 3);

        // A name the rules block, and one that does not exist: each client
        // is told in its own protocol, and no flow is decided.
        for (name, socks, http) in [("blocked.test", 0x02, "HTTP/1.1 403 Forbidden\r\n"), ("nowhere.test", 0x04, "HTTP/1.1 502 Bad Gateway\r\n")] {
            let mut c = TcpStream::connect(inbound).await.unwrap();
            assert_eq!(socks5_greet(&mut c, &[0x00]).await, 0x00);
            assert_eq!(socks5_connect_name(&mut c, name, 443).await, socks, "{name}");
            assert!(closed(&mut c).await);
            let mut c = TcpStream::connect(inbound).await.unwrap();
            c.write_all(format!("CONNECT {name}:443 HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
            assert!(all(&mut c).await.starts_with(http), "{name}");
            let mut c = TcpStream::connect(inbound).await.unwrap();
            c.write_all(format!("GET http://{name}/ HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
            assert!(all(&mut c).await.starts_with(http), "{name}");
        }
        assert_eq!(dispatcher.decided(), decided);
    }

    /// The phone every connection of [`Phone`] is counted against.
    const PHONE: MacAddr = MacAddr::new([0x06, 0, 0, 0, 0, 1]);

    /// Forwards every connection for [`PHONE`]; open ones may go on while
    /// `allowed` holds.
    struct Phone {
        allowed: AtomicBool,
    }

    impl Dispatcher for Phone {
        fn needs_domain(&self) -> bool {
            false
        }

        // The default `dispatch_device` names the phone from the forward.
        fn dispatch(&self, _request: &FlowRequest<'_>) -> FlowAction {
            FlowAction::Forward(Forward { client: Some(PHONE), outbound: direct(), down_kbps: None, up_kbps: None })
        }

        fn still_allowed(&self, _request: &FlowRequest<'_>, device: Option<MacAddr>, outbound: &EgressId) -> bool {
            assert_eq!((device, outbound.as_str()), (Some(PHONE), "direct"));
            self.allowed.load(Ordering::SeqCst)
        }
    }

    /// The USB proxy's connections end as the packet engine's do: at a
    /// reset of their device or of every flow, also mid-handshake, and at a
    /// recheck that no longer allows them.
    #[tokio::test]
    async fn proxied_connections_end_at_resets_and_rechecks() {
        let echo = tcp_echo().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound = listener.local_addr().unwrap();
        let dispatcher = Arc::new(Phone { allowed: true.into() });
        let control = FlowControl::new();
        let config = InboundConfig::new(STAND_IN.parse().unwrap());
        let _handle =
            serve_inbound(listener, config, dispatcher.clone(), Arc::new(TrafficMeter::new()), control.clone());

        let mut c = tunnel(inbound, echo).await;
        control.reset_devices(&[MacAddr::new([0x06, 0, 0, 0, 0, 2])]);
        round_trip(&mut c).await;
        control.reset_devices(&[PHONE]);
        assert!(closed(&mut c).await, "the phone's reset left its connection open");

        let mut c = TcpStream::connect(inbound).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        control.reset_all();
        assert!(closed(&mut c).await, "a reset of every flow left a handshake open");

        let mut c = tunnel(inbound, echo).await;
        control.recheck_all();
        round_trip(&mut c).await;
        dispatcher.allowed.store(false, Ordering::SeqCst);
        control.recheck_all();
        assert!(closed(&mut c).await, "a recheck that refuses it left the connection open");
    }
}
