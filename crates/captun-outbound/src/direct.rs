use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use async_trait::async_trait;
use captun_core::{EgressId, TargetAddr};
use socket2::SockRef;
use tokio::{
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::Semaphore,
    time::{Instant, timeout, timeout_at},
};
use tracing::debug;

use crate::{BoxStream, Outbound, UdpSession, sys, timed_out};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long looking up a name may take, waiting for a slot included. The
/// system's resolver can stall for much longer, and a proxy or DNS server
/// named by host must never leave its dial waiting with it.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
/// A connection quiet this long is asked whether the other end is still
/// there, then again this often ([`KEEPALIVE_EVERY`]); after several
/// unanswered tries the system gives it up. So a server or proxy that went
/// away without a word, or a network that dropped the connection, is noticed
/// within minutes instead of holding the connection forever.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const KEEPALIVE_EVERY: Duration = Duration::from_secs(10);
/// How long the addresses of a proxy's server are used before they are
/// looked up again, in the background ([`Kept`]) ...
const KEEP_ADDRESSES_FOR: Duration = Duration::from_secs(5 * 60);
/// ... and, when that lookup fails, how long until the next one is tried;
/// the addresses that worked are used meanwhile.
const LOOK_UP_AGAIN_AFTER: Duration = Duration::from_secs(30);
/// Names whose addresses one proxy keeps: its server's, and the one its UDP
/// relay is reached by.
const KEPT_NAMES: usize = 16;

/// A share of the system's resolver: how many lookups may run on it at once
/// and how long each may take. Each lookup holds a thread of the blocking
/// pool the rest of the service shares until the system answers, even after
/// its caller gave up, so a stalled resolver can take only the slots.
#[derive(Debug)]
struct Lookups {
    slots: Semaphore,
    limit: Duration,
}

/// For devices' traffic, which may ask for any name, however slow to answer.
static LOOKUPS: Lookups = Lookups { slots: Semaphore::const_new(16), limit: LOOKUP_TIMEOUT };
/// For the service's own connections: a proxy's server named by host and list
/// downloads. Kept apart, so names devices ask for never leave these waiting.
/// A proxy looks its server's name up only every few minutes ([`Kept`]), so
/// these stay free for list downloads and health checks.
static SERVICE_LOOKUPS: Lookups = Lookups { slots: Semaphore::const_new(8), limit: LOOKUP_TIMEOUT };

/// The OS interface a direct egress is pinned to, resolved by the platform
/// layer from the configured name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceBinding {
    pub name: String,
    pub index: u32,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl InterfaceBinding {
    fn local_ip(&self, ipv4: bool) -> Option<IpAddr> {
        if ipv4 { self.ipv4.map(IpAddr::V4) } else { self.ipv6.map(IpAddr::V6) }
    }
}

/// Connects straight from the host. With a binding, sockets are pinned both
/// by source address and by the OS-specific "send through this interface"
/// option, so traffic cannot slip out of the default route instead.
#[derive(Debug)]
pub struct Direct {
    id: EgressId,
    binding: Option<InterfaceBinding>,
    /// Whose share of the resolver its name lookups use.
    lookups: &'static Lookups,
    /// For the way a proxy's own server is reached: the addresses of the
    /// names it connects to, kept between connections.
    kept: Option<Arc<Kept>>,
}

impl Direct {
    pub fn new(id: EgressId, binding: Option<InterfaceBinding>) -> Self {
        Self { id, binding, lookups: &LOOKUPS, kept: None }
    }

    /// The way a proxy's own server is reached: its lookups use the service's
    /// share of the resolver, which devices' traffic cannot fill, and the
    /// server's addresses are kept between its connections.
    pub(crate) fn for_service(id: EgressId) -> Self {
        Self { id, binding: None, lookups: &SERVICE_LOOKUPS, kept: Some(Arc::new(Kept::new(system_lookup))) }
    }

    pub fn binding(&self) -> Option<&InterfaceBinding> {
        self.binding.as_ref()
    }

    fn can_reach(&self, addr: &SocketAddr) -> bool {
        self.binding.as_ref().is_none_or(|b| b.local_ip(addr.is_ipv4()).is_some())
    }

    /// Why `target` cannot be reached: the pinned network adapter has no
    /// address of the family it needs.
    fn cannot_reach(&self, target: &TargetAddr) -> io::Error {
        let adapter = self.binding.as_ref().map_or("", |b| b.name.as_str());
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("the network adapter {adapter} has no address that can reach {target}"),
        )
    }

    fn pin(&self, socket: SockRef<'_>, ipv4: bool) -> io::Result<Option<SocketAddr>> {
        let Some(binding) = &self.binding else { return Ok(None) };
        sys::bind_to_interface(&socket, binding, ipv4)?;
        Ok(binding.local_ip(ipv4).map(|ip| SocketAddr::new(ip, 0)))
    }

    fn tcp_socket(&self, dest: &SocketAddr) -> io::Result<TcpSocket> {
        let socket = if dest.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        if let Some(local) = self.pin(SockRef::from(&socket), dest.is_ipv4())? {
            socket.bind(local)?;
        }
        Ok(socket)
    }

    /// One TCP connection to `addr`, with keepalive on.
    async fn connect_to(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let stream = self.tcp_socket(&addr)?.connect(addr).await?;
        stream.set_nodelay(true)?;
        // Without it the connection still works; it is only noticed later
        // when the other end goes away.
        if let Err(e) = keep_alive(SockRef::from(&stream)) {
            debug!(%addr, "cannot turn keepalive on: {e}");
        }
        Ok(stream)
    }

    /// The addresses of `target`; a proxy's server's from those kept.
    async fn resolve(&self, target: &TargetAddr) -> io::Result<Vec<SocketAddr>> {
        match (target, &self.kept) {
            (TargetAddr::Domain(host, port), Some(kept)) => kept.addrs(self.lookups, host, *port).await,
            _ => resolve(self.lookups, target).await,
        }
    }

    fn udp_socket(&self, ipv4: bool) -> io::Result<UdpSocket> {
        let domain = if ipv4 { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
        let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        let local = match self.pin(SockRef::from(&socket), ipv4)? {
            Some(local) => local,
            None if ipv4 => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            None => {
                socket.set_only_v6(true)?;
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            }
        };
        socket.bind(&local.into())?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket.into())
    }
}

/// Turns TCP keepalive on: [`KEEPALIVE_IDLE`], then every [`KEEPALIVE_EVERY`].
fn keep_alive(socket: SockRef<'_>) -> io::Result<()> {
    let keepalive = socket2::TcpKeepalive::new().with_time(KEEPALIVE_IDLE);
    #[cfg(any(windows, target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))]
    let keepalive = keepalive.with_interval(KEEPALIVE_EVERY);
    socket.set_tcp_keepalive(&keepalive)
}

/// The addresses of `target` for one of the service's own connections; a name
/// is looked up on this computer's resolver, in the service's share of it.
pub(crate) async fn resolve_for_service(target: &TargetAddr) -> io::Result<Vec<SocketAddr>> {
    resolve(&SERVICE_LOOKUPS, target).await
}

/// The addresses of `target`; a name is looked up in `lookups`.
async fn resolve(lookups: &'static Lookups, target: &TargetAddr) -> io::Result<Vec<SocketAddr>> {
    match target {
        TargetAddr::Ip(addr) => Ok(vec![*addr]),
        TargetAddr::Domain(host, port) => {
            let addrs = look_up(lookups, host, *port, system_lookup).await?;
            if addrs.is_empty() {
                return Err(no_addresses(host));
            }
            Ok(addrs)
        }
    }
}

fn no_addresses(host: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("{host} has no addresses"))
}

/// A name's addresses, from the system's resolver; blocks.
type SystemLookup = fn(&str, u16) -> io::Result<Vec<SocketAddr>>;

/// getaddrinfo, which blocks its thread until the system answers.
fn system_lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok((host, port).to_socket_addrs()?.collect())
}

/// Runs `lookup` on a blocking thread once a slot of `lookups` is free,
/// giving up after its limit in all. The slot goes with the lookup rather
/// than its caller: getaddrinfo cannot be stopped, so one that outlives the
/// limit keeps its slot until the system answers, and stalled lookups never
/// hold more threads than there are slots.
async fn look_up<F>(lookups: &'static Lookups, host: &str, port: u16, lookup: F) -> io::Result<Vec<SocketAddr>>
where
    F: FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    // An address given where a name could be needs no lookup.
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let stopped = || io::Error::other(format!("looking up {host} was stopped"));
    let deadline = Instant::now() + lookups.limit;
    let slot = match timeout_at(deadline, lookups.slots.acquire()).await {
        Ok(slot) => slot.map_err(|_| stopped())?,
        // Said apart from a slow answer: the name may be fine, the resolver
        // busy with others the system has not answered yet.
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("looking up {host} timed out: too many names are being looked up at once"),
            ));
        }
    };
    let name = host.to_owned();
    let work = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        lookup(&name, port)
    });
    timeout_at(deadline, work).await.map_err(|_| timed_out(&format!("looking up {host}")))?.map_err(|_| stopped())?
}

/// The addresses of a proxy's server, kept between its connections. Every
/// connection through the proxy needs them, so the system's resolver is
/// asked once, then again only every few minutes, in the background, rather
/// than once (and for a slot) per connection. While it cannot answer, the
/// addresses that worked are used still.
#[derive(Debug)]
struct Kept {
    names: Mutex<HashMap<(String, u16), KeptName>>,
    /// One first lookup at a time: connections opened together, as after a
    /// start, wait for one lookup instead of each making its own.
    first: tokio::sync::Mutex<()>,
    lookup: SystemLookup,
}

#[derive(Debug)]
struct KeptName {
    addrs: Vec<SocketAddr>,
    /// When to look the name up again.
    due: Instant,
    /// A lookup is refreshing them.
    refreshing: bool,
}

impl Kept {
    fn new(lookup: SystemLookup) -> Self {
        Self { names: Mutex::new(HashMap::new()), first: tokio::sync::Mutex::new(()), lookup }
    }

    fn names(&self) -> MutexGuard<'_, HashMap<(String, u16), KeptName>> {
        self.names.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `host`'s addresses: the kept ones, refreshed in the background once
    /// they are due; when none are kept, a lookup's.
    async fn addrs(self: &Arc<Self>, lookups: &'static Lookups, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let key = (host.to_owned(), port);
        if let Some(addrs) = self.kept(&key, lookups) {
            return Ok(addrs);
        }
        let deadline = Instant::now() + lookups.limit;
        let _first = timeout_at(deadline, self.first.lock()).await.map_err(|_| timed_out(&format!("looking up {host}")))?;
        // Another connection may have looked it up meanwhile.
        if let Some(addrs) = self.kept(&key, lookups) {
            return Ok(addrs);
        }
        let addrs = look_up(lookups, host, port, self.lookup).await?;
        if addrs.is_empty() {
            return Err(no_addresses(host));
        }
        let mut names = self.names();
        if names.len() >= KEPT_NAMES {
            names.clear();
        }
        names.insert(key, KeptName { addrs: addrs.clone(), due: Instant::now() + KEEP_ADDRESSES_FOR, refreshing: false });
        Ok(addrs)
    }

    /// The addresses kept for `key`, starting a lookup in the background to
    /// refresh them when they are due.
    fn kept(self: &Arc<Self>, key: &(String, u16), lookups: &'static Lookups) -> Option<Vec<SocketAddr>> {
        let mut names = self.names();
        let name = names.get_mut(key)?;
        if Instant::now() >= name.due && !name.refreshing {
            name.refreshing = true;
            let (kept, key) = (Arc::clone(self), key.clone());
            tokio::spawn(async move { kept.refresh(key, lookups).await });
        }
        Some(name.addrs.clone())
    }

    async fn refresh(&self, key: (String, u16), lookups: &'static Lookups) {
        let found = look_up(lookups, &key.0, key.1, self.lookup).await;
        let mut names = self.names();
        let Some(name) = names.get_mut(&key) else { return };
        name.refreshing = false;
        match found {
            Ok(addrs) if !addrs.is_empty() => {
                name.addrs = addrs;
                name.due = Instant::now() + KEEP_ADDRESSES_FOR;
            }
            failed => {
                name.due = Instant::now() + LOOK_UP_AGAIN_AFTER;
                drop(names);
                let why = failed.err().map_or_else(|| "it has no addresses".to_owned(), |e| e.to_string());
                debug!(host = %key.0, "looking the proxy's server up again failed ({why}); its last addresses are used still");
            }
        }
    }

    /// No address kept for `host` could be connected to: it is looked up
    /// again at its next connection, as it may have moved.
    fn failed(&self, host: &str, port: u16) {
        if let Some(name) = self.names().get_mut(&(host.to_owned(), port)) {
            name.due = name.due.min(Instant::now());
        }
    }
}

#[async_trait]
impl Outbound for Direct {
    fn id(&self) -> &EgressId {
        &self.id
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> io::Result<BoxStream> {
        let addrs: Vec<_> = self.resolve(target).await?.into_iter().filter(|a| self.can_reach(a)).collect();
        if addrs.is_empty() {
            return Err(self.cannot_reach(target));
        }

        let mut last_err = None;
        for addr in addrs {
            match timeout(CONNECT_TIMEOUT, self.connect_to(addr)).await {
                Ok(Ok(stream)) => return Ok(Box::new(stream)),
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => last_err = Some(timed_out(&format!("connect to {addr}"))),
            }
        }
        if let (Some(kept), TargetAddr::Domain(host, port)) = (&self.kept, target) {
            kept.failed(host, *port);
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("no address to connect to")))
    }

    async fn udp_session(&self) -> io::Result<Box<dyn UdpSession>> {
        let wants = |v4: bool| self.binding.as_ref().is_none_or(|b| b.local_ip(v4).is_some());
        let v4 = if wants(true) { Some(self.udp_socket(true)?) } else { None };
        // IPv6 is opportunistic: many uplinks have none, which is not an error.
        let v6 = if wants(false) { self.udp_socket(false).ok() } else { None };
        if v4.is_none() && v6.is_none() {
            let adapter = self.binding.as_ref().map_or("", |b| b.name.as_str());
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("the network adapter {adapter} has no usable address"),
            ));
        }
        Ok(Box::new(DirectUdp::new(v4, v6, self.lookups, self.kept.clone())))
    }

    /// One socket, of the target's family: a flow, a DNS query or a SOCKS5
    /// relay only ever sends to one address. A name may lead to either
    /// family, so it gets the general session.
    async fn udp_session_to(&self, target: &TargetAddr) -> io::Result<Box<dyn UdpSession>> {
        let TargetAddr::Ip(addr) = target else { return self.udp_session().await };
        if !self.can_reach(addr) {
            return Err(self.cannot_reach(target));
        }
        let socket = Some(self.udp_socket(addr.is_ipv4())?);
        let (v4, v6) = if addr.is_ipv4() { (socket, None) } else { (None, socket) };
        Ok(Box::new(DirectUdp::new(v4, v6, self.lookups, self.kept.clone())))
    }

    fn connects_from_here(&self) -> bool {
        true
    }
}

const RESOLVE_CACHE_LIMIT: usize = 256;

#[derive(Debug)]
struct DirectUdp {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    /// Domain targets are resolved once per session rather than per datagram.
    resolved: Mutex<HashMap<(String, u16), SocketAddr>>,
    /// The share of the resolver of the [`Direct`] that opened it.
    lookups: &'static Lookups,
    /// And its kept addresses, for a proxy's UDP relay named by host.
    kept: Option<Arc<Kept>>,
}

impl DirectUdp {
    fn new(v4: Option<UdpSocket>, v6: Option<UdpSocket>, lookups: &'static Lookups, kept: Option<Arc<Kept>>) -> Self {
        Self { v4, v6, resolved: Mutex::new(HashMap::new()), lookups, kept }
    }

    fn socket_for(&self, addr: &SocketAddr) -> Option<&UdpSocket> {
        if addr.is_ipv4() { self.v4.as_ref() } else { self.v6.as_ref() }
    }

    async fn resolve_cached(&self, host: &str, port: u16) -> io::Result<SocketAddr> {
        let key = (host.to_owned(), port);
        if let Some(addr) = self.resolved.lock().ok().and_then(|m| m.get(&key).copied()) {
            return Ok(addr);
        }
        let addrs = match &self.kept {
            Some(kept) => kept.addrs(self.lookups, host, port).await?,
            None => resolve(self.lookups, &TargetAddr::Domain(host.to_owned(), port)).await?,
        };
        let addr = addrs
            .iter()
            .find(|a| self.socket_for(a).is_some())
            .copied()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, format!("no usable address for {host}")))?;
        if let Ok(mut map) = self.resolved.lock() {
            if map.len() >= RESOLVE_CACHE_LIMIT {
                map.clear();
            }
            map.insert(key, addr);
        }
        Ok(addr)
    }
}

fn try_recv(socket: &UdpSocket, buf: &mut [u8]) -> Option<io::Result<(usize, TargetAddr)>> {
    match socket.try_recv_from(buf) {
        Ok((n, from)) => Some(Ok((n, TargetAddr::Ip(from)))),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
        Err(e) => Some(Err(e)),
    }
}

#[async_trait]
impl UdpSession for DirectUdp {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> io::Result<()> {
        let addr = match target {
            TargetAddr::Ip(addr) => *addr,
            TargetAddr::Domain(host, port) => self.resolve_cached(host, *port).await?,
        };
        let socket = self
            .socket_for(&addr)
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, format!("no socket for {addr}")))?;
        socket.send_to(payload, addr).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, TargetAddr)> {
        match (&self.v4, &self.v6) {
            (Some(a), Some(b)) => loop {
                tokio::select! {
                    ready = a.readable() => {
                        ready?;
                        if let Some(r) = try_recv(a, buf) { return r; }
                    }
                    ready = b.readable() => {
                        ready?;
                        if let Some(r) = try_recv(b, buf) { return r; }
                    }
                }
            },
            (Some(s), None) | (None, Some(s)) => {
                let (n, from) = s.recv_from(buf).await?;
                Ok((n, TargetAddr::Ip(from)))
            }
            (None, None) => Err(io::Error::new(io::ErrorKind::NotConnected, "UDP session has no sockets")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use super::*;

    fn direct(binding: Option<InterfaceBinding>) -> Direct {
        Direct::new(EgressId::new("direct"), binding)
    }

    #[tokio::test]
    async fn a_session_to_an_ipv4_address_opens_only_ipv4() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = TargetAddr::Ip(echo.local_addr().unwrap());
        let session = direct(None).udp_session_to(&target).await.unwrap();

        // No IPv6 socket was opened, so there is nothing to send this on.
        let elsewhere = TargetAddr::Ip("[::1]:53".parse().unwrap());
        let refused = session.send_to(b"stray", &elsewhere).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::AddrNotAvailable, "{refused}");

        session.send_to(b"ping", &target).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = echo.recv_from(&mut buf).await.unwrap();
        echo.send_to(&buf[..n], from).await.unwrap();
        let (n, back) = session.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..n], back), (&b"ping"[..], target));
    }

    #[tokio::test]
    async fn a_pinned_session_refuses_a_family_its_adapter_lacks_at_once() {
        let binding =
            InterfaceBinding { name: "Ethernet".into(), index: 7, ipv4: Some(Ipv4Addr::new(192, 0, 2, 10)), ipv6: None };
        let target = TargetAddr::Ip("[2001:db8::1]:443".parse().unwrap());
        let refused = direct(Some(binding)).udp_session_to(&target).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(refused.to_string().contains("network adapter Ethernet"), "{refused}");
    }

    #[tokio::test]
    async fn a_stalled_lookup_times_out_but_keeps_its_slot_until_it_ends() {
        static ONE: Lookups = Lookups { slots: Semaphore::const_new(1), limit: Duration::from_millis(100) };
        let (answer, stalled) = std::sync::mpsc::channel::<()>();
        let error = look_up(&ONE, "stalled.example", 53, move |_, _| {
            let _ = stalled.recv();
            Ok(Vec::new())
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "looking up stalled.example timed out");

        // getaddrinfo is still running and holds the only slot: the next
        // lookup waits for it, and gives up in time without running.
        assert_eq!(ONE.slots.available_permits(), 0);
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        let error = look_up(&ONE, "next.example", 53, move |_, _| {
            flag.store(true, Ordering::SeqCst);
            Ok(Vec::new())
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("too many names are being looked up at once"), "{error}");
        assert!(!ran.load(Ordering::SeqCst), "it never got a slot");

        // Once the system answers, the slot is free again.
        answer.send(()).unwrap();
        timeout(Duration::from_secs(10), async {
            while ONE.slots.available_permits() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let found =
            look_up(&ONE, "later.example", 53, |_, port| Ok(vec![SocketAddr::from(([192, 0, 2, 1], port))])).await.unwrap();
        assert_eq!(found, vec![SocketAddr::from(([192, 0, 2, 1], 53))]);
    }

    #[tokio::test]
    async fn an_address_needs_no_lookup() {
        // No slot at all: anything that waited for one would time out.
        static NONE: Lookups = Lookups { slots: Semaphore::const_new(0), limit: Duration::from_millis(50) };
        let asked = |_: &str, _: u16| Err(io::Error::other("looked up"));
        assert_eq!(
            look_up(&NONE, "2001:db8::1", 443, asked).await.unwrap(),
            vec!["[2001:db8::1]:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(look_up(&NONE, "192.0.2.1", 53, asked).await.unwrap(), vec![SocketAddr::from(([192, 0, 2, 1], 53))]);
        assert_eq!(look_up(&NONE, "lists.example", 80, asked).await.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn the_service_looks_names_up_even_while_devices_hold_every_slot() {
        // Devices' traffic gets its own share; a proxy's server and list
        // downloads get the service's.
        assert!(std::ptr::eq(direct(None).lookups, &LOOKUPS));
        assert!(std::ptr::eq(Direct::for_service(EgressId::new("proxy")).lookups, &SERVICE_LOOKUPS));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = TargetAddr::Domain("localhost".into(), listener.local_addr().unwrap().port());
        // As when devices' slow names hold every slot of their share.
        static FULL: Lookups = Lookups { slots: Semaphore::const_new(0), limit: Duration::from_millis(100) };
        let devices = Direct { lookups: &FULL, ..direct(None) };
        let error = devices.connect_tcp(&server).await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("too many names are being looked up at once"), "{error}");
        let error = devices.udp_session().await.unwrap().send_to(b"x", &server).await.unwrap_err();
        assert!(error.to_string().contains("too many names are being looked up at once"), "{error}");

        // The service's share is untouched by them.
        static SERVICE: Lookups = Lookups { slots: Semaphore::const_new(1), limit: LOOKUP_TIMEOUT };
        let service = Direct { lookups: &SERVICE, ..direct(None) };
        service.connect_tcp(&server).await.unwrap();
        assert_eq!(SERVICE.slots.available_permits(), 1, "the slot comes back once the system answers");
    }

    /// One slot, as if the others were taken: what a test's lookups use.
    static ONE: Lookups = Lookups { slots: Semaphore::const_new(1), limit: LOOKUP_TIMEOUT };

    /// A proxy's way to its server that keeps the addresses `lookup` finds.
    fn to_proxy(lookup: SystemLookup) -> (Direct, Arc<Kept>) {
        let kept = Arc::new(Kept::new(lookup));
        (Direct { lookups: &ONE, kept: Some(kept.clone()), ..Direct::for_service(EgressId::new("proxy")) }, kept)
    }

    impl Kept {
        /// Makes every kept name due for a lookup.
        fn make_due(&self) {
            for name in self.names().values_mut() {
                name.due = Instant::now();
            }
        }

        fn due(&self, host: &str, port: u16) -> Instant {
            self.names()[&(host.to_owned(), port)].due
        }

        /// Waits for the lookups in the background to end.
        async fn refreshed(&self) {
            timeout(Duration::from_secs(5), async {
                while self.names().values().any(|name| name.refreshing) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn a_proxys_server_is_looked_up_once_for_many_connections() {
        static LOOKED_UP: AtomicUsize = AtomicUsize::new(0);
        fn here(_: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
            LOOKED_UP.fetch_add(1, Ordering::SeqCst);
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = TargetAddr::Domain("proxy.example".into(), listener.local_addr().unwrap().port());
        let proxy = Arc::new(to_proxy(here).0);
        let connections: Vec<_> = (0..20)
            .map(|_| {
                let (proxy, server) = (proxy.clone(), server.clone());
                tokio::spawn(async move { proxy.connect_tcp(&server).await.map(drop) })
            })
            .collect();
        for connection in connections {
            connection.await.unwrap().unwrap();
        }
        assert_eq!(LOOKED_UP.load(Ordering::SeqCst), 1, "those opened together waited for one lookup");
        proxy.connect_tcp(&server).await.unwrap();
        assert_eq!(LOOKED_UP.load(Ordering::SeqCst), 1);
        // The UDP relay named by host is reached by the kept addresses too.
        let relay = TargetAddr::Domain("proxy.example".into(), server.port());
        proxy.udp_session_to(&relay).await.unwrap().send_to(b"x", &relay).await.unwrap();
        assert_eq!(LOOKED_UP.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_proxys_server_is_looked_up_again_in_the_background_and_kept_while_that_fails() {
        static LOOKED_UP: AtomicUsize = AtomicUsize::new(0);
        static DOWN: AtomicBool = AtomicBool::new(false);
        fn resolver(_: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
            LOOKED_UP.fetch_add(1, Ordering::SeqCst);
            if DOWN.load(Ordering::SeqCst) {
                return Err(io::Error::other("the resolver is down"));
            }
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = TargetAddr::Domain("proxy.example".into(), port);
        let (proxy, kept) = to_proxy(resolver);
        proxy.connect_tcp(&server).await.unwrap();
        assert!(kept.due("proxy.example", port) > Instant::now() + KEEP_ADDRESSES_FOR - Duration::from_secs(10));

        // Due again while the resolver is down: the kept addresses are used,
        // and the lookup runs in the background.
        DOWN.store(true, Ordering::SeqCst);
        kept.make_due();
        proxy.connect_tcp(&server).await.unwrap();
        kept.refreshed().await;
        assert_eq!(LOOKED_UP.load(Ordering::SeqCst), 2);
        let next = kept.due("proxy.example", port);
        assert!(next > Instant::now() + LOOK_UP_AGAIN_AFTER - Duration::from_secs(10), "tried again soon");
        assert!(next < Instant::now() + KEEP_ADDRESSES_FOR - Duration::from_secs(10), "but not only minutes later");
        proxy.connect_tcp(&server).await.unwrap();
        assert_eq!(LOOKED_UP.load(Ordering::SeqCst), 2, "not at every connection meanwhile");

        // Back up: the next lookup refreshes them.
        DOWN.store(false, Ordering::SeqCst);
        kept.make_due();
        proxy.connect_tcp(&server).await.unwrap();
        kept.refreshed().await;
        assert_eq!(LOOKED_UP.load(Ordering::SeqCst), 3);
        assert!(kept.due("proxy.example", port) > Instant::now() + KEEP_ADDRESSES_FOR - Duration::from_secs(10));
    }

    #[tokio::test]
    async fn a_proxys_server_that_cannot_be_connected_to_is_looked_up_again() {
        let (_, kept) = to_proxy(|_, port| Ok(vec![SocketAddr::from(([192, 0, 2, 1], port))]));
        kept.addrs(&ONE, "proxy.example", 1080).await.unwrap();
        assert!(kept.due("proxy.example", 1080) > Instant::now());
        kept.failed("proxy.example", 1080);
        assert!(kept.due("proxy.example", 1080) <= Instant::now(), "it may have moved");
    }

    #[tokio::test]
    async fn connections_are_kept_alive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = direct(None).connect_to(listener.local_addr().unwrap()).await.unwrap();
        let socket = SockRef::from(&stream);
        assert!(socket.keepalive().unwrap());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!((socket.keepalive_time().unwrap(), socket.keepalive_interval().unwrap()), (KEEPALIVE_IDLE, KEEPALIVE_EVERY));
    }
}
