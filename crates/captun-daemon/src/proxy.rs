//! The proxy server (`proxy.enabled`): devices and programs that name this
//! computer as their proxy, SOCKS5 or HTTP, get the internet through Captun
//! without joining a network it shares.
//!
//! Each connection is decided exactly as one from a shared network is:
//!
//! - **Whose it is.** The device at the address it comes from, by its
//!   hardware address where the system's neighbor table knows it (a device
//!   on one of this computer's networks), so it is the same device in the
//!   device list whichever way it comes, with its own rules, outbound,
//!   limits, pause and allowance. Programs on this computer are one device,
//!   [`THIS_COMPUTER`]. An address the table cannot know (across a router)
//!   stands for a device of its own.
//! - **A name it asks for** (most do, where a device on a shared network
//!   looks the name up and asks for the address) is looked up as that
//!   device's own lookups are: Captun's DNS, with its blocklist, the
//!   device's rules and its outbound. The connection is then decided by the
//!   address the name leads to, so rules by address apply, and a name that
//!   leads to this computer or the home network is held to "what devices
//!   can reach" like any address.
//! - **Where it may go** is the same call the routing engine makes
//!   ([`engine_glue::forward_for`]).
//!
//! It listens on every network of this computer (or on this computer
//! alone, `proxy.other_devices`), never answers an address from across a
//! router, and on Windows starts only once the firewall is open for it
//! (`crate::door`), so the system never asks about it. Devices that use it
//! are in the device list while they do ([`Hub::proxy_clients`]).

use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use captun_core::{
    Config, EgressId, MacAddr, ObservedClient, Secret, TargetAddr,
    config::{DnsConfig, ProxyConfig},
};
use captun_dns::{Addresses, DnsHandler, DnsRoute, DnsRouter, DnsSettings};
use captun_engine::{
    Dispatcher, EngineHandle, FlowAction, FlowRecord, FlowRequest, Forward, InboundConfig, InboundLogin, InboundProtocols,
    Opening, Resolve, Resolving, serve_inbound,
};
use captun_ipc::{ProxyAddress, ProxyState, ProxyStatus};
use captun_platform::{iface::Interface, listen_firewall::DoorKind};
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::{
    dns,
    door::{FirewallDoor, Standing},
    engine_glue,
    hub::{Hub, lock},
    local_access::ReachView,
    local_dns::LocalDns,
    tether,
};

/// The device every program on this computer is, to the proxy server.
pub(crate) const THIS_COMPUTER: MacAddr = MacAddr::new([0x02, 0xca, 0x97, 0x00, 0x00, 0x01]);
/// How it is named in the device list until it is given another name.
const THIS_COMPUTER_NAME: &str = "This computer";

/// How long after it could not listen the port is tried again.
const RETRY: Duration = Duration::from_secs(10);
/// How long a device counts as using the proxy server after its last
/// connection was opened, or its last open one ended.
const ONLINE_FOR_MS: u64 = 2 * 60 * 1000;
/// How long after that its address is remembered at all.
const KEPT_FOR_MS: u64 = 10 * 60 * 1000;
/// The most addresses remembered: more than a network of this computer's
/// has devices.
const MAX_CLIENTS: usize = 4096;
/// How often the neighbor table is looked at again for an address it does
/// not have yet, and how many times: a device on one of this computer's
/// networks that just connected is in the system's table, and in a reading
/// of it taken since, which there is by then.
const IDENTIFY_STEP: Duration = Duration::from_millis(100);
const IDENTIFY_TRIES: u32 = 7;

/// What the listener is made from: it is made anew when any of it changes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Listen {
    port: u16,
    other_devices: bool,
    socks5: bool,
    http: bool,
    login: Option<(String, Secret)>,
}

impl Listen {
    /// What the settings ask for, when they ask for a proxy server.
    fn wanted(proxy: &ProxyConfig) -> Option<Self> {
        proxy.enabled.then(|| Self {
            port: proxy.port,
            other_devices: proxy.other_devices,
            socks5: proxy.socks5,
            http: proxy.http,
            login: proxy.username.clone().zip(proxy.password.clone()),
        })
    }

    /// Where it listens: every network of this computer, or this computer
    /// alone. Tests never listen beyond this computer, where the system's
    /// firewall would ask about them.
    fn address(&self) -> SocketAddr {
        let everywhere = self.other_devices && !cfg!(test);
        SocketAddr::new(IpAddr::V4(if everywhere { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST }), self.port)
    }
}

struct Running {
    listen: Listen,
    inbound: EngineHandle,
}

struct Failed {
    listen: Listen,
    why: String,
    at: Instant,
}

/// One address the proxy server was used from.
#[derive(Clone, Copy, Debug)]
struct Client {
    mac: MacAddr,
    /// Made up from the address, for want of a hardware address.
    stand_in: bool,
    /// When it last opened a connection, or was last seen to have one open.
    last_ms: u64,
}

/// Who uses the proxy server, by the address they come from.
#[derive(Debug, Default)]
struct Clients {
    by_addr: HashMap<IpAddr, Client>,
    /// How many devices the last look found using it.
    online: usize,
}

impl Clients {
    /// Notes a connection from `address`, which is `mac`'s.
    fn seen(&mut self, address: IpAddr, mac: MacAddr, now_ms: u64) {
        let room = self.by_addr.len() < MAX_CLIENTS;
        match self.by_addr.get_mut(&address) {
            Some(client) if client.mac == mac => client.last_ms = now_ms,
            // Another device than was thought: the hardware address of one
            // that went by its address until the neighbor table had it.
            Some(client) => *client = Client { mac, stand_in: false, last_ms: now_ms },
            None if room => {
                self.by_addr.insert(address, Client { mac, stand_in: false, last_ms: now_ms });
            }
            None => {}
        }
    }

    /// The device made up for `address`, if one was.
    fn stand_in_at(&self, address: IpAddr) -> Option<MacAddr> {
        self.by_addr.get(&address).filter(|client| client.stand_in).map(|client| client.mac)
    }

    /// Makes up a device for `address`, and remembers it while there is
    /// room: with none, its connections are refused, as an unknown
    /// device's are.
    fn stand_in_for(&mut self, address: IpAddr, now_ms: u64) -> MacAddr {
        let mac = stand_in(address);
        if self.by_addr.contains_key(&address) || self.by_addr.len() < MAX_CLIENTS {
            self.by_addr.insert(address, Client { mac, stand_in: true, last_ms: now_ms });
        }
        mac
    }
}

/// The hardware address that stands for the device at `address` where the
/// system cannot tell one: the same for the same address, locally
/// administered so it never passes for a real adapter's.
fn stand_in(address: IpAddr) -> MacAddr {
    tether::phone_mac_from_serial(&format!("proxy client {address}"))
}

/// Routes the queries a proxy client sends a DNS server itself, which
/// Captun's answers while "make devices use Captun's DNS" is on
/// (`Hub::proxy_dns_for`): as the device the proxy tells the client to be.
/// The lookups the proxy makes for names it is asked for name their device
/// themselves. Holds the hub weakly: its DNS lives in the hub.
struct ProxyQueries(Weak<Hub>);

impl DnsRouter for ProxyQueries {
    fn route(&self, client: IpAddr, name: &str) -> Option<DnsRoute> {
        let hub = self.0.upgrade()?;
        let mac = hub.proxy_device(client)?;
        dns::route_for(&hub, mac, name)
    }
}

/// The settings the lookups made for proxy clients run with: Captun's DNS
/// as it is set, or, with it turned off, plain lookups through each
/// device's outbound (no blocking, no answers of its own), as for devices
/// whose traffic Captun carries.
pub(crate) fn dns_for_proxies(config: &Config) -> DnsConfig {
    let mut dns = config.dns.clone();
    if !dns.enabled {
        dns.blocklist.clear();
        dns.overrides.clear();
    }
    dns
}

pub(crate) struct ProxyServer {
    /// Serializes [`Hub::reconcile_proxy`].
    ctl: tokio::sync::Mutex<()>,
    /// The firewall's way in for other devices.
    door: FirewallDoor,
    running: Mutex<Option<Running>>,
    /// Why it is not running, for the settings it was tried with.
    failed: Mutex<Option<Failed>>,
    /// This computer's addresses other devices can enter, as last read.
    addresses: Mutex<Vec<ProxyAddress>>,
    clients: Mutex<Clients>,
    /// What looks up the names proxies are asked for: the proxy server's
    /// clients' and a phone's on USB. Made when first asked, with the DNS
    /// settings then in force, which it follows ([`Self::follow_dns`]).
    names: Mutex<Option<Arc<DnsHandler>>>,
}

impl ProxyServer {
    /// For the service: the system's firewall.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn system() -> Self {
        Self::new(FirewallDoor::system(DoorKind::ProxyServer))
    }

    /// For tests: no firewall is touched.
    #[cfg(test)]
    pub(crate) fn untouched() -> Self {
        Self::new(FirewallDoor::untouched(DoorKind::ProxyServer))
    }

    fn new(door: FirewallDoor) -> Self {
        Self {
            ctl: tokio::sync::Mutex::new(()),
            door,
            running: Mutex::new(None),
            failed: Mutex::new(None),
            addresses: Mutex::new(Vec::new()),
            clients: Mutex::new(Clients::default()),
            names: Mutex::new(None),
        }
    }

    /// What looks names up for proxy clients, made on first use.
    fn names(&self, hub: &Arc<Hub>) -> io::Result<Arc<DnsHandler>> {
        let mut names = lock(&self.names);
        if let Some(handler) = &*names {
            return Ok(handler.clone());
        }
        let settings = DnsSettings::from_config(&dns_for_proxies(&hub.config()))
            .map_err(|e| io::Error::other(format!("the DNS settings were rejected: {e}")))?;
        let handler = Arc::new(DnsHandler::new(settings, Arc::new(ProxyQueries(Arc::downgrade(hub))), Some(dns::observer(hub))));
        *names = Some(handler.clone());
        Ok(handler)
    }

    /// Gives those lookups the DNS settings of `config`, which just changed.
    pub(crate) fn follow_dns(&self, config: &Config) {
        let Some(handler) = lock(&self.names).clone() else { return };
        match DnsSettings::from_config(&dns_for_proxies(config)) {
            Ok(settings) => handler.update_settings(settings),
            Err(e) => warn!("DNS settings rejected: {e}"),
        }
    }

    /// The devices in the device list for having used the proxy server.
    pub(crate) fn users(&self) -> HashSet<MacAddr> {
        lock(&self.clients).by_addr.values().map(|client| client.mac).collect()
    }
}

/// This computer's addresses another device can enter as its proxy: those
/// on its own networks, without the ones on networks Captun shares, whose
/// devices are kept off this computer and need no proxy.
fn own_addresses(adapters: &[Interface], reach: &ReachView) -> Vec<ProxyAddress> {
    captun_platform::iface::lan_addresses(adapters)
        .into_iter()
        .filter(|(address, _)| !reach.shares(IpAddr::V4(*address)))
        .map(|(address, adapter)| ProxyAddress {
            address: IpAddr::V4(address),
            adapter: adapter.name.clone(),
            kind: adapter.kind,
            main: adapter.default_route,
        })
        .collect()
}

/// Why the proxy server could not listen on `port`, in plain words.
fn cannot_listen(port: u16, e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::AddrInUse => format!("Port {port} is used by another program on this computer. Choose another port."),
        io::ErrorKind::PermissionDenied => format!("The system does not let Captun use port {port}. Choose another port."),
        _ => format!("Captun could not listen on port {port}: {e}"),
    }
}

/// What turns the request of a proxy's client into where its connection
/// goes, before the connection is decided (`captun_engine::Resolve`): tells
/// whose it is, and looks a name up as that device's own lookups are.
/// `device`: the one device every connection of the inbound is (a phone on
/// USB); `None`: the device at the address each comes from.
pub(crate) fn resolver(hub: &Arc<Hub>, device: Option<MacAddr>) -> Resolve {
    let hub = Arc::downgrade(hub);
    Arc::new(move |client: IpAddr, asked: TargetAddr| -> Resolving {
        let hub = hub.clone();
        Box::pin(async move {
            let Some(hub) = hub.upgrade() else { return Err(io::Error::other("the service is stopping")) };
            let device = match device {
                Some(device) => device,
                None => {
                    let device = hub.proxy_identify(client).await;
                    // In the device list from its first request on, whatever
                    // becomes of it: a device that waits to be let in has to
                    // be seen there to be let in, and one that only asks for
                    // names is refused here, before any flow is decided.
                    lock(&hub.proxy.clients).seen(client.to_canonical(), device, hub.now_ms());
                    device
                }
            };
            hub.address_for(device, client, asked).await
        })
    })
}

impl Hub {
    /// Brings the proxy server in line with the settings: opens the
    /// firewall for it and starts it, starts it anew when what it listens
    /// with changed (which ends the connections let in before), stops it.
    /// Cheap when nothing changed: called on every settings change and by
    /// the monitor, which also tries again what failed.
    pub(crate) async fn reconcile_proxy(self: &Arc<Self>) {
        self.reconcile_proxy_at(Instant::now()).await;
    }

    async fn reconcile_proxy_at(self: &Arc<Self>, now: Instant) {
        let proxy = &self.proxy;
        let _guard = proxy.ctl.lock().await;
        let wanted = Listen::wanted(&self.config().proxy);
        // The firewall first: the port is listened on only once other
        // devices can reach it, so the system never asks about it.
        proxy.door.reconcile(wanted.as_ref().filter(|listen| listen.other_devices).map(|listen| listen.port)).await;
        let addresses = match &wanted {
            Some(listen) if listen.other_devices => {
                own_addresses(&captun_platform::iface::list_async().await, &self.reach_view())
            }
            _ => Vec::new(),
        };
        *lock(&proxy.addresses) = addresses;

        let stale = {
            let mut running = lock(&proxy.running);
            let as_wanted = match (running.as_ref(), wanted.as_ref()) {
                (Some(runs), Some(listen)) => runs.listen == *listen && runs.inbound.is_running(),
                (None, None) => true,
                _ => false,
            };
            if as_wanted {
                return;
            }
            running.take()
        };
        if let Some(stale) = stale {
            // Until it has stopped: its port is free again, and the
            // connections it let in under the settings before are over.
            stale.inbound.stopped().await;
            info!("the proxy server stopped");
        }
        let Some(listen) = wanted else {
            *lock(&proxy.failed) = None;
            *lock(&proxy.clients) = Clients::default();
            return;
        };
        if listen.other_devices && proxy.door.standing() != Standing::Open(listen.port) {
            return;
        }
        // Tried lately with these settings: not at every tick of the monitor.
        let lately = |failed: &Failed| failed.listen == listen && now.saturating_duration_since(failed.at) < RETRY;
        if lock(&proxy.failed).as_ref().is_some_and(lately) {
            return;
        }
        match self.listen_for_proxies(&listen).await {
            Ok(inbound) => {
                info!(port = listen.port, other_devices = listen.other_devices, "the proxy server is running");
                *lock(&proxy.running) = Some(Running { listen, inbound });
                *lock(&proxy.failed) = None;
            }
            Err(why) => {
                let mut failed = lock(&proxy.failed);
                // Said once per problem, not at every retry.
                if failed.as_ref().is_none_or(|before| before.listen != listen || before.why != why) {
                    warn!(port = listen.port, "the proxy server could not start: {why}");
                }
                *failed = Some(Failed { listen, why, at: now });
            }
        }
    }

    async fn listen_for_proxies(self: &Arc<Self>, listen: &Listen) -> Result<EngineHandle, String> {
        let listener = TcpListener::bind(listen.address()).await.map_err(|e| cannot_listen(listen.port, &e))?;
        let mut config = InboundConfig::for_network();
        config.protocols = InboundProtocols { socks5: listen.socks5, http: listen.http };
        config.login = listen.login.as_ref().map(|(username, password)| InboundLogin::new(username.as_str(), password.expose()));
        // Never a device from across a router, whatever the firewall lets through.
        config.accepts = Some(Arc::new(|from: IpAddr| from.is_loopback() || captun_platform::reach::is_private(from)));
        config.resolve = Some(resolver(self, None));
        let dispatcher: Arc<dyn Dispatcher> = Arc::new(ProxyDispatcher(Arc::downgrade(self)));
        Ok(serve_inbound(listener, config, dispatcher, self.meter.clone(), self.flows.clone()))
    }

    /// Stops the proxy server and closes the firewall to it, when the
    /// service stops.
    pub(crate) async fn stop_proxy(&self) {
        let _guard = self.proxy.ctl.lock().await;
        let running = lock(&self.proxy.running).take();
        if let Some(running) = running {
            running.inbound.stopped().await;
        }
        self.proxy.door.close().await;
        lock(&self.proxy.names).take();
    }

    /// How the proxy server stands, for the pages.
    pub(crate) fn proxy_status(&self) -> ProxyStatus {
        let Some(listen) = Listen::wanted(&self.config().proxy) else { return ProxyStatus::default() };
        let proxy = &self.proxy;
        let (running, full) = lock(&proxy.running)
            .as_ref()
            .filter(|runs| runs.listen == listen && runs.inbound.is_running())
            .map_or((false, false), |runs| (true, runs.inbound.turned_away().full_within(crate::hub::FULL_SHOWN_FOR)));
        let failure = lock(&proxy.failed).as_ref().filter(|failed| failed.listen == listen).map(|failed| failed.why.clone());
        let (state, error) = match (running, failure, proxy.door.standing()) {
            (true, ..) => (ProxyState::Running, None),
            (false, Some(why), _) => (ProxyState::Failed, Some(why)),
            (false, None, Standing::Failed(_, why)) if listen.other_devices => {
                (ProxyState::Failed, Some(format!("Windows Firewall could not be opened for it ({why}). Captun keeps trying.")))
            }
            _ => (ProxyState::Starting, None),
        };
        ProxyStatus {
            state,
            port: Some(listen.port),
            error,
            addresses: lock(&proxy.addresses).clone(),
            devices: lock(&proxy.clients).online,
            full,
        }
    }

    /// The device a proxy connection from `address` is, from memory:
    /// this computer itself; else the device the neighbor table or the
    /// device list has there; else the one made up for an address neither
    /// can know ([`Self::proxy_identify`]). `None`: not told yet.
    pub(crate) fn proxy_device(&self, address: IpAddr) -> Option<MacAddr> {
        let address = address.to_canonical();
        if address.is_loopback() || self.reach_view().is_own(address) {
            return Some(THIS_COMPUTER);
        }
        self.neighbor_at(address)
            .or_else(|| self.device_at(address))
            .or_else(|| lock(&self.proxy.clients).stand_in_at(address))
    }

    /// Tells whose a proxy connection from `address` is, before it is
    /// decided. An address the neighbor table does not have yet is looked
    /// for in it for a moment longer: a device that just connected from one
    /// of this computer's networks is in the next reading, and must be
    /// itself (blocked, say), never a newcomer. An address still not there
    /// is across a router, where no hardware address shows: it stands for a
    /// device of its own from then on.
    async fn proxy_identify(&self, address: IpAddr) -> MacAddr {
        let address = address.to_canonical();
        if let Some(mac) = self.proxy_device(address) {
            return mac;
        }
        if cfg!(any(windows, target_os = "linux")) && address.is_ipv4() {
            for _ in 0..IDENTIFY_TRIES {
                self.refresh_neighbors();
                tokio::time::sleep(IDENTIFY_STEP).await;
                if let Some(mac) = self.proxy_device(address) {
                    return mac;
                }
            }
        }
        lock(&self.proxy.clients).stand_in_for(address, self.now_ms())
    }

    /// Where a connection `device` asked a proxy for goes: an address as it
    /// is, a name by the address the device's own lookup of it gives.
    async fn address_for(self: &Arc<Self>, device: MacAddr, client: IpAddr, asked: TargetAddr) -> io::Result<TargetAddr> {
        let TargetAddr::Domain(name, port) = asked else { return Ok(asked) };
        // Always this computer's loopback, which nothing reaches through
        // Captun: nobody needs asking.
        let bare = name.trim_end_matches('.');
        if bare == "localhost" || bare.ends_with(".localhost") {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "this computer itself is not reached through its proxy"));
        }
        let names = self.proxy.names(self)?;
        // `None`: the device is not let in, and gets no answer but the
        // blocklist's and the names given addresses here.
        let route = dns::route_for(self, device, &name);
        match names.addresses(&name, client, route.as_ref()).await {
            Addresses::Found(found) => match found.first() {
                Some(address) => {
                    // The connection that follows is this name's, whatever
                    // it says of itself or not: the rules about names go by
                    // it when the connection names none (`engine_glue`).
                    if route.is_some() {
                        self.learn_name(device, &name, &found);
                    }
                    Ok(TargetAddr::Ip(SocketAddr::new(*address, port)))
                }
                None => Err(io::Error::new(io::ErrorKind::NotFound, format!("{name} has no address"))),
            },
            Addresses::Blocked => Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{name} is blocked for this device"))),
            Addresses::None => Err(io::Error::new(io::ErrorKind::NotFound, format!("{name} has no address"))),
            Addresses::Failed => Err(io::Error::other(format!("{name} could not be looked up"))),
        }
    }

    /// Whether a proxy client's connection to `destination` is answered by
    /// Captun's DNS: a DNS server, while "make devices use Captun's DNS"
    /// (`dns.enforce`) is on, as for devices on the hotspot.
    fn proxy_answers_dns(&self, destination: &TargetAddr) -> bool {
        const DNS_PORT: u16 = 53;
        matches!(destination, TargetAddr::Ip(address) if address.port() == DNS_PORT) && self.config().dns.enforce
    }

    /// Captun's DNS for a proxy client's connection to `destination`, when
    /// it answers it (`Self::proxy_answers_dns`).
    fn proxy_dns_for(self: &Arc<Self>, destination: &TargetAddr) -> Option<Arc<DnsHandler>> {
        if !self.proxy_answers_dns(destination) {
            return None;
        }
        self.proxy.names(self).ok()
    }

    /// The devices using the proxy server, as observed clients for the
    /// monitor: those that opened a connection in the last minutes or have
    /// one open. Also forgets the addresses not heard from for long.
    pub(crate) fn proxy_clients(&self) -> Vec<ObservedClient> {
        self.proxy_clients_at(self.now_ms())
    }

    fn proxy_clients_at(&self, now_ms: u64) -> Vec<ObservedClient> {
        let mut clients = lock(&self.proxy.clients);
        for client in clients.by_addr.values_mut() {
            // A connection still open is use, however long ago it was opened.
            if self.meter.snapshot(&client.mac).is_some_and(|traffic| traffic.active_flows > 0) {
                client.last_ms = now_ms;
            }
        }
        clients.by_addr.retain(|_, client| now_ms.saturating_sub(client.last_ms) < KEPT_FOR_MS);
        let mut observed: Vec<ObservedClient> = Vec::new();
        for (address, client) in &clients.by_addr {
            if now_ms.saturating_sub(client.last_ms) >= ONLINE_FOR_MS {
                continue;
            }
            match observed.iter_mut().find(|device| device.mac == client.mac) {
                Some(device) => device.addrs.push(*address),
                None => observed.push(ObservedClient {
                    mac: client.mac,
                    addrs: vec![*address],
                    hostname: (client.mac == THIS_COMPUTER).then(|| THIS_COMPUTER_NAME.to_owned()),
                }),
            }
        }
        // In one order every time, so the device list sees no change in it.
        for device in &mut observed {
            device.addrs.sort_unstable();
        }
        observed.sort_unstable_by_key(|device| device.mac);
        clients.online = observed.len();
        observed
    }
}

/// Decides the proxy server's connections: each as its device's, the way
/// the hotspot dispatcher decides a shared device's.
pub(crate) struct ProxyDispatcher(Weak<Hub>);

impl Dispatcher for ProxyDispatcher {
    fn needs_domain(&self) -> bool {
        self.0.upgrade().is_some_and(|hub| hub.policy().needs_domain())
    }

    fn dispatch(&self, request: &FlowRequest<'_>) -> FlowAction {
        self.dispatch_device(request).0
    }

    fn dispatch_device(&self, request: &FlowRequest<'_>) -> (FlowAction, Option<MacAddr>) {
        let Some(hub) = self.0.upgrade() else { return (FlowAction::Drop, None) };
        // Told before the connection was served (`resolver`). An address
        // nobody could be told for is refused, as an unknown device's is.
        let Some(mac) = hub.proxy_device(request.client_ip) else { return (FlowAction::Reject, None) };
        lock(&hub.proxy.clients).seen(request.client_ip.to_canonical(), mac, hub.now_ms());
        // A DNS server, while devices are to use Captun's DNS: Captun's
        // answers, each query decided by itself, as on the hotspot.
        if let Some(handler) = hub.proxy_dns_for(request.destination) {
            let outbound = Arc::new(LocalDns::new(handler, request.client_ip));
            return (FlowAction::Forward(Forward { client: Some(mac), outbound, down_kbps: None, up_kbps: None }), Some(mac));
        }
        if engine_glue::refused_locally(&hub, request) {
            return (FlowAction::Reject, Some(mac));
        }
        (engine_glue::forward_for(&hub, mac, request), Some(mac))
    }

    fn still_allowed(&self, request: &FlowRequest<'_>, device: Option<MacAddr>, outbound: &EgressId) -> bool {
        // Gone with the hub: the proxy server is stopping anyway.
        let Some(hub) = self.0.upgrade() else { return true };
        // Captun's DNS decides each query by itself.
        if hub.proxy_answers_dns(request.destination) {
            return true;
        }
        match device {
            Some(mac) => !engine_glue::refused_locally(&hub, request) && engine_glue::still_forwarded(&hub, mac, request, outbound),
            None => false,
        }
    }

    fn records(&self, client_ip: IpAddr) -> bool {
        self.0.upgrade().is_some_and(|hub| engine_glue::records(&hub, || hub.proxy_device(client_ip)))
    }

    fn record(
        &self,
        request: &FlowRequest<'_>,
        opening: Opening<'_>,
        action: &FlowAction,
        device: Option<MacAddr>,
    ) -> Option<Box<dyn FlowRecord>> {
        let hub = self.0.upgrade()?;
        let device = device.or_else(|| hub.proxy_device(request.client_ip));
        engine_glue::record_flow(&hub, request, opening, action, device)
    }
}

#[cfg(test)]
mod tests {
    use captun_core::{
        InterfaceKind,
        config::{DnsOverride, Protocol},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::{broadcast, mpsc},
    };

    use super::*;

    /// Everything goes out through "upstream" (an HTTP proxy the tests stand
    /// in for) unless a device says otherwise.
    const SETTINGS: &str = r#"
        [network]
        default_egress = "upstream"

        [[egress]]
        id = "upstream"
        type = "http"
        server = "WAY_OUT"
        udp = "block"

        [[egress]]
        id = "direct"
        type = "direct"

        [[client]]
        mac = "02:00:00:00:00:02"
        state = "blocked"

        [[client]]
        mac = "02:00:00:00:00:03"
        state = "approved"
        egress = "direct"

        [[rule]]
        domains = ["blocked.example", "ruled.example"]
        action = "reject"
    "#;

    /// The test devices' hardware addresses, 02:00:00:00:00:nn.
    const fn device(n: u8) -> MacAddr {
        MacAddr::new([0x02, 0, 0, 0, 0, n])
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// An HTTP proxy that stands in for the way out: it tells where each
    /// connection asked to go, then echoes.
    async fn way_out() -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let (asked, received) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let asked = asked.clone();
                tokio::spawn(async move {
                    let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
                    while !head.ends_with(b"\r\n\r\n") {
                        if stream.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    let line = String::from_utf8_lossy(&head).lines().next().unwrap_or_default().to_owned();
                    let _ = asked.send(line);
                    if stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.is_err() {
                        return;
                    }
                    let (mut from, mut to) = stream.split();
                    let _ = tokio::io::copy(&mut from, &mut to).await;
                });
            }
        });
        (at, received)
    }

    /// A port nothing listens on right now.
    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    fn settings(way_out: SocketAddr) -> Config {
        let mut config = Config::from_toml(&SETTINGS.replace("WAY_OUT", &way_out.to_string())).unwrap();
        config.proxy.enabled = true;
        config.proxy.port = free_port();
        // Names the tests ask for, so that none is asked of a DNS server.
        let named = |name: &str, address: &str| DnsOverride { domain: name.parse().unwrap(), addrs: vec![ip(address)] };
        config.dns.overrides = vec![
            named("site.test", "203.0.113.7"),
            named("here.test", "127.0.0.1"),
            named("printer.test", "192.168.1.9"),
            named("ruled.example", "203.0.113.8"),
        ];
        config.dns.blocklist = vec!["ads.test".parse().unwrap()];
        config
    }

    async fn set_config(hub: &Arc<Hub>, config: Config) {
        hub.handle(captun_ipc::Request::SetConfig(Box::new(config))).await.unwrap();
    }

    fn hub_of(config: Config) -> Arc<Hub> {
        let (events, _) = broadcast::channel(16);
        Hub::new(None, config, captun_platform::default_backend(), events, None)
    }

    /// A hub whose proxy server runs, and where it listens.
    async fn hub_with_proxy(config: Config) -> (Arc<Hub>, SocketAddr) {
        let hub = hub_of(config);
        hub.reconcile_proxy().await;
        assert_eq!(hub.proxy_status().state, ProxyState::Running, "{:?}", hub.proxy_status());
        let at = SocketAddr::from((Ipv4Addr::LOCALHOST, hub.config().proxy.port));
        (hub, at)
    }

    /// Reads an HTTP answer's head.
    async fn head(c: &mut TcpStream) -> String {
        let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
        while !head.ends_with(b"\r\n\r\n") {
            c.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        String::from_utf8(head).unwrap()
    }

    /// Asks the proxy server for `to` with CONNECT; the first line of its answer.
    async fn connect(proxy: SocketAddr, to: &str, more: &str) -> (TcpStream, String) {
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(format!("CONNECT {to} HTTP/1.1\r\n{more}\r\n").as_bytes()).await.unwrap();
        let answer = head(&mut c).await;
        (c, answer.lines().next().unwrap_or_default().to_owned())
    }

    /// Whether what `c` sends comes back.
    async fn carries(c: &mut TcpStream) -> bool {
        if c.write_all(b"ping").await.is_err() {
            return false;
        }
        let mut back = [0u8; 4];
        let read = tokio::time::timeout(Duration::from_secs(2), c.read_exact(&mut back)).await;
        matches!(read, Ok(Ok(_))) && &back == b"ping"
    }

    /// Whether the proxy server closed `c` within two seconds.
    async fn closed(c: &mut TcpStream) -> bool {
        let mut buf = [0u8; 16];
        matches!(tokio::time::timeout(Duration::from_secs(2), c.read(&mut buf)).await, Ok(Ok(0) | Err(_)))
    }

    #[tokio::test]
    async fn a_program_on_this_computer_gets_out_through_the_proxy_server() {
        let (way_out, mut asked) = way_out().await;
        let (hub, proxy) = hub_with_proxy(settings(way_out)).await;
        let status = hub.proxy_status();
        assert_eq!((status.state, status.port, status.error), (ProxyState::Running, Some(proxy.port()), None));

        // As an HTTP proxy, to an address.
        let (mut c, answer) = connect(proxy, "203.0.113.9:443", "").await;
        assert_eq!(answer, "HTTP/1.1 200 Connection Established");
        assert!(carries(&mut c).await);
        assert_eq!(asked.recv().await.unwrap(), "CONNECT 203.0.113.9:443 HTTP/1.1");

        // As a SOCKS5 proxy, to a name: looked up here, as the device's own
        // lookups are, and the way out is asked for the address.
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut picked = [0u8; 2];
        c.read_exact(&mut picked).await.unwrap();
        assert_eq!(picked, [0x05, 0x00]);
        let mut request = vec![0x05, 0x01, 0x00, 0x03, 9];
        request.extend_from_slice(b"site.test");
        request.extend_from_slice(&443u16.to_be_bytes());
        c.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        c.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x00);
        assert!(carries(&mut c).await);
        assert_eq!(asked.recv().await.unwrap(), "CONNECT 203.0.113.7:443 HTTP/1.1");

        // It is this computer's, in the device list, while it lasts.
        let listed = hub.proxy_clients();
        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].mac, listed[0].hostname.as_deref()), (THIS_COMPUTER, Some("This computer")));
        assert_eq!(listed[0].addrs, [ip("127.0.0.1")]);
        assert_eq!(hub.proxy_status().devices, 1);
        lock(&hub.registry).apply_snapshot(&listed, hub.now_ms());
        let views = hub.client_views();
        let view = views.iter().find(|view| view.mac == THIS_COMPUTER).unwrap();
        assert!(view.online && view.via_proxy, "{view:?}");
        assert_eq!(view.traffic.active_flows, 2);
    }

    #[tokio::test]
    async fn names_are_held_to_the_blocklist_the_rules_and_what_devices_can_reach() {
        let (way_out, mut asked) = way_out().await;
        let (_hub, proxy) = hub_with_proxy(settings(way_out)).await;

        // The DNS blocklist, and a rule that blocks a name: said at once.
        for name in ["ads.test:443", "sub.ads.test:443", "blocked.example:443"] {
            let (_c, answer) = connect(proxy, name, "").await;
            assert_eq!(answer, "HTTP/1.1 403 Forbidden", "{name}");
        }
        for name in ["localhost:8080", "LocalHost.:8080", "app.localhost:80"] {
            let (_c, answer) = connect(proxy, name, "").await;
            assert_eq!(answer, "HTTP/1.1 403 Forbidden", "{name}");
        }
        // A name that leads to this computer itself, or into the home
        // network, and one a rule is against that is given its address
        // here: closed, and nothing goes out for it.
        for name in ["here.test:8080", "printer.test:80", "ruled.example:443"] {
            let (mut c, _answer) = connect(proxy, name, "").await;
            assert!(closed(&mut c).await, "{name} was carried");
        }
        // So are the addresses themselves.
        for address in ["127.0.0.1:8080", "192.168.1.9:80", "[::1]:8080", "[::ffff:127.0.0.1]:8080", "[::ffff:192.168.1.9]:80"] {
            let (mut c, answer) = connect(proxy, address, "").await;
            assert_eq!(answer, "HTTP/1.1 200 Connection Established");
            assert!(closed(&mut c).await, "{address} was carried");
        }
        // A plain request is told the same way.
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(b"GET http://ads.test/ HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(head(&mut c).await.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(asked.try_recv().is_err(), "something went out");

        // What is allowed still goes.
        let (mut c, _answer) = connect(proxy, "site.test:80", "").await;
        assert!(carries(&mut c).await);
        assert_eq!(asked.recv().await.unwrap(), "CONNECT 203.0.113.7:80 HTTP/1.1");
    }

    #[tokio::test]
    async fn a_device_that_has_to_be_let_in_first_is_listed_from_its_first_request() {
        let (way_out, mut asked) = way_out().await;
        let mut config = settings(way_out);
        config.network.quarantine_new_clients = true;
        let (hub, proxy) = hub_with_proxy(config.clone()).await;

        // Nothing goes out for it, asked by name or by address ...
        let (_c, answer) = connect(proxy, "elsewhere.example:443", "").await;
        assert_eq!(answer, "HTTP/1.1 403 Forbidden");
        // ... but it is in the device list, where it can be let in.
        let listed = hub.proxy_clients();
        assert_eq!(listed.iter().map(|client| client.mac).collect::<Vec<_>>(), [THIS_COMPUTER]);
        lock(&hub.registry).apply_snapshot(&listed, hub.now_ms());
        let waiting = hub.client_views().into_iter().find(|view| view.mac == THIS_COMPUTER).unwrap();
        assert!(waiting.online && waiting.via_proxy && waiting.state == captun_core::ClientState::Pending, "{waiting:?}");
        // (A name given its address here is answered to anyone, as a sign-in
        // page's would be; the connection to it is still not carried.)
        for to in ["203.0.113.9:443", "site.test:443"] {
            let (mut c, _answer) = connect(proxy, to, "").await;
            assert!(closed(&mut c).await, "{to}: a device that is not let in was carried");
        }
        assert!(asked.try_recv().is_err(), "something went out");

        // Let in, it goes out like any other.
        config.client_mut(THIS_COMPUTER).state = captun_core::ClientState::Approved;
        set_config(&hub, config).await;
        let (mut c, answer) = connect(proxy, "site.test:443", "").await;
        assert_eq!(answer, "HTTP/1.1 200 Connection Established");
        assert!(carries(&mut c).await);
        assert_eq!(asked.recv().await.unwrap(), "CONNECT 203.0.113.7:443 HTTP/1.1");
    }

    /// A DNS query for `name` (type A, id 0x4242) as sent over TCP: its
    /// length first.
    fn dns_query(name: &str) -> Vec<u8> {
        let mut query = vec![0x42, 0x42, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        let mut sent = (query.len() as u16).to_be_bytes().to_vec();
        sent.extend_from_slice(&query);
        sent
    }

    /// The answer to it, without its length.
    async fn dns_answer(c: &mut TcpStream) -> Vec<u8> {
        let mut len = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut len)).await.expect("no answer in time").unwrap();
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len))];
        c.read_exact(&mut answer).await.unwrap();
        answer
    }

    /// "Make devices use Captun's DNS": a DNS server asked through the proxy
    /// is answered by Captun's, as for devices on the hotspot; without it, a
    /// DNS server is a destination like any other.
    #[tokio::test]
    async fn with_devices_held_to_captuns_dns_a_dns_server_asked_through_the_proxy_is_captuns() {
        let (way_out, mut asked) = way_out().await;
        let mut config = settings(way_out);
        config.dns.enforce = true;
        let (hub, proxy) = hub_with_proxy(config.clone()).await;

        let (mut c, answer) = connect(proxy, "203.0.113.53:53", "").await;
        assert_eq!(answer, "HTTP/1.1 200 Connection Established");
        c.write_all(&dns_query("site.test")).await.unwrap();
        let answer = dns_answer(&mut c).await;
        assert_eq!(&answer[..2], &[0x42, 0x42]);
        assert!(answer.windows(4).any(|w| w == [203, 0, 113, 7]), "Captun's answer for site.test: {answer:?}");
        // Its blocklist too, on the same connection.
        c.write_all(&dns_query("ads.test")).await.unwrap();
        let blocked = dns_answer(&mut c).await;
        assert!(!blocked.windows(4).any(|w| w == [203, 0, 113, 7]), "{blocked:?}");
        assert!(asked.try_recv().is_err(), "a query went out");
        // The device's lookups are its own: the proxy remembers what it asked.
        assert!(hub.proxy.users().contains(&THIS_COMPUTER));

        config.dns.enforce = false;
        set_config(&hub, config).await;
        let (mut c, _answer) = connect(proxy, "203.0.113.53:53", "").await;
        assert!(carries(&mut c).await);
        assert_eq!(asked.recv().await.unwrap(), "CONNECT 203.0.113.53:53 HTTP/1.1");
    }

    fn decide(hub: &Arc<Hub>, from: &str, to: &str) -> (FlowAction, Option<MacAddr>) {
        let destination: TargetAddr = to.parse().unwrap();
        ProxyDispatcher(Arc::downgrade(hub)).dispatch_device(&FlowRequest {
            client_ip: ip(from),
            protocol: Protocol::Tcp,
            destination: &destination,
            domain: None,
        })
    }

    fn way(action: &FlowAction) -> Option<String> {
        match action {
            FlowAction::Forward(forward) => Some(forward.outbound.id().to_string()),
            FlowAction::Drop | FlowAction::Reject => None,
        }
    }

    #[tokio::test]
    async fn each_device_on_the_network_is_decided_as_itself() {
        let (way_out, _asked) = way_out().await;
        let hub = hub_of(settings(way_out));
        hub.neighbors().give([
            (ip("10.123.45.51"), device(1)),
            (ip("10.123.45.52"), device(2)),
            (ip("10.123.45.53"), device(3)),
        ]);

        // A device nobody has settings for: let in, the default way out.
        let (action, named) = decide(&hub, "10.123.45.51", "203.0.113.9:443");
        assert_eq!((way(&action).as_deref(), named), (Some("upstream"), Some(device(1))));
        // A blocked one stays blocked whichever way it comes.
        let (action, named) = decide(&hub, "10.123.45.52", "203.0.113.9:443");
        assert_eq!((way(&action), named), (None, Some(device(2))));
        // One with an outbound of its own goes out through it.
        let (action, named) = decide(&hub, "10.123.45.53", "203.0.113.9:443");
        assert_eq!((way(&action).as_deref(), named), (Some("direct"), Some(device(3))));
        // An address nobody was told for is refused.
        let (action, named) = decide(&hub, "10.123.45.99", "203.0.113.9:443");
        assert!(matches!(action, FlowAction::Reject) && named.is_none(), "{action:?}");

        // This computer and the home network stay closed to them, as to the
        // devices on a network Captun shares.
        for to in ["127.0.0.1:445", "192.168.1.1:80", "10.0.0.5:22", "[::1]:80", "0.0.0.0:80"] {
            let (action, named) = decide(&hub, "10.123.45.51", to);
            assert!(matches!(action, FlowAction::Reject), "{to}: {action:?}");
            assert_eq!(named, Some(device(1)));
        }
        // Each is in the device list by its own hardware address.
        let listed = hub.proxy_clients();
        assert_eq!(listed.iter().map(|client| client.mac).collect::<Vec<_>>(), [device(1), device(2), device(3)]);
        assert_eq!(listed[0].addrs, [ip("10.123.45.51")]);
        assert_eq!(listed[0].hostname, None);
        assert_eq!(hub.proxy.users(), HashSet::from([device(1), device(2), device(3)]));

        // An open connection ends when its device may no longer go that way.
        let dispatcher = ProxyDispatcher(Arc::downgrade(&hub));
        let destination: TargetAddr = "203.0.113.9:443".parse().unwrap();
        let request =
            FlowRequest { client_ip: ip("10.123.45.53"), protocol: Protocol::Tcp, destination: &destination, domain: None };
        assert!(dispatcher.still_allowed(&request, Some(device(3)), &EgressId::new("direct")));
        assert!(!dispatcher.still_allowed(&request, Some(device(3)), &EgressId::new("upstream")));
        assert!(!dispatcher.still_allowed(&request, Some(device(2)), &EgressId::new("upstream")));
        assert!(!dispatcher.still_allowed(&request, None, &EgressId::new("direct")));
    }

    #[tokio::test]
    async fn whose_a_connection_is_goes_by_the_hardware_address_where_there_is_one() {
        let (way_out, _asked) = way_out().await;
        let hub = hub_of(settings(way_out));
        hub.neighbors().give([(ip("10.123.45.51"), device(1))]);

        // Programs on this computer, however they reach it.
        for own in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(hub.proxy_device(ip(own)), Some(THIS_COMPUTER), "{own}");
        }
        if let Some(own) = captun_platform::iface::list().iter().filter(|a| !a.loopback).find_map(|a| a.ipv4.first().copied()) {
            assert_eq!(hub.proxy_device(IpAddr::V4(own)), Some(THIS_COMPUTER), "{own}");
        }
        // A device on one of this computer's networks.
        assert_eq!(hub.proxy_device(ip("10.123.45.51")), Some(device(1)));
        assert_eq!(hub.proxy_identify(ip("::ffff:10.123.45.51")).await, device(1));

        // An address the neighbor table does not have: nobody, until it was
        // looked for there. Then it stands for a device of its own, the
        // same one every time, which no adapter could be.
        let far = ip("10.20.30.40");
        assert_eq!(hub.proxy_device(far), None);
        let made_up = hub.proxy_identify(far).await;
        assert!(made_up.is_locally_administered() && !made_up.is_multicast());
        assert_eq!(hub.proxy_device(far), Some(made_up));
        assert_eq!(hub.proxy_identify(far).await, made_up);
        assert_ne!(hub.proxy_identify(ip("10.20.30.41")).await, made_up);
        assert_eq!(stand_in(far), made_up);

        // Its hardware address, once the table has it, is who it is.
        hub.neighbors().give([(far, device(7))]);
        assert_eq!(hub.proxy_device(far), Some(device(7)));
        let (action, named) = decide(&hub, "10.20.30.40", "203.0.113.9:443");
        assert_eq!((way(&action).as_deref(), named), (Some("upstream"), Some(device(7))));
        assert!(hub.proxy.users().contains(&device(7)) && !hub.proxy.users().contains(&made_up));
    }

    #[tokio::test]
    async fn a_device_is_listed_while_it_uses_the_proxy_server() {
        let (way_out, _asked) = way_out().await;
        let hub = hub_of(settings(way_out));
        hub.neighbors().give([(ip("10.123.45.51"), device(1))]);
        let now = hub.now_ms();
        decide(&hub, "10.123.45.51", "203.0.113.9:443");
        decide(&hub, "127.0.0.1", "203.0.113.9:443");

        let listed = hub.proxy_clients_at(now + 1000);
        assert_eq!(listed.len(), 2);
        assert_eq!(hub.proxy_status().devices, 2);
        // The same every time, so the device list sees no change in it.
        assert_eq!(hub.proxy_clients_at(now + 2000), listed);

        // No connection for a while: no longer shown as using it.
        let later = now + ONLINE_FOR_MS + 5000;
        assert!(hub.proxy_clients_at(later).is_empty());
        assert_eq!(hub.proxy_status().devices, 0);
        assert_eq!(hub.proxy.users().len(), 2, "still remembered");
        // One more connection, and it is back.
        lock(&hub.proxy.clients).seen(ip("10.123.45.51"), device(1), later);
        let back = hub.proxy_clients_at(later + 1000);
        assert_eq!(back.iter().map(|client| client.mac).collect::<Vec<_>>(), [device(1)]);
        // Not heard from for long: forgotten.
        assert!(hub.proxy_clients_at(later + KEPT_FOR_MS + 5000).is_empty());
        assert!(hub.proxy.users().is_empty());
    }

    #[tokio::test]
    async fn the_proxy_server_follows_its_settings() {
        let (way_out, _asked) = way_out().await;
        let mut config = settings(way_out);
        config.proxy.enabled = false;
        let hub = hub_of(config.clone());
        hub.reconcile_proxy().await;
        assert_eq!(hub.proxy_status(), ProxyStatus::default(), "off until asked for");

        // A port another program holds: said in plain words, and tried again
        // now and then, not at every tick of the monitor.
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        config.proxy.enabled = true;
        config.proxy.port = held.local_addr().unwrap().port();
        let port = config.proxy.port;
        set_config(&hub, config.clone()).await;
        let start = Instant::now();
        hub.reconcile_proxy_at(start).await;
        let status = hub.proxy_status();
        assert_eq!((status.state, status.port), (ProxyState::Failed, Some(port)));
        assert_eq!(status.error.as_deref(), Some(format!("Port {port} is used by another program on this computer. Choose another port.").as_str()));
        drop(held);
        hub.reconcile_proxy_at(start + Duration::from_secs(3)).await;
        assert_eq!(hub.proxy_status().state, ProxyState::Failed, "tried again too soon");
        hub.reconcile_proxy_at(start + RETRY + Duration::from_secs(1)).await;
        assert_eq!(hub.proxy_status().state, ProxyState::Running);
        let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let (mut open, answer) = connect(proxy, "203.0.113.9:443", "").await;
        assert_eq!(answer, "HTTP/1.1 200 Connection Established");
        assert!(carries(&mut open).await);

        // A name and password are asked for from now on: the connections
        // let in without them end, and new ones have to give them.
        config.proxy.username = Some("sara".into());
        config.proxy.password = Some(Secret::new("open sesame"));
        set_config(&hub, config.clone()).await;
        hub.reconcile_proxy().await;
        assert_eq!(hub.proxy_status().state, ProxyState::Running);
        assert!(closed(&mut open).await, "a connection outlived the settings it was let in under");
        let (_c, answer) = connect(proxy, "203.0.113.9:443", "").await;
        assert_eq!(answer, "HTTP/1.1 407 Proxy Authentication Required");
        let (mut c, answer) = connect(proxy, "203.0.113.9:443", "Proxy-Authorization: Basic c2FyYTpvcGVuIHNlc2FtZQ==\r\n").await;
        assert_eq!(answer, "HTTP/1.1 200 Connection Established");
        assert!(carries(&mut c).await);

        // Only one kind of proxy: the other is not answered.
        config.proxy.http = false;
        set_config(&hub, config.clone()).await;
        hub.reconcile_proxy().await;
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(b"CONNECT 203.0.113.9:443 HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(closed(&mut c).await);

        // Turned off: the port is free again, and nobody is listed.
        config.proxy.enabled = false;
        set_config(&hub, config).await;
        hub.reconcile_proxy().await;
        assert_eq!(hub.proxy_status(), ProxyStatus::default());
        assert!(hub.proxy.users().is_empty());
        drop(std::net::TcpListener::bind(proxy).expect("the port is still held"));

        // Running when the service stops: stopped with it.
        let (hub, proxy) = hub_with_proxy(settings(way_out)).await;
        hub.stop_proxy().await;
        drop(std::net::TcpListener::bind(proxy).expect("the port is still held"));
    }

    #[test]
    fn other_devices_are_given_this_computers_addresses_on_its_own_networks() {
        let adapter = |name: &str, kind: InterfaceKind, addresses: &[&str], main: bool| Interface {
            index: 1,
            name: name.into(),
            system_name: format!("{{{name}}}"),
            description: None,
            kind,
            physical: true,
            mac: None,
            ipv4: addresses.iter().map(|a| a.parse().unwrap()).collect(),
            ipv6: Vec::new(),
            up: true,
            loopback: false,
            has_gateway: main,
            gateway: None,
            default_route: main,
            speed_mbps: None,
        };
        let mut unplugged = adapter("Ethernet 2", InterfaceKind::Ethernet, &["192.168.50.2"], false);
        unplugged.up = false;
        let mut loopback = adapter("Loopback", InterfaceKind::Loopback, &["127.0.0.1"], false);
        loopback.loopback = true;
        let adapters = [
            loopback,
            adapter("Ethernet", InterfaceKind::Ethernet, &["10.0.0.5", "169.254.7.7"], false),
            // Facing the internet: never given out.
            adapter("Mobile", InterfaceKind::Mobile, &["203.0.113.50"], false),
            adapter("Wi-Fi", InterfaceKind::Wifi, &["192.168.1.5"], true),
            unplugged,
            // The hotspot's own network, whose devices need no proxy.
            adapter("Local Area Connection* 2", InterfaceKind::Virtual, &["192.168.137.1"], false),
        ];
        let hotspot = crate::local_access::SharedNetwork {
            key: 1u8,
            interface: "Local Area Connection* 2".into(),
            subnet: "192.168.137.0/24".parse().unwrap(),
            gateway: Ipv4Addr::new(192, 168, 137, 1),
        };
        let reach = ReachView::new(&[hotspot], crate::local_access::local_reach(&Config::default()), None, &adapters);
        let given: Vec<(String, String, bool)> = own_addresses(&adapters, &reach)
            .into_iter()
            .map(|address| (address.address.to_string(), address.adapter, address.main))
            .collect();
        // The one this computer's own internet comes through first.
        assert_eq!(given, [("192.168.1.5".to_owned(), "Wi-Fi".to_owned(), true), ("10.0.0.5".to_owned(), "Ethernet".to_owned(), false)]);
    }

    #[test]
    fn what_keeps_it_from_listening_is_said_in_plain_words() {
        let taken = cannot_listen(7374, &io::Error::from(io::ErrorKind::AddrInUse));
        assert_eq!(taken, "Port 7374 is used by another program on this computer. Choose another port.");
        let kept = cannot_listen(7374, &io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(kept, "The system does not let Captun use port 7374. Choose another port.");
        assert!(cannot_listen(7374, &io::Error::other("no buffer space")).starts_with("Captun could not listen on port 7374: "));
    }

    #[test]
    fn with_captuns_dns_off_lookups_for_proxy_clients_are_plain() {
        let mut config = Config::default();
        config.dns.blocklist = vec!["ads.test".parse().unwrap()];
        config.dns.overrides = vec![DnsOverride { domain: "site.test".parse().unwrap(), addrs: vec![ip("203.0.113.7")] }];
        config.dns.enabled = true;
        assert_eq!(dns_for_proxies(&config), config.dns);
        config.dns.enabled = false;
        let plain = dns_for_proxies(&config);
        assert!(plain.blocklist.is_empty() && plain.overrides.is_empty());
        assert_eq!(plain.upstreams, config.dns.upstreams);
    }
}
