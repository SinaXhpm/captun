//! How much the engine takes on at once, and the count of what it, or a proxy
//! inbound, turned away for want of room.

use std::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use tracing::warn;

use crate::{dispatch::SourceKey, tcp, udp};

/// How many connections and flows the engine holds at once, over every
/// device and per device. The default is what every engine had before the
/// limits could be set: room for 4096 TCP connections and 4096 UDP flows,
/// a little under 1 GiB at most. A server sets them from what it has with
/// [`EngineLimits::scaled`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineLimits {
    /// TCP connections open, over every device.
    pub tcp: usize,
    /// Of them, those still in their handshake, so half-open ones never take
    /// the room of finished ones.
    pub tcp_opening: usize,
    /// One device's connections, and its handshakes in progress.
    pub tcp_per_device: usize,
    pub tcp_opening_per_device: usize,
    /// Connections that get big buffers, over every device. The rest get
    /// small ones.
    pub tcp_big: usize,
    /// UDP flows open, over every device, and one device's.
    pub udp: usize,
    pub udp_per_device: usize,
    /// Name lookups past the UDP caps, in a reserve of their own.
    pub dns_reserve: usize,
}

impl Default for EngineLimits {
    fn default() -> Self {
        Self {
            tcp: tcp::MAX_CONNECTIONS,
            tcp_opening: tcp::MAX_OPENING,
            tcp_per_device: tcp::MAX_CONNECTIONS_PER_DEVICE,
            tcp_opening_per_device: tcp::MAX_OPENING_PER_DEVICE,
            tcp_big: tcp::MAX_BIG,
            udp: udp::MAX_FLOWS,
            udp_per_device: udp::MAX_FLOWS_PER_DEVICE,
            dns_reserve: udp::DNS_RESERVE,
        }
    }
}

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
/// What one more TCP connection with small buffers costs: its buffers
/// (96 KiB), its relay's (32 KiB), and the outbound's socket, the task and
/// the books.
const TCP_COST: u64 = 160 * KIB;
/// What one more UDP flow costs: its two buffers (8 KiB), the outbound's
/// socket, the task and the books. Its queue is counted in [`FIXED_COST`].
const UDP_COST: u64 = 16 * KIB;
/// What does not grow with the counts: the big buffers' share over small
/// ones (1024 connections, 224 KiB each), every UDP queue (32 MiB), the big
/// UDP answer buffers (16 MiB) and the name lookups' reserve.
const FIXED_COST: u64 = 224 * MIB + 32 * MIB + 16 * MIB + 8 * MIB;
/// The fewest and the most connections, and flows, the scaled limits give.
const LEAST: u64 = 256;
const MOST: u64 = 65_536;

impl EngineLimits {
    /// Limits for a service that may use `memory` bytes in all (the
    /// computer's memory, or a container's limit) and hold `open_files`
    /// files and sockets at once (the soft limit, after it was raised).
    ///
    /// Each relayed connection or flow holds one socket, its outbound's. Three
    /// quarters of the files are the engine's, as many for TCP as for UDP and
    /// some for the lookups' reserve; the rest stay for the proxy server (two
    /// sockets a connection), DNS and the service's own files. Half the
    /// memory is the engine's. Connections past the default's get small
    /// buffers: the big ones stay at 1024 at most.
    ///
    /// One device may take a sixteenth of the engine, as by default (256 of
    /// 4096): a device can be an access point in router mode, all of whose
    /// devices are behind its one address, and still sixteen devices at
    /// their cap fill the engine, as before.
    pub fn scaled(memory: u64, open_files: u64) -> Self {
        let by_files = (open_files / 4).saturating_mul(3).saturating_mul(4) / 9;
        let by_memory = (memory / 2).saturating_sub(FIXED_COST) / (TCP_COST + UDP_COST);
        let each = usize::try_from(by_files.min(by_memory).clamp(LEAST, MOST)).unwrap_or(usize::MAX);
        let tcp_opening = (each / 4).max(tcp::MAX_OPENING_PER_DEVICE);
        Self {
            tcp: each,
            tcp_opening,
            tcp_per_device: (each / 16).max(tcp::MAX_CONNECTIONS_PER_DEVICE),
            tcp_opening_per_device: (tcp_opening / 16).max(tcp::MAX_OPENING_PER_DEVICE),
            tcp_big: (each / 4).min(tcp::MAX_BIG),
            udp: each,
            udp_per_device: (each / 16).max(udp::MAX_FLOWS_PER_DEVICE),
            dns_reserve: (each / 8).min(udp::DNS_RESERVE),
        }
    }
}

/// Why a new connection or flow was turned away for want of room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Full {
    /// The engine holds as many TCP connections as it may.
    Tcp,
    /// As many are being opened at once as it takes.
    TcpOpening,
    /// The device holds as many, or opens as many at once, as one may.
    TcpDevice,
    /// The engine holds as many UDP flows as it may.
    Udp,
    /// The device holds as many as one may.
    UdpDevice,
    /// The proxy server serves as many connections as it may.
    Proxy,
    /// The address has as many as one may.
    ProxyAddress,
    /// As many have not yet said where they go as the proxy server waits for.
    ProxyHandshakes,
    /// The address has as many of those as one may.
    ProxyAddressHandshakes,
}

const REASONS: usize = 9;

impl Full {
    /// Whether it turns away everyone's, not one device's or address's.
    fn everyone(self) -> bool {
        matches!(self, Self::Tcp | Self::TcpOpening | Self::Udp | Self::Proxy | Self::ProxyHandshakes)
    }
}

/// The log says one line per reason at most this often.
const SAY_EVERY: Duration = Duration::from_secs(60);

/// One reason's count, and when the log last said it.
#[derive(Debug, Default)]
struct Count {
    turned_away: AtomicU64,
    /// A [stamp](TurnAways::stamp); 0 for never.
    said_at: AtomicU64,
    /// The count when it was said.
    said_count: AtomicU64,
}

/// What the engine or a proxy inbound turned away, by reason, counted by
/// every task that turns one away; the log says each reason once a minute
/// at most.
#[derive(Debug)]
pub(crate) struct TurnAways {
    born: Instant,
    counts: [Count; REASONS],
    /// Stamps of the last turned away, and of the last that turned away
    /// everyone's.
    last: AtomicU64,
    last_full: AtomicU64,
}

impl Default for TurnAways {
    fn default() -> Self {
        Self { born: Instant::now(), counts: Default::default(), last: AtomicU64::new(0), last_full: AtomicU64::new(0) }
    }
}

impl TurnAways {
    /// Counts one turned away for `why`, and says so in the log unless it
    /// was said less than a minute ago. `about` names the device or address
    /// it was, or for the reasons that turn away everyone's, the limit.
    pub(crate) fn note(&self, why: Full, about: &dyn fmt::Display) {
        self.note_at(why, about, Instant::now());
    }

    /// [`note`](Self::note) at `now`; whether the log said it.
    fn note_at(&self, why: Full, about: &dyn fmt::Display, now: Instant) -> bool {
        let count = &self.counts[why as usize];
        let turned_away = count.turned_away.fetch_add(1, Ordering::Relaxed) + 1;
        let at = self.stamp(now);
        self.last.fetch_max(at, Ordering::Relaxed);
        if why.everyone() {
            self.last_full.fetch_max(at, Ordering::Relaxed);
        }
        let said = count.said_at.load(Ordering::Relaxed);
        let due = said == 0 || at.saturating_sub(said) >= SAY_EVERY.as_millis() as u64;
        if !due || count.said_at.compare_exchange(said, at, Ordering::Relaxed, Ordering::Relaxed).is_err() {
            return false;
        }
        let since = turned_away.saturating_sub(count.said_count.swap(turned_away, Ordering::Relaxed));
        say(why, about, since);
        true
    }

    /// `at` as milliseconds since these counts began, plus one, so 0 can
    /// stand for never.
    fn stamp(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.born).as_millis()).unwrap_or(u64::MAX - 1) + 1
    }

    fn instant(&self, stamp: u64) -> Option<Instant> {
        (stamp > 0).then(|| self.born + Duration::from_millis(stamp - 1))
    }

    pub(crate) fn snapshot(&self) -> TurnedAway {
        let count = |why: Full| self.counts[why as usize].turned_away.load(Ordering::Relaxed);
        TurnedAway {
            tcp_full: count(Full::Tcp),
            tcp_opening_full: count(Full::TcpOpening),
            tcp_device_full: count(Full::TcpDevice),
            udp_full: count(Full::Udp),
            udp_device_full: count(Full::UdpDevice),
            proxy_full: count(Full::Proxy),
            proxy_address_full: count(Full::ProxyAddress),
            proxy_handshakes_full: count(Full::ProxyHandshakes),
            proxy_address_handshakes_full: count(Full::ProxyAddressHandshakes),
            last: self.instant(self.last.load(Ordering::Relaxed)),
            last_full: self.instant(self.last_full.load(Ordering::Relaxed)),
        }
    }
}

/// The log's line for one reason; `since` were turned away for it since it
/// was last said.
fn say(why: Full, about: &dyn fmt::Display, since: u64) {
    match why {
        Full::Tcp => warn!(
            turned_away = since,
            "routing engine full: {about} connections are open, as many as it holds; new connections are refused until some close"
        ),
        Full::TcpOpening => warn!(
            turned_away = since,
            "routing engine full: {about} connections are being opened at once, as many as it takes; new connections are refused for now"
        ),
        Full::TcpDevice => warn!(
            turned_away = since,
            "new connections from {about} refused: as many are open, or being opened, as one device may have"
        ),
        Full::Udp => warn!(
            turned_away = since,
            "routing engine full: {about} UDP flows are open, as many as it holds; new ones are dropped until some end"
        ),
        Full::UdpDevice => {
            warn!(turned_away = since, "new UDP flows from {about} dropped: as many are open as one device may have")
        }
        Full::Proxy => warn!(
            turned_away = since,
            "proxy server full: {about} connections are open, as many as it serves; new ones are turned away"
        ),
        Full::ProxyAddress => warn!(
            turned_away = since,
            "proxy server: new connections from {about} turned away: as many are open as one address may have"
        ),
        Full::ProxyHandshakes => warn!(
            turned_away = since,
            "proxy server full: {about} connections have not said yet where they go, as many as it waits for; new ones are turned away"
        ),
        Full::ProxyAddressHandshakes => warn!(
            turned_away = since,
            "proxy server: new connections from {about} turned away: as many have not said yet where they go as one address may have"
        ),
    }
}

/// A budget, as the log names it.
pub(crate) struct Budget(pub(crate) SourceKey);

impl fmt::Display for Budget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            SourceKey::Device(mac) => write!(f, "the device {mac}"),
            SourceKey::Address(ip) => write!(f, "the device at {ip}"),
            SourceKey::Unlisted => f.write_str("devices not on the device list yet (they share one budget)"),
        }
    }
}

/// What the routing engine, or a proxy inbound, turned away for want of
/// room since it started, by reason (see
/// [`EngineHandle::turned_away`](crate::EngineHandle::turned_away)). The
/// engine's counts are of the proxy inbound's zero, and the other way round.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TurnedAway {
    /// New TCP connections the engine refused because it held as many as
    /// it may ([`EngineLimits::tcp`]),
    pub tcp_full: u64,
    /// because as many were being opened at once as it takes
    /// ([`EngineLimits::tcp_opening`]),
    pub tcp_opening_full: u64,
    /// or because their device held, or was opening, as many as one may.
    pub tcp_device_full: u64,
    /// New UDP flows the engine dropped because it held as many as it may,
    pub udp_full: u64,
    /// or because their device did.
    pub udp_device_full: u64,
    /// Connections the proxy inbound closed unread because it served as
    /// many as it may ([`InboundConfig::max_connections`](crate::InboundConfig::max_connections)),
    pub proxy_full: u64,
    /// because their address had as many as one may,
    pub proxy_address_full: u64,
    /// because as many had not said yet where they go as it waits for
    /// ([`InboundConfig::max_handshakes`](crate::InboundConfig::max_handshakes)),
    pub proxy_handshakes_full: u64,
    /// or because their address had as many of those as one may.
    pub proxy_address_handshakes_full: u64,
    /// When the last was turned away, for any reason.
    pub last: Option<Instant>,
    /// When the last was turned away for a reason that turns away
    /// everyone's, not one device's or address's: the engine, or the proxy
    /// server, was full.
    pub last_full: Option<Instant>,
}

impl TurnedAway {
    /// Everything turned away, whatever the reason.
    pub fn total(&self) -> u64 {
        self.tcp_full
            + self.tcp_opening_full
            + self.tcp_device_full
            + self.udp_full
            + self.udp_device_full
            + self.proxy_full
            + self.proxy_address_full
            + self.proxy_handshakes_full
            + self.proxy_address_handshakes_full
    }

    /// Whether everyone's new connections were turned away less than
    /// `within` ago: the engine or the proxy server is full.
    pub fn full_within(&self, within: Duration) -> bool {
        self.last_full.is_some_and(|at| at.elapsed() < within)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * MIB;

    #[test]
    fn the_default_limits_are_the_engines_old_fixed_ones() {
        let limits = EngineLimits::default();
        assert_eq!((limits.tcp, limits.tcp_opening, limits.tcp_per_device, limits.tcp_opening_per_device), (4096, 1024, 256, 64));
        assert_eq!((limits.tcp_big, limits.udp, limits.udp_per_device, limits.dns_reserve), (1024, 4096, 256, 512));
    }

    #[test]
    fn scaled_limits_follow_the_open_files_and_the_memory() {
        // A server: 16 GiB, 65 536 open files. The files decide.
        let server = EngineLimits::scaled(16 * GIB, 65_536);
        assert_eq!(server.tcp, 21_845);
        assert_eq!((server.udp, server.dns_reserve), (21_845, 512));
        // Every connection and flow holds one socket: a quarter of the files
        // stay for the rest of the service.
        assert!(server.tcp + server.udp + server.dns_reserve <= 65_536 / 4 * 3);
        // Past the default's, connections get small buffers.
        assert_eq!(server.tcp_big, 1024);
        // One device may take a sixteenth, as by default.
        assert_eq!((server.tcp_per_device, server.udp_per_device), (1365, 1365));
        assert_eq!((server.tcp_opening, server.tcp_opening_per_device), (5461, 341));

        // The same files with 4 GiB: the memory decides, and the buffers fit
        // in half of it.
        let small = EngineLimits::scaled(4 * GIB, 65_536);
        assert!(small.tcp < server.tcp && small.tcp > 4096, "{small:?}");
        let most = small.tcp as u64 * TCP_COST + small.udp as u64 * UDP_COST + FIXED_COST;
        assert!(most <= 2 * GIB, "{most} bytes");

        // About 2 GiB gives about the default.
        let usual = EngineLimits::scaled(2 * GIB, 65_536);
        assert!((3500..=4500).contains(&usual.tcp), "{usual:?}");
        assert_eq!((usual.tcp_per_device, usual.udp_per_device), (usual.tcp / 16, usual.udp / 16));

        // Linux's default 1024 open files: fewer than by default, so the
        // engine refuses, and says so, rather than run out of sockets.
        let few_files = EngineLimits::scaled(16 * GIB, 1024);
        assert_eq!((few_files.tcp, few_files.udp), (341, 341));
        assert_eq!(few_files.dns_reserve, 42);
        assert!(few_files.tcp + few_files.udp + few_files.dns_reserve <= 1024 / 4 * 3);
        assert_eq!(few_files.tcp_big, 85);

        // Never fewer than 256 each, and never more than 65 536.
        let tiny = EngineLimits::scaled(64 * MIB, 64);
        assert_eq!((tiny.tcp, tiny.udp, tiny.tcp_per_device, tiny.udp_per_device), (256, 256, 256, 256));
        let huge = EngineLimits::scaled(u64::MAX, u64::MAX);
        assert_eq!((huge.tcp, huge.udp, huge.tcp_big, huge.dns_reserve), (65_536, 65_536, 1024, 512));
    }

    #[test]
    fn turned_away_is_counted_by_reason_and_said_once_a_minute() {
        let counts = TurnAways::default();
        let start = counts.born;
        assert_eq!(counts.snapshot(), TurnedAway::default());

        assert!(counts.note_at(Full::TcpDevice, &"the device at 10.0.0.5", start), "the first is said");
        assert!(!counts.note_at(Full::TcpDevice, &"the device at 10.0.0.5", start + Duration::from_secs(30)));
        // Another reason is said on its own.
        assert!(counts.note_at(Full::Udp, &4096, start + Duration::from_secs(30)));
        assert!(!counts.note_at(Full::TcpDevice, &"the device at 10.0.0.6", start + Duration::from_secs(59)));
        assert!(counts.note_at(Full::TcpDevice, &"the device at 10.0.0.6", start + Duration::from_secs(61)), "a minute later");

        let seen = counts.snapshot();
        assert_eq!((seen.tcp_device_full, seen.udp_full, seen.tcp_full), (4, 1, 0));
        assert_eq!(seen.total(), 5);
        assert_eq!(seen.last, Some(start + Duration::from_secs(61)));
        // Only the engine being full counts as full for everyone.
        assert_eq!(seen.last_full, Some(start + Duration::from_secs(30)));
    }

    #[test]
    fn full_means_everyones_turned_away_lately() {
        let counts = TurnAways::default();
        counts.note(Full::ProxyAddress, &"10.0.0.5");
        assert!(!counts.snapshot().full_within(Duration::from_secs(10)), "one address is not everyone");
        counts.note(Full::Proxy, &4096);
        let seen = counts.snapshot();
        assert!(seen.full_within(Duration::from_secs(10)));
        assert_eq!((seen.proxy_full, seen.proxy_address_full), (1, 1));
    }

    #[test]
    fn a_budget_is_named_in_plain_words() {
        let mac = captun_core::MacAddr::new([0x02, 0, 0, 0, 0, 5]);
        assert_eq!(Budget(SourceKey::Device(mac)).to_string(), "the device 02:00:00:00:00:05");
        assert_eq!(Budget(SourceKey::Address([10, 0, 0, 5].into())).to_string(), "the device at 10.0.0.5");
        assert!(Budget(SourceKey::Unlisted).to_string().starts_with("devices not on the device list yet"));
    }
}
