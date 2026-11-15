//! What devices may reach besides the internet: this computer, each other,
//! and the home network. The system's own rules (`captun_platform::reach`)
//! hold devices back on every network Captun shares; the routing engine
//! refuses the same destinations itself, for flows that reach it anyway.

use std::net::{IpAddr, Ipv4Addr};

use ipnet::Ipv4Net;
use captun_core::Config;
use captun_platform::{
    iface::Interface,
    reach::{self, LocalReach, MAX_OWN_ADDRESSES, ReachConfig},
};

/// The settings, read the way round the rules need them.
pub(crate) fn local_reach(config: &Config) -> LocalReach {
    LocalReach {
        this_computer: !config.network.block_host,
        each_other: !config.network.isolate_clients,
        home_network: !config.network.block_host_lan,
    }
}

/// A network Captun shares, as the rules need it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SharedNetwork<K> {
    pub(crate) key: K,
    /// OS name of its interface.
    pub(crate) interface: String,
    pub(crate) subnet: Ipv4Net,
    /// This computer's address on it.
    pub(crate) gateway: Ipv4Addr,
}

/// The port of Captun's web version, when the settings let devices on the
/// shared networks open it.
pub(crate) fn web_port(config: &Config) -> Option<u16> {
    config.web.port_for_devices()
}

/// The rules each shared network needs. The adapter's index always goes in
/// once the adapter is known: router advertisements and redirects from
/// devices are dropped on it whatever the settings. This computer's
/// addresses, and the web version's port (`web_port`, when devices may
/// open it), only go in when a rule uses them, so their changes do not make
/// the rules be put in again for nothing.
pub(crate) fn desired<K: Copy>(
    networks: &[SharedNetwork<K>],
    reach: LocalReach,
    web_port: Option<u16>,
    ifaces: &[Interface],
) -> Vec<(K, ReachConfig)> {
    let mut own: Vec<Ipv4Addr> = ifaces
        .iter()
        .filter(|i| !i.loopback)
        .flat_map(|i| i.ipv4.iter().copied())
        .filter(|a| !a.is_loopback() && !a.is_unspecified())
        .collect();
    own.sort_unstable();
    own.dedup();
    own.truncate(MAX_OWN_ADDRESSES);
    networks
        .iter()
        .map(|net| {
            // No name yet (Windows makes the hotspot's adapter as it starts):
            // no index, rather than whichever adapter has no name either.
            let named = |i: &&Interface| {
                !net.interface.is_empty()
                    && (i.name.eq_ignore_ascii_case(&net.interface) || i.system_name.eq_ignore_ascii_case(&net.interface))
            };
            let adapter = ifaces.iter().find(named);
            let if_index = adapter.map(|i| i.index);
            // The port also leads elsewhere (a router's container has no other).
            let also_way_out = adapter.is_some_and(|i| i.default_route || i.ipv4.iter().any(|a| !net.subnet.contains(a)));
            let config = ReachConfig {
                interface: net.interface.clone(),
                if_index,
                subnet: net.subnet,
                gateway: net.gateway,
                own_addresses: if reach.this_computer { Vec::new() } else { own.clone() },
                reach,
                also_way_out,
                // Open to them as a whole, this computer needs no door of its own.
                web_port: web_port.filter(|_| !reach.this_computer),
            };
            (net.key, config)
        })
        .collect()
}

/// What the routing engine refuses itself: a copy of the settings, the shared
/// networks and this computer's addresses, read for every new flow.
#[derive(Clone, Debug, Default)]
pub(crate) struct ReachView {
    networks: Vec<Ipv4Net>,
    own: Vec<IpAddr>,
    reach: Option<LocalReach>,
    /// The port of Captun's web version, when devices may open it.
    web_port: Option<u16>,
}

impl ReachView {
    pub(crate) fn new<K>(networks: &[SharedNetwork<K>], reach: LocalReach, web_port: Option<u16>, ifaces: &[Interface]) -> Self {
        let mut own: Vec<IpAddr> = ifaces
            .iter()
            .flat_map(|i| i.ipv4.iter().map(|a| IpAddr::V4(*a)).chain(i.ipv6.iter().map(|a| IpAddr::V6(*a))))
            .chain(networks.iter().map(|n| IpAddr::V4(n.gateway)))
            .collect();
        own.sort_unstable();
        own.dedup();
        Self { networks: networks.iter().map(|n| n.subnet).collect(), own, reach: Some(reach), web_port }
    }

    /// Whether `address` is one of this computer's own.
    pub(crate) fn is_own(&self, address: IpAddr) -> bool {
        self.own.contains(&address)
    }

    /// Whether `address` lies on a network Captun shares.
    pub(crate) fn shares(&self, address: IpAddr) -> bool {
        matches!(address, IpAddr::V4(v4) if self.networks.iter().any(|net| net.contains(&v4)))
    }

    /// Whether a device at `client` may not reach `destination`, over TCP
    /// at `tcp_port` when that is how. Devices outside every shared network
    /// (a phone on USB) follow the same settings.
    pub(crate) fn refuses(&self, client: IpAddr, destination: IpAddr, tcp_port: Option<u16>) -> bool {
        // An IPv4 address written as an IPv6 one (::ffff:192.168.1.50) is
        // that IPv4 address: a proxy's client can ask for it that way, and
        // some systems then connect over IPv4.
        let (client, destination) = (client.to_canonical(), destination.to_canonical());
        // Never this computer's loopback, whatever the settings: services
        // there trust that only this computer can reach them.
        if destination.is_loopback() || destination.is_unspecified() {
            return true;
        }
        let Some(reach) = self.reach else { return false };
        if self.own.contains(&destination) {
            // Kept off this computer, they may still be let through to
            // Captun's web version.
            let web_version = tcp_port.is_some() && tcp_port == self.web_port;
            return !reach.this_computer && !web_version;
        }
        if let (IpAddr::V4(client), IpAddr::V4(destination)) = (client, destination) {
            let shared = |address: &Ipv4Addr| self.networks.iter().any(|net| net.contains(address));
            // Two devices on one network Captun shares.
            if self.networks.iter().any(|net| net.contains(&client) && net.contains(&destination)) {
                return !reach.each_other;
            }
            // One of Captun's devices, asked for by a device on none of its
            // networks: a proxy server's client, a phone on USB. That is
            // devices reaching each other too; under "the home network"
            // instead, letting Captun's devices reach the home network would
            // let the home network reach into them through the proxy.
            if shared(&destination) && !shared(&client) {
                return !reach.each_other;
            }
        }
        reach::is_private(destination) && !reach.home_network
    }
}

#[cfg(test)]
mod tests {
    use captun_core::InterfaceKind;

    use super::*;

    fn iface(name: &str, index: u32, ipv4: &[&str]) -> Interface {
        Interface {
            index,
            name: name.into(),
            system_name: format!("{{{name}}}"),
            description: None,
            kind: InterfaceKind::Other,
            physical: true,
            mac: None,
            ipv4: ipv4.iter().map(|a| a.parse().unwrap()).collect(),
            ipv6: vec!["fe80::1".parse().unwrap()],
            up: true,
            loopback: false,
            has_gateway: false,
            gateway: None,
            default_route: false,
            speed_mbps: None,
        }
    }

    fn hotspot() -> SharedNetwork<u8> {
        SharedNetwork {
            key: 1,
            interface: "Local Area Connection* 2".into(),
            subnet: "192.168.137.0/24".parse().unwrap(),
            gateway: Ipv4Addr::new(192, 168, 137, 1),
        }
    }

    fn ifaces() -> Vec<Interface> {
        let mut lo = iface("Loopback", 1, &["127.0.0.1"]);
        lo.loopback = true;
        vec![lo, iface("Ethernet", 4, &["192.168.1.50"]), iface("Local Area Connection* 2", 17, &["192.168.137.1"])]
    }

    const ALL: LocalReach = LocalReach { this_computer: true, each_other: true, home_network: true };
    const NONE: LocalReach = LocalReach { this_computer: false, each_other: false, home_network: false };

    #[test]
    fn the_defaults_keep_devices_to_the_internet() {
        assert_eq!(local_reach(&Config::default()), NONE);
    }

    #[test]
    fn rules_carry_this_computers_addresses_only_when_they_use_them() {
        let closed = desired(&[hotspot()], NONE, None, &ifaces());
        let (key, config) = &closed[0];
        assert_eq!(*key, 1);
        assert_eq!(config.own_addresses, [Ipv4Addr::new(192, 168, 1, 50), Ipv4Addr::new(192, 168, 137, 1)], "no loopback");
        assert_eq!(config.if_index, Some(17), "found by the adapter's name");

        let open = desired(&[hotspot()], LocalReach { this_computer: true, ..NONE }, None, &ifaces());
        assert!(open[0].1.own_addresses.is_empty());
        // Router advertisements and redirects are dropped on the adapter
        // whatever the settings, so its index always goes in.
        assert_eq!(open[0].1.if_index, Some(17));
        assert_eq!(desired(&[hotspot()], ALL, None, &ifaces())[0].1.if_index, Some(17));
        // So a new address elsewhere changes nothing that needs putting in again.
        let mut more = ifaces();
        more.push(iface("VPN", 30, &["10.8.0.2"]));
        assert_eq!(desired(&[hotspot()], ALL, None, &more), desired(&[hotspot()], ALL, None, &ifaces()));
    }

    #[test]
    fn a_network_whose_adapter_has_no_name_yet_gets_no_index() {
        // Before the access point starts, Windows has not made its adapter.
        let starting = SharedNetwork { interface: String::new(), ..hotspot() };
        let mut nameless = ifaces();
        nameless.push(Interface { system_name: String::new(), ..iface("", 9, &[]) });
        let (_, config) = &desired(&[starting], NONE, None, &nameless)[0];
        assert_eq!(config.if_index, None);
        assert_eq!(config.subnet, hotspot().subnet, "held to the rules by its addresses all the same");
    }

    #[test]
    fn the_engine_refuses_what_the_settings_refuse() {
        let device: IpAddr = "192.168.137.23".parse().unwrap();
        let closed = ReachView::new(&[hotspot()], NONE, None, &ifaces());
        let open = ReachView::new(&[hotspot()], ALL, None, &ifaces());
        for (destination, refused_when_closed) in [
            ("192.168.137.1", true),  // this computer on the hotspot
            ("192.168.1.50", true),   // this computer at home
            ("fe80::1", true),        // this computer over IPv6
            ("192.168.137.40", true), // another device
            ("192.168.1.1", true),    // the router
            ("10.0.0.7", true),
            ("8.8.8.8", false),
            ("198.18.0.5", false),
            ("2606:4700::1111", false),
        ] {
            let destination: IpAddr = destination.parse().unwrap();
            assert_eq!(closed.refuses(device, destination, Some(443)), refused_when_closed, "{destination} closed");
            assert!(!open.refuses(device, destination, Some(443)), "{destination} open");
        }
        for loopback in ["127.0.0.1", "127.9.9.9", "::1", "0.0.0.0", "::", "::ffff:127.0.0.1", "::ffff:0.0.0.0"] {
            assert!(open.refuses(device, loopback.parse().unwrap(), Some(7373)), "{loopback} is never reachable");
        }
    }

    /// A proxy's client can write an IPv4 address as an IPv6 one. It is the
    /// same place, this computer's own addresses included.
    #[test]
    fn an_ipv4_address_written_as_ipv6_is_held_to_the_same_settings() {
        let device: IpAddr = "192.168.137.23".parse().unwrap();
        let written = |address: &str| -> IpAddr { format!("::ffff:{address}").parse().unwrap() };
        let closed = ReachView::new(&[hotspot()], NONE, None, &ifaces());
        for address in ["192.168.137.1", "192.168.1.50", "192.168.137.40", "192.168.1.1"] {
            assert!(closed.refuses(device, written(address), Some(443)), "{address}");
        }
        assert!(!closed.refuses(device, written("8.8.8.8"), Some(443)));
        // The home network open, this computer not: its own address is
        // still this computer, however it is written.
        let home = ReachView::new(&[hotspot()], LocalReach { home_network: true, ..NONE }, None, &ifaces());
        assert!(!home.refuses(device, written("192.168.1.1"), Some(443)));
        assert!(home.refuses(device, written("192.168.1.50"), Some(443)), "this computer, written as IPv6");
        assert!(home.refuses(device, "192.168.1.50".parse().unwrap(), Some(443)));
        // Devices on one shared network, each other's addresses written so.
        assert!(home.refuses(written("192.168.137.23"), written("192.168.137.40"), Some(443)));
        // And the web version's port is let through at this computer all the same.
        let web = ReachView::new(&[hotspot()], NONE, Some(7373), &ifaces());
        assert!(!web.refuses(device, written("192.168.137.1"), Some(7373)));
    }

    #[test]
    fn a_phone_on_usb_follows_the_same_settings() {
        let phone: IpAddr = "192.168.42.129".parse().unwrap();
        let closed = ReachView::new::<u8>(&[], NONE, None, &ifaces());
        assert!(closed.refuses(phone, "192.168.1.50".parse().unwrap(), Some(443)), "this computer");
        assert!(closed.refuses(phone, "192.168.1.1".parse().unwrap(), Some(443)), "the home network");
        assert!(!closed.refuses(phone, "1.1.1.1".parse().unwrap(), Some(443)));
        assert!(!ReachView::new::<u8>(&[], ALL, None, &ifaces()).refuses(phone, "192.168.1.1".parse().unwrap(), None));
    }

    /// A proxy server's client is on this computer's own network, not on one
    /// Captun shares. Reaching a device on one of those is devices reaching
    /// each other, whatever the home network may reach.
    #[test]
    fn a_device_on_none_of_captuns_networks_reaches_its_devices_only_as_devices_reach_each_other() {
        let neighbour: IpAddr = "192.168.1.7".parse().unwrap();
        let on_hotspot: IpAddr = "192.168.137.40".parse().unwrap();
        let home = LocalReach { home_network: true, ..NONE };
        let each_other = LocalReach { each_other: true, ..NONE };
        let view = |reach| ReachView::new(&[hotspot()], reach, None, &ifaces());
        assert!(view(NONE).refuses(neighbour, on_hotspot, Some(80)));
        assert!(view(home).refuses(neighbour, on_hotspot, Some(80)), "the home network let in is no way into Captun's devices");
        assert!(!view(home).refuses(neighbour, "192.168.1.1".parse().unwrap(), Some(80)), "while the home network itself is reached");
        assert!(!view(each_other).refuses(neighbour, on_hotspot, Some(80)));
        // However the address is written, and over UDP as well.
        assert!(view(home).refuses(neighbour, "::ffff:192.168.137.40".parse().unwrap(), None));
        // A phone on USB, likewise.
        let phone: IpAddr = "192.168.42.129".parse().unwrap();
        assert!(view(home).refuses(phone, on_hotspot, Some(443)));
        assert!(!view(each_other).refuses(phone, on_hotspot, Some(443)));
        // Devices on the hotspot itself are as they were.
        let device: IpAddr = "192.168.137.23".parse().unwrap();
        assert!(view(home).refuses(device, on_hotspot, Some(80)));
        assert!(!view(each_other).refuses(device, on_hotspot, Some(80)));
    }

    /// Devices kept off this computer may be let through to Captun's web
    /// version: that port alone, in the system's rules and in the engine.
    #[test]
    fn the_web_version_can_be_opened_to_devices_kept_off_this_computer() {
        let mut settings = Config::default();
        assert_eq!(web_port(&settings), None, "not unless asked for");
        settings.web.devices = true;
        assert_eq!(web_port(&settings), Some(7373));

        let closed = desired(&[hotspot()], NONE, Some(7373), &ifaces());
        assert_eq!(closed[0].1.web_port, Some(7373));
        // Open to them as a whole, this computer's rules do not change with it.
        let open = LocalReach { this_computer: true, ..NONE };
        assert_eq!(desired(&[hotspot()], open, Some(7373), &ifaces()), desired(&[hotspot()], open, None, &ifaces()));

        let device: IpAddr = "192.168.137.23".parse().unwrap();
        let phone: IpAddr = "192.168.42.129".parse().unwrap();
        let view = ReachView::new(&[hotspot()], NONE, Some(7373), &ifaces());
        for own in ["192.168.137.1", "192.168.1.50"] {
            let own: IpAddr = own.parse().unwrap();
            assert!(!view.refuses(device, own, Some(7373)), "the web version at {own}");
            assert!(!view.refuses(phone, own, Some(7373)), "from a phone on USB too");
            assert!(view.refuses(device, own, Some(445)), "nothing else at {own}");
            assert!(view.refuses(device, own, None), "and not the same port over UDP");
        }
        assert!(view.refuses(device, "192.168.1.1".parse().unwrap(), Some(7373)), "the router's port 7373 is not it");
        assert!(view.refuses(device, "127.0.0.1".parse().unwrap(), Some(7373)), "never this computer's loopback");
        let without = ReachView::new(&[hotspot()], NONE, None, &ifaces());
        assert!(without.refuses(device, "192.168.137.1".parse().unwrap(), Some(7373)));
    }

    #[test]
    fn before_any_settings_only_loopback_is_refused() {
        let view = ReachView::default();
        assert!(!view.refuses("192.168.137.23".parse().unwrap(), "192.168.1.1".parse().unwrap(), None));
        assert!(view.refuses("192.168.137.23".parse().unwrap(), "127.0.0.1".parse().unwrap(), None));
    }
}
