//! The names a phone on USB asks its proxy for. Its system proxy points at
//! Captun (`Hub::tether`), so it asks for a name where a device on a shared
//! network would look the name up and ask for the address.
//!
//! Each name is looked up as that device's own lookups are: Captun's DNS,
//! with its blocklist, the device's rules and its outbound. The connection
//! is then decided by the address the name leads to, so rules by address
//! apply, and a name that leads to this computer or the home network is held
//! to "what devices can reach" like any address.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

use captun_core::{Config, MacAddr, TargetAddr, config::DnsConfig};
use captun_dns::{Addresses, DnsHandler, DnsRoute, DnsRouter, DnsSettings};
use captun_engine::{Resolve, Resolving};
use tracing::warn;

use crate::{
    dns,
    hub::{Hub, lock},
};

/// The lookups here name their device themselves
/// ([`DnsHandler::addresses`]). Nobody sends this handler queries of its
/// own, and any that came would be refused.
struct NoQueries;

impl DnsRouter for NoQueries {
    fn route(&self, _client: IpAddr, _name: &str) -> Option<DnsRoute> {
        None
    }
}

/// The settings these lookups run with: Captun's DNS as it is set, or, with
/// it turned off, plain lookups through each device's outbound (no blocking,
/// no answers of its own), as for devices whose traffic Captun carries.
pub(crate) fn dns_for_inbound(config: &Config) -> DnsConfig {
    let mut dns = config.dns.clone();
    if !dns.enabled {
        dns.blocklist.clear();
        dns.overrides.clear();
    }
    dns
}

/// What looks the names up. It is made when first asked, with the DNS
/// settings then in force, which it follows ([`Self::follow_dns`]).
#[derive(Default)]
pub(crate) struct InboundNames(Mutex<Option<Arc<DnsHandler>>>);

impl InboundNames {
    fn handler(&self, hub: &Arc<Hub>) -> io::Result<Arc<DnsHandler>> {
        let mut handler = lock(&self.0);
        if let Some(handler) = &*handler {
            return Ok(handler.clone());
        }
        let settings = DnsSettings::from_config(&dns_for_inbound(&hub.config()))
            .map_err(|e| io::Error::other(format!("the DNS settings were rejected: {e}")))?;
        let made = Arc::new(DnsHandler::new(settings, Arc::new(NoQueries), Some(dns::observer(hub))));
        *handler = Some(made.clone());
        Ok(made)
    }

    /// Gives the lookups the DNS settings of `config`, which just changed.
    pub(crate) fn follow_dns(&self, config: &Config) {
        let Some(handler) = lock(&self.0).clone() else { return };
        match DnsSettings::from_config(&dns_for_inbound(config)) {
            Ok(settings) => handler.update_settings(settings),
            Err(e) => warn!("DNS settings rejected: {e}"),
        }
    }

    /// Lets the handler go, with its cache, when the service stops.
    pub(crate) fn forget(&self) {
        lock(&self.0).take();
    }
}

/// What turns the phone's request into where its connection goes, before
/// the connection is decided (`captun_engine::Resolve`). Every connection of
/// the inbound is `device`'s.
pub(crate) fn resolver(hub: &Arc<Hub>, device: MacAddr) -> Resolve {
    let hub = Arc::downgrade(hub);
    Arc::new(move |client: IpAddr, asked: TargetAddr| -> Resolving {
        let hub = hub.clone();
        Box::pin(async move {
            let Some(hub) = hub.upgrade() else { return Err(io::Error::other("the service is stopping")) };
            hub.address_for(device, client, asked).await
        })
    })
}

impl Hub {
    /// Where a connection `device` asked its proxy for goes: an address as
    /// it is, a name by the address the device's own lookup of it gives.
    async fn address_for(self: &Arc<Self>, device: MacAddr, client: IpAddr, asked: TargetAddr) -> io::Result<TargetAddr> {
        let TargetAddr::Domain(name, port) = asked else { return Ok(asked) };
        // Always this computer's loopback, which nothing reaches through
        // Captun: nobody needs asking, however it is written.
        let bare = name.trim_end_matches('.').to_ascii_lowercase();
        if bare == "localhost" || bare.ends_with(".localhost") {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "this computer itself is not reached through its proxy"));
        }
        let names = self.inbound_names.handler(self)?;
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
}

#[cfg(test)]
mod tests {
    use captun_core::config::DnsOverride;
    use tokio::sync::broadcast;

    use super::*;

    /// A blocked phone, a phone let in, and a rule against a name. The names
    /// the tests ask for are given addresses here, so that none is asked of
    /// a DNS server.
    const SETTINGS: &str = r#"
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

        [dns]
        blocklist = ["ads.test"]
        override = [
            { domain = "site.test", addrs = ["203.0.113.7"] },
            { domain = "ruled.example", addrs = ["203.0.113.8"] },
        ]
    "#;

    const BLOCKED: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 2]);
    const LET_IN: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 3]);
    /// Where the phone's connections come from: its end of the USB link.
    const PHONE_AT: &str = "192.168.42.129";

    fn hub() -> Arc<Hub> {
        let (events, _) = broadcast::channel(16);
        Hub::new(None, Config::from_toml(SETTINGS).unwrap(), captun_platform::default_backend(), events, None)
    }

    async fn ask(hub: &Arc<Hub>, device: MacAddr, name: &str, port: u16) -> io::Result<TargetAddr> {
        resolver(hub, device)(PHONE_AT.parse().unwrap(), TargetAddr::Domain(name.to_owned(), port)).await
    }

    fn at(address: &str) -> TargetAddr {
        TargetAddr::Ip(address.parse().unwrap())
    }

    #[tokio::test]
    async fn a_name_leads_to_the_address_the_phones_own_lookup_gives() {
        let hub = hub();
        assert_eq!(ask(&hub, LET_IN, "site.test", 443).await.unwrap(), at("203.0.113.7:443"));
        // Given its address, and held to the rule when its connection is
        // decided (`engine_glue`).
        assert_eq!(ask(&hub, LET_IN, "ruled.example", 443).await.unwrap(), at("203.0.113.8:443"));
        // An address is not looked up.
        let address = at("198.51.100.4:80");
        assert_eq!(resolver(&hub, LET_IN)(PHONE_AT.parse().unwrap(), address.clone()).await.unwrap(), address);
    }

    #[tokio::test]
    async fn names_are_held_to_the_blocklist_and_the_rules() {
        let hub = hub();
        for name in ["ads.test", "sub.ads.test", "blocked.example"] {
            let refused = ask(&hub, LET_IN, name, 443).await.unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{name}: {refused}");
        }
    }

    #[tokio::test]
    async fn this_computer_is_never_reached_by_name() {
        let hub = hub();
        for name in ["localhost", "LocalHost.", "app.localhost"] {
            let refused = ask(&hub, LET_IN, name, 8080).await.unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{name}: {refused}");
        }
    }

    #[tokio::test]
    async fn a_phone_not_let_in_gets_nothing_looked_up_for_it() {
        let hub = hub();
        // No DNS server is asked for it: refused as blocked.
        let refused = ask(&hub, BLOCKED, "elsewhere.test", 443).await.unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
    }

    #[test]
    fn with_captuns_dns_off_the_lookups_are_plain() {
        let mut config = Config::default();
        config.dns.blocklist = vec!["ads.test".parse().unwrap()];
        config.dns.overrides =
            vec![DnsOverride { domain: "site.test".parse().unwrap(), addrs: vec!["203.0.113.7".parse().unwrap()] }];
        config.dns.enabled = true;
        assert_eq!(dns_for_inbound(&config), config.dns);
        config.dns.enabled = false;
        let plain = dns_for_inbound(&config);
        assert!(plain.blocklist.is_empty() && plain.overrides.is_empty());
        assert_eq!(plain.upstreams, config.dns.upstreams);
    }
}
