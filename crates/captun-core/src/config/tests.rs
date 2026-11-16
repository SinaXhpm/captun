use super::*;
use crate::UdpPolicy;

const EXAMPLE: &str = include_str!("../../../../config/captun.example.toml");

fn invalid(config: &Config) -> Vec<String> {
    match config.validate() {
        Err(ConfigError::Invalid(errors)) => errors,
        other => panic!("expected validation errors, got {other:?}"),
    }
}

#[test]
fn default_is_valid_and_round_trips() {
    let config = Config::default();
    config.validate().unwrap();
    let text = config.to_toml().unwrap();
    assert_eq!(Config::from_toml(&text).unwrap(), config);
}

#[test]
fn empty_file_means_defaults() {
    assert_eq!(Config::from_toml("").unwrap(), Config::default());
}

#[test]
fn example_parses_and_round_trips() {
    let config = Config::from_toml(EXAMPLE).unwrap();
    assert_eq!(config.egresses.len(), 7);
    assert!(matches!(config.egress(&"https-proxy".into()).unwrap().kind, EgressKind::Http { tls: true, .. }));
    assert_eq!(config.egress(&"corp-http".into()).unwrap().udp, UdpPolicy::Via("socks".into()));
    assert_eq!(config.rules[1].action, RuleAction::Route("ethernet".into()));
    assert_eq!(config.rules[2].ports.len(), 2);
    assert!(config.rules[0].schedule.is_some());

    let text = config.to_toml().unwrap();
    assert_eq!(Config::from_toml(&text).unwrap(), config);
}

#[test]
fn unknown_keys_are_rejected() {
    assert!(Config::from_toml("[hotspot]\nssid = \"x\"\npasword = \"typo\"\n").is_err());
}

#[test]
fn a_file_from_a_newer_version_loads_without_what_this_one_does_not_know() {
    let text = "\
[hotspot]
ssid = \"Cafe\"
coming_soon = 1

[future_section]
anything = true

[[client]]
mac = \"02:00:00:00:00:01\"
alias = \"Phone\"
newer = \"x\"
";
    let loaded = Config::from_toml_lenient(text).unwrap();
    assert_eq!(loaded.config.hotspot.ssid, "Cafe");
    assert_eq!(loaded.config.clients.len(), 1);
    assert_eq!(loaded.config.clients[0].alias.as_deref(), Some("Phone"));
    let mut ignored = loaded.ignored.clone();
    ignored.sort();
    assert_eq!(ignored, ["client.newer", "future_section", "hotspot.coming_soon"]);
    // A known name with a wrong value is still refused, and so are bad settings.
    assert!(Config::from_toml_lenient("[hotspot]\nssid = 5\n").is_err());
    assert!(Config::from_toml_lenient("[hotspot]\nmax_clients = 0\n").is_err());
    // Nothing unknown: nothing named.
    assert!(Config::from_toml_lenient("[hotspot]\nssid = \"x\"\n").unwrap().ignored.is_empty());
}

#[test]
fn allowances_looked_up_by_profile_match_those_looked_up_by_address() {
    let mut config = Config::default();
    let mac: MacAddr = "02:00:00:00:00:01".parse().unwrap();
    assert!(!config.has_quotas());
    config.client_mut(mac).quota = Some(Quota { mb: 100, every: QuotaPeriod::Day, then_kbps: None });
    assert!(config.has_quotas());
    let profiles = config.profiles();
    assert_eq!(config.quota_of(profiles.get(&mac).copied()), config.quota_for(&mac));
    let other: MacAddr = "02:00:00:00:00:02".parse().unwrap();
    assert_eq!(config.quota_of(profiles.get(&other).copied()), None);
}

#[test]
fn access_network_subnet_math() {
    let a = AccessNetworkConfig::default();
    assert_eq!(a.netmask(), "255.255.255.0".parse::<std::net::Ipv4Addr>().unwrap());
    assert_eq!(a.network(), "10.73.0.0".parse::<std::net::Ipv4Addr>().unwrap());
    assert_eq!(a.broadcast(), "10.73.0.255".parse::<std::net::Ipv4Addr>().unwrap());
}

#[test]
fn access_network_enabled_with_interface_is_valid() {
    let mut c = Config::default();
    c.access_network.enabled = true;
    c.access_network.interface = Some("Ethernet".into());
    c.validate().unwrap();
}

#[test]
fn access_network_rejects_bad_settings() {
    // Gateway is the network address, not a host.
    let mut c = Config::default();
    c.access_network.gateway = "10.73.0.0".parse().unwrap();
    assert!(invalid(&c).iter().any(|e| e.contains("gateway must be a host")));

    // Gateway falls inside the DHCP range.
    let mut c = Config::default();
    c.access_network.gateway = "10.73.0.50".parse().unwrap();
    assert!(invalid(&c).iter().any(|e| e.contains("must not fall inside the DHCP range")));

    // DHCP start after end.
    let mut c = Config::default();
    c.access_network.dhcp_start = "10.73.0.200".parse().unwrap();
    c.access_network.dhcp_end = "10.73.0.20".parse().unwrap();
    assert!(invalid(&c).iter().any(|e| e.contains("must not come after")));

    // Enabled without an interface.
    let mut c = Config::default();
    c.access_network.enabled = true;
    assert!(invalid(&c).iter().any(|e| e.contains("choose a network adapter")));
}

#[test]
fn hotspot_device_limit_bounds() {
    let mut c = Config::default();
    c.hotspot.max_clients = Some(8);
    c.validate().unwrap();
    for bad in [0, MAX_CLIENT_LIMIT + 1] {
        c.hotspot.max_clients = Some(bad);
        assert!(invalid(&c).iter().any(|e| e.contains("device limit")), "{bad} should be rejected");
    }
}

#[test]
fn device_limit_and_autostart_do_not_change_the_access_point() {
    let a = HotspotConfig::default();
    let b = HotspotConfig { max_clients: Some(4), autostart: !a.autostart, ..a.clone() };
    assert!(a.same_access_point(&b));
    let c = HotspotConfig { ssid: "Other".into(), ..a.clone() };
    assert!(!a.same_access_point(&c));
}

#[test]
fn online_lists_must_be_web_links() {
    let mut c = Config::from_toml(
        r#"
        [[rule]]
        name = "Block ads"
        lists = ["https://cdn.example/ads.txt", "http://lists.example/ips.txt?v=2"]
        action = "reject"
    "#,
    )
    .unwrap();
    c.validate().unwrap();
    for bad in ["ftp://lists.example/a", "https://", "https://user@lists.example/a", "https://lists.example/a b", "lists.example/a"] {
        c.rules[0].lists = vec![bad.into()];
        assert!(invalid(&c).iter().any(|e| e.contains("is not a web link")), "{bad} should be rejected");
    }
    c.rules[0].lists = (0..33).map(|n| format!("https://lists.example/{n}")).collect();
    assert!(invalid(&c).iter().any(|e| e.contains("at most 32")));
}

#[test]
fn http_egress_needs_udp_policy() {
    let mut config = Config::default();
    config.egresses.push(EgressConfig {
        id: "proxy".into(),
        name: None,
        kind: EgressKind::Http {
            server: "127.0.0.1:3128".parse().unwrap(),
            username: None,
            password: None,
            tls: false,
            via: None,
        },
        udp: UdpPolicy::Native,
        fallback: None,
        enabled: true,
    });
    let errors = invalid(&config);
    assert!(errors[0].contains("cannot carry UDP"), "{errors:?}");

    config.egresses[1].udp = UdpPolicy::Via("direct".into());
    config.validate().unwrap();
}

#[test]
fn proxy_chain_cycle_is_reported() {
    let mut config = Config::default();
    for (id, via) in [("a", "b"), ("b", "a")] {
        config.egresses.push(EgressConfig {
            id: id.into(),
            name: None,
            kind: EgressKind::Socks5 {
                server: "127.0.0.1:1080".parse().unwrap(),
                username: None,
                password: None,
                via: Some(via.into()),
            },
            udp: UdpPolicy::Native,
            fallback: None,
            enabled: true,
        });
    }
    assert!(invalid(&config).iter().any(|e| e.contains("loops back")));
}

#[test]
fn turned_off_egresses_stay_listed_but_cannot_be_used() {
    let mut config = Config::default();
    config.egresses.push(EgressConfig {
        id: "ethernet".into(),
        name: Some("Ethernet".into()),
        kind: EgressKind::Direct { interface: Some("Ethernet".into()) },
        udp: UdpPolicy::Native,
        fallback: None,
        enabled: false,
    });
    config.validate().unwrap();
    assert!(toml::to_string(&config.egresses[1]).unwrap().contains("enabled = false"));
    let text = config.to_toml().unwrap();
    assert_eq!(Config::from_toml(&text).unwrap(), config);

    config.network.default_egress = "ethernet".into();
    config.client_mut("02:00:00:00:00:01".parse().unwrap()).egress = Some("ethernet".into());
    let errors = invalid(&config);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().all(|e| e.contains("is turned off")), "{errors:?}");

    config.egresses[1].enabled = true;
    config.validate().unwrap();
    let written = toml::to_string(&config.egresses[1]).unwrap();
    assert!(!written.contains("enabled"), "on is the default and is not written: {written}");
}

#[test]
fn dangling_references_are_all_reported() {
    let mut config = Config::default();
    config.network.default_egress = "nope".into();
    let profile = config.client_mut("02:00:00:00:00:01".parse().unwrap());
    profile.group = Some("missing".into());
    profile.dns_upstream = Some("missing".into());
    profile.limit = Some(RateLimit { down_kbps: Some(0), up_kbps: None });
    assert_eq!(invalid(&config).len(), 4);
}

#[test]
fn passphrase_rules() {
    assert!(validate_passphrase("short").is_err());
    assert!(validate_passphrase("long enough").is_ok());
    assert!(validate_passphrase("non-ascii-پسورد").is_err());
    assert!(validate_passphrase(&"a".repeat(64)).is_ok(), "64 hex digits is a raw PSK");
    assert!(validate_passphrase(&"g".repeat(64)).is_err());
    assert!(validate_ssid("").is_err());
    assert!(validate_ssid(&"x".repeat(33)).is_err());
}

#[test]
fn save_is_atomic_and_reloadable() {
    let dir = std::env::temp_dir().join(format!("captun-test-{}", std::process::id()));
    let path = dir.join("captun.toml");
    let config = Config::from_toml(EXAMPLE).unwrap();
    config.save(&path).unwrap();
    assert_eq!(Config::load_or_default(&path).unwrap(), config);
    assert!(!path.with_extension("toml.tmp").exists());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn vpn_links_are_checked_when_saved() {
    let with_link = |link: &str| {
        let mut config = Config::default();
        config.egresses.push(EgressConfig {
            id: "vpn".into(),
            name: None,
            kind: EgressKind::Xray { link: Some(link.into()), config_file: None },
            udp: UdpPolicy::Native,
            fallback: None,
            enabled: true,
        });
        config
    };
    let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    with_link(&format!("vless://{uuid}@vpn.example.com:443?security=tls&type=ws&path=%2Fws")).validate().unwrap();

    let errors = invalid(&with_link(&format!("vless://{uuid}@vpn.example.com:443?security=tls&allowInsecure=1")));
    assert!(errors[0].contains("certificate checks"), "{errors:?}");
    // With the certificate pinned, skipping the CA check is safe and allowed.
    with_link(&format!("vless://{uuid}@vpn.example.com:443?security=tls&allowInsecure=1&pcs=ab12")).validate().unwrap();

    let errors = invalid(&with_link("socks5://1.2.3.4:1080"));
    assert!(errors[0].contains("SOCKS5 or HTTP proxy"), "{errors:?}");
    let errors = invalid(&with_link("vless://nope"));
    assert!(errors[0].starts_with("outbound \"vpn\":"), "{errors:?}");
}

#[test]
fn a_devices_quota_is_its_own_else_its_groups_else_everyones() {
    let day = |mb| Quota { mb, every: QuotaPeriod::Day, then_kbps: None };
    let mut c = Config::default();
    let (own, grouped, plain) = (MacAddr::new([2, 0, 0, 0, 0, 1]), MacAddr::new([2, 0, 0, 0, 0, 2]), MacAddr::new([2, 0, 0, 0, 0, 3]));
    assert_eq!(c.quota_for(&plain), None, "none set: unlimited");

    c.network.device_quota = Some(day(1000));
    c.groups.push(GroupConfig { id: "kids".into(), name: None, egress: None, dns_upstream: None, limit: None, quota: Some(day(500)) });
    c.client_mut(own).group = Some("kids".into());
    c.client_mut(own).quota = Some(day(50));
    c.client_mut(grouped).group = Some("kids".into());
    c.validate().unwrap();

    assert_eq!(c.quota_for(&own), Some(day(50)));
    assert_eq!(c.quota_for(&grouped), Some(day(500)));
    assert_eq!(c.quota_for(&plain), Some(day(1000)), "a device with no settings gets everyone's");
    assert_eq!(day(3).bytes(), 3 * 1_048_576);
}

#[test]
fn quotas_round_trip_and_are_checked() {
    let text = r#"
[network]
week_starts = "sat"
device_quota = { mb = 2000, every = "week", then_kbps = 256 }

[[client]]
mac = "02:00:00:00:00:01"
quota = { mb = 10, every = "total" }
"#;
    let c = Config::from_toml(text).unwrap();
    assert_eq!(c.network.week_starts, Weekday::Sat);
    assert_eq!(c.network.device_quota, Some(Quota { mb: 2000, every: QuotaPeriod::Week, then_kbps: Some(256) }));
    assert_eq!(c.clients[0].quota, Some(Quota { mb: 10, every: QuotaPeriod::Total, then_kbps: None }));
    assert_eq!(Config::from_toml(&c.to_toml().unwrap()).unwrap(), c);

    let mut bad = Config::default();
    bad.network.device_quota = Some(Quota { mb: 0, every: QuotaPeriod::Day, then_kbps: Some(0) });
    let errors = invalid(&bad);
    assert!(errors.iter().any(|e| e.contains("between 1 MB")), "{errors:?}");
    assert!(errors.iter().any(|e| e.contains("used up must be greater than 0")), "{errors:?}");
}

#[test]
fn a_backup_outbound_must_be_another_one_that_is_on() {
    let mut c = Config::default();
    c.egresses.push(EgressConfig {
        id: "vpn".into(),
        name: None,
        kind: EgressKind::Socks5 { server: "127.0.0.1:1080".parse().unwrap(), username: None, password: None, via: None },
        udp: UdpPolicy::Native,
        fallback: Some("direct".into()),
        enabled: true,
    });
    c.validate().unwrap();
    assert_eq!(Config::from_toml(&c.to_toml().unwrap()).unwrap(), c, "kept through a save");

    c.egresses[1].fallback = Some("vpn".into());
    assert!(invalid(&c).iter().any(|e| e.contains("its own backup")));
    c.egresses[1].fallback = Some("nowhere".into());
    assert!(invalid(&c).iter().any(|e| e.contains("backup") && e.contains("does not exist")));
    c.egresses[1].fallback = Some("direct".into());
    c.egresses[0].enabled = false;
    c.network.default_egress = "vpn".into();
    assert!(invalid(&c).iter().any(|e| e.contains("backup") && e.contains("turned off")));
}

#[test]
fn a_pause_is_kept_with_the_device() {
    let mut c = Config::default();
    let mac = MacAddr::new([2, 0, 0, 0, 0, 9]);
    c.client_mut(mac).paused_until_ms = Some(1_800_000_000_000);
    let back = Config::from_toml(&c.to_toml().unwrap()).unwrap();
    assert_eq!(back.client(&mac).unwrap().paused_until_ms, Some(1_800_000_000_000));
}

#[test]
fn the_proxy_server_is_off_until_asked_for_and_its_settings_are_checked() {
    let mut c = Config::default();
    assert_eq!(
        c.proxy,
        ProxyConfig { enabled: false, port: DEFAULT_PROXY_PORT, other_devices: true, socks5: true, http: true, username: None, password: None }
    );
    assert_eq!(c.proxy.login(), None);
    // Settings saved before there was a proxy server read as off.
    assert_eq!(Config::from_toml("[portal]\nenabled = false\n").unwrap().proxy, ProxyConfig::default());
    // And a few words are enough to turn it on.
    let short = Config::from_toml("[proxy]\nenabled = true\n").unwrap().proxy;
    assert_eq!(short, ProxyConfig { enabled: true, ..ProxyConfig::default() });

    c.proxy = ProxyConfig {
        enabled: true,
        port: 1080,
        other_devices: false,
        socks5: true,
        http: false,
        username: Some("sara".into()),
        password: Some(Secret::new("open sesame")),
    };
    let back = Config::from_toml(&c.to_toml().unwrap()).unwrap();
    assert_eq!(back.proxy, c.proxy);
    assert_eq!(back.proxy.login(), Some(("sara", "open sesame")));
    // The password never shows where settings are printed.
    assert!(!format!("{:?}", c.proxy).contains("sesame"));

    let wrong = |change: &dyn Fn(&mut Config)| {
        let mut changed = c.clone();
        change(&mut changed);
        invalid(&changed)
    };
    assert!(wrong(&|c| c.proxy.port = 443).iter().any(|e| e.contains("1024 or higher")));
    assert!(wrong(&|c| c.proxy.socks5 = false).iter().any(|e| e.contains("as SOCKS5, as HTTP, or as both")));
    // Half a sign-in, and what neither kind of proxy can carry.
    assert!(wrong(&|c| c.proxy.password = None).iter().any(|e| e.contains("both a name and a password")));
    assert!(wrong(&|c| c.proxy.username = None).iter().any(|e| e.contains("both a name and a password")));
    assert!(wrong(&|c| c.proxy.username = Some("sa:ra".into())).iter().any(|e| e.contains("without a colon")));
    assert!(wrong(&|c| c.proxy.username = Some(String::new())).iter().any(|e| e.contains("name must be")));
    assert!(wrong(&|c| c.proxy.password = Some(Secret::new(""))).iter().any(|e| e.contains("password must be")));
    assert!(wrong(&|c| c.proxy.password = Some(Secret::new("x".repeat(256)))).iter().any(|e| e.contains("password must be")));
    // A port something else of Captun's answers on.
    assert!(
        wrong(&|c| {
            c.dns.port = 5353;
            c.proxy.port = 5353;
        })
        .iter()
        .any(|e| e.contains("DNS answers on"))
    );
    assert!(
        wrong(&|c| {
            c.web.enabled = true;
            c.proxy.port = c.web.port;
        })
        .iter()
        .any(|e| e.contains("is the web version's"))
    );
    // Turned off, only what could never hold is refused.
    let mut off = c.clone();
    off.proxy.enabled = false;
    off.proxy.socks5 = false;
    off.proxy.port = off.web.port;
    off.validate().unwrap();
}

#[test]
fn the_web_version_is_off_until_asked_for_and_its_port_is_checked() {
    let mut c = Config::default();
    assert_eq!(c.web, WebConfig { enabled: false, port: DEFAULT_WEB_PORT, devices: false });
    assert_eq!(c.web.port_for_devices(), None, "devices stay out until that is asked for too");

    // Settings saved before there was a web version read as off.
    let old = Config::from_toml("[portal]\nenabled = false\n").unwrap();
    assert_eq!(old.web, WebConfig::default());

    c.web = WebConfig { enabled: true, port: 8443, devices: true };
    let back = Config::from_toml(&c.to_toml().unwrap()).unwrap();
    assert_eq!(back.web, c.web);
    assert_eq!(back.web.port_for_devices(), Some(8443));

    c.web.port = 443;
    assert!(invalid(&c).iter().any(|e| e.contains("1024 or higher")), "a port the web version cannot take");
    // DNS on a port of its own choosing, the same one.
    c.web.port = 5353;
    c.dns.port = 5353;
    assert!(invalid(&c).iter().any(|e| e.contains("DNS answers on")));
    c.web = WebConfig { enabled: false, port: 5353, devices: false };
    c.validate().unwrap();
}
