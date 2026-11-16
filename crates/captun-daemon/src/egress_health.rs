//! Each outbound's health: checked now and then by opening a connection
//! through it, so the app can show which outbounds work, and the traffic of
//! one that stopped working goes out its backup instead
//! ([`captun_core::EgressConfig::fallback`]) until it works again.

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use captun_core::{Config, EgressId, EgressKind, TargetAddr};
use captun_ipc::{EgressHealth, EgressHealthState};
use tokio::{
    task::JoinSet,
    time::{MissedTickBehavior, interval, sleep, timeout},
};
use tracing::{info, warn};

use crate::hub::{Hub, lock};

/// How often every outbound is checked.
const EVERY: Duration = Duration::from_secs(30);
/// The first check, soon after the service starts and its outbounds are up.
const FIRST: Duration = Duration::from_secs(5);
/// How long a check's connection may take to open.
const TIMEOUT: Duration = Duration::from_secs(8);
/// Where a check connects to: a site that answers from everywhere.
const TARGET: &str = "cloudflare.com:443";
/// Failed checks in a row before an outbound counts as down: one lost
/// connection is not an outage.
const DOWN_AFTER: u32 = 2;
/// Checks in a row that must work before a down outbound counts as working
/// again: an outbound that fails every other try would otherwise go down
/// and come back every minute or so, and its devices' connections move each
/// time.
const UP_AFTER: u32 = 3;

/// What the checks found about one outbound.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Health {
    /// Failed checks in a row.
    failures: u32,
    /// Checks that worked in a row.
    successes: u32,
    /// Counted as down: since [`DOWN_AFTER`] failures in a row, until
    /// [`UP_AFTER`] successes in a row.
    is_down: bool,
    latency_ms: Option<u64>,
    checked_at_ms: Option<u64>,
    error: Option<String>,
}

impl Health {
    /// Its checks failed, and have not worked again for long enough since.
    pub(crate) fn down(&self) -> bool {
        self.is_down
    }

    fn state(&self) -> EgressHealthState {
        match (self.checked_at_ms, self.down()) {
            (None, _) => EgressHealthState::Unknown,
            (Some(_), true) => EgressHealthState::Down,
            (Some(_), false) => EgressHealthState::Working,
        }
    }

    /// Takes a check's result in. Returns whether the outbound went down or
    /// came back with it.
    fn record(&mut self, result: Result<u64, String>, at_ms: u64) -> bool {
        let was = self.down();
        match result {
            Ok(latency_ms) => {
                self.failures = 0;
                self.successes = self.successes.saturating_add(1);
                self.latency_ms = Some(latency_ms);
                self.error = None;
                if self.successes >= UP_AFTER {
                    self.is_down = false;
                }
            }
            Err(why) => {
                self.successes = 0;
                self.failures = self.failures.saturating_add(1);
                self.error = Some(why);
                if self.failures >= DOWN_AFTER {
                    self.is_down = true;
                }
            }
        }
        self.checked_at_ms = Some(at_ms);
        was != self.down()
    }
}

/// Checks every outbound now and then for as long as the service runs.
pub(crate) async fn run(hub: Arc<Hub>) {
    sleep(FIRST).await;
    let mut ticker = interval(EVERY);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        hub.check_egress_health().await;
    }
}

/// The egress whose outbound carries `id`'s traffic: `id` itself, or its
/// backup while `id` is down and the backup is not.
fn in_use(config: &Config, health: &HashMap<EgressId, Health>, id: &EgressId) -> EgressId {
    let down = |id: &EgressId| health.get(id).is_some_and(Health::down);
    match config.egress(id).and_then(|e| e.fallback.as_ref()) {
        Some(fallback) if down(id) && !down(fallback) && config.egress(fallback).is_some_and(|e| e.enabled) => fallback.clone(),
        _ => id.clone(),
    }
}

impl Hub {
    /// Opens a connection through every outbound that is on, all at once, and
    /// notes what each found. When one went down or came back, open
    /// connections are checked again, so those it carried move to its backup
    /// (or back).
    pub(crate) async fn check_egress_health(&self) {
        let config = self.config();
        let outbounds = self.outbounds();
        let target = match TARGET.parse::<TargetAddr>() {
            Ok(target) => target,
            Err(e) => {
                warn!("the outbound health check has no target: {e}");
                return;
            }
        };
        let mut checks = JoinSet::new();
        for egress in config.egresses.iter().filter(|e| e.enabled && !matches!(e.kind, EgressKind::Block)) {
            let Some(outbound) = outbounds.get(&egress.id).cloned() else { continue };
            let (id, target) = (egress.id.clone(), target.clone());
            checks.spawn(async move {
                let started = Instant::now();
                let result = match timeout(TIMEOUT, outbound.connect_tcp(&target)).await {
                    Ok(Ok(_stream)) => Ok(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => Err(format!("no connection within {} s", TIMEOUT.as_secs())),
                };
                (id, result)
            });
        }
        let mut results = Vec::new();
        while let Some(done) = checks.join_next().await {
            if let Ok(result) = done {
                results.push(result);
            }
        }
        let now = u64::try_from(crate::usage::now_ms()).unwrap_or(0);
        let changed = {
            let mut health = lock(&self.egress_health);
            // Outbounds deleted or turned off are forgotten.
            health.retain(|id, _| config.egress(id).is_some_and(|e| e.enabled));
            let mut changed = false;
            for (id, result) in results {
                let entry = health.entry(id.clone()).or_default();
                if entry.record(result, now) {
                    changed = true;
                    if entry.down() {
                        warn!(outbound = %id, error = entry.error.as_deref().unwrap_or(""), "outbound stopped working");
                    } else {
                        info!(outbound = %id, "outbound works again");
                    }
                }
            }
            changed
        };
        if changed && config.egresses.iter().any(|e| e.fallback.is_some()) {
            self.flows.recheck_all();
        }
    }

    /// The egress that carries `id`'s traffic now: its backup while it is
    /// down, else itself. Read for every new connection and lookup.
    pub(crate) fn egress_in_use(&self, id: &EgressId) -> EgressId {
        let config = self.config();
        if config.egress(id).is_none_or(|e| e.fallback.is_none()) {
            return id.clone();
        }
        in_use(&config, &lock(&self.egress_health), id)
    }

    /// Whether the checks count `id` as down now.
    pub(crate) fn egress_down(&self, id: &EgressId) -> bool {
        lock(&self.egress_health).get(id).is_some_and(Health::down)
    }

    /// How each outbound's health checks stand, for the app.
    pub(crate) fn egress_health_view(&self, config: &Config) -> Vec<EgressHealth> {
        let health = lock(&self.egress_health);
        config
            .egresses
            .iter()
            .map(|egress| {
                let found = health.get(&egress.id).cloned().unwrap_or_default();
                EgressHealth {
                    id: egress.id.clone(),
                    state: found.state(),
                    latency_ms: found.latency_ms,
                    checked_at_ms: found.checked_at_ms,
                    error: found.error,
                    using_fallback: in_use(config, &health, &egress.id) != egress.id,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use captun_core::{EgressConfig, UdpPolicy};

    use super::*;

    fn egress(id: &str, fallback: Option<&str>) -> EgressConfig {
        EgressConfig {
            id: id.into(),
            name: None,
            kind: EgressKind::Direct { interface: None },
            udp: UdpPolicy::Native,
            fallback: fallback.map(Into::into),
            enabled: true,
        }
    }

    fn config() -> Config {
        let mut config = Config::default();
        config.egresses.push(egress("vpn", Some("direct")));
        config.egresses.push(egress("proxy", None));
        config
    }

    fn checked(results: &[Result<u64, String>]) -> Health {
        let mut health = Health::default();
        for (i, r) in results.iter().enumerate() {
            health.record(r.clone(), i as u64);
        }
        health
    }

    #[test]
    fn one_failed_check_is_not_an_outage_two_are() {
        let mut health = Health::default();
        assert_eq!(health.state(), EgressHealthState::Unknown);
        assert!(!health.record(Err("refused".into()), 1), "one failure changes nothing");
        assert_eq!(health.state(), EgressHealthState::Working);
        assert!(health.record(Err("refused".into()), 2), "the second makes it down");
        assert_eq!(health.state(), EgressHealthState::Down);
        assert!(!health.record(Ok(40), 3), "one success does not bring it back");
        assert!(!health.record(Ok(41), 4));
        assert_eq!(health.state(), EgressHealthState::Down);
        assert!(health.record(Ok(42), 5), "the third in a row does");
        assert_eq!((health.state(), health.latency_ms, health.error.clone()), (EgressHealthState::Working, Some(42), None));
    }

    #[test]
    fn an_outbound_that_fails_every_other_check_stays_down() {
        let mut health = checked(&[Err("x".into()), Err("x".into())]);
        let mut changes = 0;
        for i in 0..20u64 {
            let result = if i % 2 == 0 { Ok(30) } else { Err("x".into()) };
            changes += usize::from(health.record(result, 10 + i));
        }
        assert_eq!(changes, 0, "no going down and coming back each minute");
        assert!(health.down());
    }

    #[test]
    fn a_down_outbound_hands_its_traffic_to_a_working_backup_only() {
        let config = config();
        let mut health = HashMap::new();
        let vpn: EgressId = "vpn".into();
        assert_eq!(in_use(&config, &health, &vpn), vpn, "not checked yet: itself");
        health.insert(vpn.clone(), checked(&[Err("x".into()), Err("x".into())]));
        assert_eq!(in_use(&config, &health, &vpn).as_str(), "direct", "down: its backup");
        health.insert("direct".into(), checked(&[Err("x".into()), Err("x".into())]));
        assert_eq!(in_use(&config, &health, &vpn), vpn, "the backup is down too: no switch");
        let proxy: EgressId = "proxy".into();
        health.insert(proxy.clone(), checked(&[Err("x".into()), Err("x".into())]));
        assert_eq!(in_use(&config, &health, &proxy), proxy, "no backup: itself (and its kill switch)");
    }
}
