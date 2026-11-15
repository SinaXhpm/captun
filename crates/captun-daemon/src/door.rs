//! The firewall's way in to what Captun lets other devices on this
//! computer's networks reach: its web version, where the native app runs it
//! for them (`web.enabled`), and its proxy server (`proxy.enabled`).
//!
//! On Windows the firewall refuses a program's visitors until a rule lets
//! them in, and asks the user about a program that listens without one. So
//! the service opens the firewall first (`captun_platform::listen_firewall`:
//! that program, its port, this computer's own networks) and says so in its
//! status:
//!
//! - The web version runs without the service's rights, started by the
//!   app, which starts it once it reads that its door is open.
//! - The proxy server is the service's own, which listens once its door is
//!   open.
//!
//! A rule goes when its setting is turned off, when its port changes, and
//! when the service stops. Where the firewall is not Captun's to open, the
//! way in counts as open at once.
//!
//! Devices on the networks Captun shares are a separate matter: the device
//! rules keep them off this computer, the web version included, unless
//! `web.devices` lets them through (`crate::local_access`).

use std::{
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant},
};

use captun_ipc::{WebAccessState, WebAccessStatus};
use captun_platform::listen_firewall::{self, Door, DoorKind};
use tracing::{info, warn};

use crate::hub::lock;

/// How long after a failure the firewall is tried again: each try starts
/// PowerShell, and the monitor asks every two seconds.
const RETRY: Duration = Duration::from_secs(30);

/// Something that keeps the firewall open until it is dropped.
type Guard = Box<dyn Send>;
/// Opens the firewall for a door. Blocking.
type Opener = fn(&Door) -> Result<Guard, String>;

/// How a door stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Nothing asks for it.
    Off,
    /// The firewall is being opened for this port.
    Opening(u16),
    /// Other devices can get in on this port.
    Open(u16),
    /// The firewall could not be opened for this port, and why.
    Failed(u16, String),
}

impl Standing {
    /// As the web version's way in is told to the pages.
    pub(crate) fn for_web(self) -> WebAccessStatus {
        match self {
            Self::Off => WebAccessStatus::default(),
            Self::Opening(port) => WebAccessStatus { state: WebAccessState::Opening, port: Some(port), error: None },
            Self::Open(port) => WebAccessStatus { state: WebAccessState::Open, port: Some(port), error: None },
            Self::Failed(port, why) => WebAccessStatus { state: WebAccessState::Failed, port: Some(port), error: Some(why) },
        }
    }
}

pub(crate) struct FirewallDoor {
    kind: DoorKind,
    /// Serializes [`FirewallDoor::reconcile`].
    ctl: tokio::sync::Mutex<()>,
    state: Mutex<State>,
    /// The program let in.
    program: Option<PathBuf>,
    open: Opener,
    /// Whether a missing program file is worth refusing over: only where
    /// the firewall rule names it.
    needs_program: bool,
}

#[derive(Default)]
struct State {
    /// The port asked to be open, when one is.
    wanted: Option<u16>,
    /// The port that is open, and what keeps it so.
    open: Option<(u16, Guard)>,
    /// Why the wanted port is not open, and when that was last tried.
    failed: Option<(u16, String, Instant)>,
}

impl FirewallDoor {
    /// For the service: the system's firewall, for the web version
    /// installed beside this program, or for this program's own proxy
    /// server.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn system(kind: DoorKind) -> Self {
        let service = std::env::current_exe().ok();
        let program = match kind {
            DoorKind::WebVersion => service.map(|exe| listen_firewall::web_program_beside(&exe)),
            DoorKind::ProxyServer => service,
        };
        Self::new(kind, program, |door| listen_firewall::open(door).map(|guard| Box::new(guard) as Guard), listen_firewall::managed())
    }

    /// For tests of the rest of the service: no firewall is touched, and
    /// the way in counts as open.
    #[cfg(test)]
    pub(crate) fn untouched(kind: DoorKind) -> Self {
        Self::new(kind, Some(PathBuf::from("captun-program")), |_| Ok(Box::new(())), false)
    }

    fn new(kind: DoorKind, program: Option<PathBuf>, open: Opener, needs_program: bool) -> Self {
        Self { kind, ctl: tokio::sync::Mutex::new(()), state: Mutex::new(State::default()), program, open, needs_program }
    }

    /// Brings the firewall in line with `wanted`: the port to have open, or
    /// none. Cheap when nothing changed: called on every settings change
    /// and by the monitor, which also retries a rule that could not be made.
    pub(crate) async fn reconcile(&self, wanted: Option<u16>) {
        self.reconcile_at(wanted, Instant::now()).await;
    }

    async fn reconcile_at(&self, wanted: Option<u16>, now: Instant) {
        let _guard = self.ctl.lock().await;
        let stale = {
            let mut state = lock(&self.state);
            state.wanted = wanted;
            let in_force = state.open.as_ref().map(|(port, _)| *port);
            if in_force == wanted {
                state.failed = None;
                return;
            }
            match wanted {
                // Turned off: nothing more to try, or to say.
                None => state.failed = None,
                Some(port) => {
                    // Tried lately for this port: wait before the next try.
                    let lately = |(failed, _, at): &(u16, String, Instant)| {
                        *failed == port && now.saturating_duration_since(*at) < RETRY
                    };
                    if state.failed.as_ref().is_some_and(lately) {
                        return;
                    }
                }
            }
            state.open.take()
        };
        // The old rule goes before the new one, which takes its name; both
        // may run the system's tools, so off the async threads.
        let door = wanted.map(|port| (port, self.door(port)));
        let open = self.open;
        let result = tokio::task::spawn_blocking(move || {
            drop(stale);
            door.map(|(port, door)| (port, door.and_then(|door| open(&door))))
        })
        .await;
        let what = self.kind.what();
        let mut state = lock(&self.state);
        match result {
            Ok(None) => info!("the firewall is closed to {what} again"),
            Ok(Some((port, Ok(guard)))) => {
                info!(port, "{what} can be reached from this computer's networks");
                state.open = Some((port, guard));
                state.failed = None;
            }
            Ok(Some((port, Err(e)))) => {
                // Said once per problem, not at every retry.
                if state.failed.as_ref().is_none_or(|(p, why, _)| *p != port || *why != e) {
                    warn!(port, "the firewall could not be opened for {what}: {e}");
                }
                state.failed = Some((port, e, now));
            }
            Err(e) => {
                if let Some(port) = wanted {
                    state.failed = Some((port, format!("the firewall could not be opened: {e}"), now));
                }
            }
        }
    }

    /// What the firewall is asked to let in on `port`.
    fn door(&self, port: u16) -> Result<Door, String> {
        let missing = || match self.kind {
            DoorKind::WebVersion => "Captun's web version is not installed beside the service".to_owned(),
            DoorKind::ProxyServer => "the service cannot tell where its own program is".to_owned(),
        };
        let program = self.program.clone().ok_or_else(missing)?;
        if self.needs_program && !program.is_file() {
            return Err(missing());
        }
        Ok(Door { kind: self.kind, program, port })
    }

    pub(crate) fn standing(&self) -> Standing {
        let state = lock(&self.state);
        let Some(port) = state.wanted else { return Standing::Off };
        let open = state.open.as_ref().is_some_and(|(open, _)| *open == port);
        let failure = state.failed.as_ref().filter(|(failed, ..)| *failed == port).map(|(_, why, _)| why.clone());
        match (open, failure) {
            (true, _) => Standing::Open(port),
            (false, Some(why)) => Standing::Failed(port, why),
            (false, None) => Standing::Opening(port),
        }
    }

    /// Closes the firewall again, when the service stops.
    pub(crate) async fn close(&self) {
        let _guard = self.ctl.lock().await;
        let open = lock(&self.state).open.take();
        if open.is_some() {
            let _ = tokio::task::spawn_blocking(move || drop(open)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// The doors opened and closed, in order, by the stand-in firewall.
    static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static FAILING: AtomicUsize = AtomicUsize::new(0);
    /// These tests share the stand-in, so they run one at a time.
    static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct Closes(u16);

    impl Drop for Closes {
        fn drop(&mut self) {
            lock(&LOG).push(format!("close {}", self.0));
        }
    }

    fn fake(door: &Door) -> Result<Guard, String> {
        if FAILING.load(Ordering::SeqCst) > 0 {
            lock(&LOG).push(format!("refused {}", door.port));
            return Err("access is denied".into());
        }
        lock(&LOG).push(format!("open {} for {}", door.port, door.program.display()));
        Ok(Box::new(Closes(door.port)))
    }

    fn web() -> FirewallDoor {
        FirewallDoor::new(DoorKind::WebVersion, Some("captun-web".into()), fake, false)
    }

    fn log() -> Vec<String> {
        std::mem::take(&mut *lock(&LOG))
    }

    #[tokio::test]
    async fn the_firewall_follows_the_setting_and_its_port() {
        let _one = ONE_AT_A_TIME.lock().await;
        FAILING.store(0, Ordering::SeqCst);
        log();
        let door = web();
        let now = Instant::now();
        assert_eq!(door.standing(), Standing::Off, "off until asked for");
        assert_eq!(door.standing().for_web(), WebAccessStatus::default());

        door.reconcile_at(Some(7373), now).await;
        assert_eq!(door.standing(), Standing::Open(7373));
        assert_eq!(door.standing().for_web(), WebAccessStatus { state: WebAccessState::Open, port: Some(7373), error: None });
        assert_eq!(log(), ["open 7373 for captun-web"]);
        // Asked again with nothing changed (the monitor, every two seconds).
        door.reconcile_at(Some(7373), now).await;
        assert!(log().is_empty());

        // Another port: the old rule goes first, as the new one takes its name.
        door.reconcile_at(Some(8443), now).await;
        assert_eq!(log(), ["close 7373", "open 8443 for captun-web"]);
        assert_eq!(door.standing(), Standing::Open(8443));

        door.reconcile_at(None, now).await;
        assert_eq!(log(), ["close 8443"]);
        assert_eq!(door.standing(), Standing::Off);

        // Open when the service stops: closed with it.
        door.reconcile_at(Some(7373), now).await;
        door.close().await;
        assert_eq!(log(), ["open 7373 for captun-web", "close 7373"]);
    }

    #[tokio::test]
    async fn a_firewall_that_cannot_be_opened_is_said_and_tried_again_later() {
        let _one = ONE_AT_A_TIME.lock().await;
        log();
        FAILING.store(1, Ordering::SeqCst);
        let door = web();
        let start = Instant::now();
        door.reconcile_at(Some(7373), start).await;
        assert_eq!(door.standing(), Standing::Failed(7373, "access is denied".into()));
        let failed = door.standing().for_web();
        assert_eq!((failed.state, failed.port), (WebAccessState::Failed, Some(7373)));
        assert_eq!(failed.error.as_deref(), Some("access is denied"));
        // Not at every tick of the monitor.
        door.reconcile_at(Some(7373), start + Duration::from_secs(10)).await;
        assert_eq!(log(), ["refused 7373"]);
        // Another port is tried at once: it is another question.
        door.reconcile_at(Some(7400), start + Duration::from_secs(11)).await;
        assert_eq!(log(), ["refused 7400"]);
        assert_eq!(door.standing(), Standing::Failed(7400, "access is denied".into()));

        FAILING.store(0, Ordering::SeqCst);
        door.reconcile_at(Some(7400), start + Duration::from_secs(20)).await;
        assert!(log().is_empty(), "still waiting");
        door.reconcile_at(Some(7400), start + Duration::from_secs(45)).await;
        assert_eq!(log(), ["open 7400 for captun-web"]);
        assert_eq!(door.standing(), Standing::Open(7400));

        // Turned off while it could not be opened: nothing is left to say.
        FAILING.store(1, Ordering::SeqCst);
        let other = web();
        other.reconcile_at(Some(7373), start).await;
        assert_eq!(other.standing().for_web().state, WebAccessState::Failed);
        other.reconcile_at(None, start).await;
        assert_eq!(other.standing(), Standing::Off);
        FAILING.store(0, Ordering::SeqCst);
        log();
    }

    #[tokio::test]
    async fn a_program_that_is_not_installed_is_not_let_in() {
        let _one = ONE_AT_A_TIME.lock().await;
        log();
        let missing = std::env::temp_dir().join("captun-no-such-folder").join("captun-web.exe");
        let door = FirewallDoor::new(DoorKind::WebVersion, Some(missing), fake, true);
        door.reconcile_at(Some(7373), Instant::now()).await;
        let Standing::Failed(7373, why) = door.standing() else { panic!("{:?}", door.standing()) };
        assert!(why.contains("not installed"), "{why}");
        assert!(log().is_empty(), "the firewall is not asked");

        // Where no rule names the program, the way in is open all the same.
        let elsewhere = FirewallDoor::untouched(DoorKind::WebVersion);
        elsewhere.reconcile_at(Some(7373), Instant::now()).await;
        assert_eq!(elsewhere.standing(), Standing::Open(7373));
    }

    /// The proxy server's door names the service's own program, and stands
    /// apart from the web version's.
    #[tokio::test]
    async fn each_program_has_a_door_of_its_own() {
        let _one = ONE_AT_A_TIME.lock().await;
        FAILING.store(0, Ordering::SeqCst);
        log();
        let proxy = FirewallDoor::new(DoorKind::ProxyServer, Some("captun-daemon".into()), fake, false);
        let web = web();
        let now = Instant::now();
        proxy.reconcile_at(Some(7374), now).await;
        web.reconcile_at(Some(7373), now).await;
        assert_eq!(log(), ["open 7374 for captun-daemon", "open 7373 for captun-web"]);
        proxy.reconcile_at(None, now).await;
        assert_eq!(log(), ["close 7374"]);
        assert_eq!((proxy.standing(), web.standing()), (Standing::Off, Standing::Open(7373)));
        web.close().await;
        log();
    }
}
