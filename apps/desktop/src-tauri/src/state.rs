use std::{
    collections::VecDeque,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use captun_core::{Config, config::ConfigError};
use captun_ipc::{
    CallError, DnsQueryBatch, DnsQueryLog, Endpoint, Event, IpcClient, Request, Response, SettingsHome, Token, TokenError,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::{RwLock, mpsc};

use crate::{
    error::{CommandError, ErrorKind, NOT_THE_SERVICE},
    paths,
    settings::{Loaded, Settings},
};

const RECONNECT_INTERVAL: Duration = Duration::from_secs(2);

const NOT_RUNNING: &str = "The Captun service is not running.";
const OLDER_SERVICE_STOPPING: &str =
    "An older Captun service is running. Captun is stopping it so the new one can start.";
const OLDER_SERVICE_STOPPED: &str = "An older Captun service was running. It was stopped so the new one can start.";
const OLDER_SERVICE_KEPT: &str =
    "An older Captun service is running and did not stop when asked. Restart the computer, then press Start.";
/// The service starts with the computer, set up by another account: its
/// key is that account's to read.
const ANOTHER_ACCOUNTS: &str =
    "Captun starts with this computer for another account. Only that account, or an administrator, can manage it from here.";

/// Which run of an older service was asked to stop (by its token: each run
/// writes a new one), and how that went.
type OlderServiceAsked = Mutex<Option<(Token, &'static str)>>;

/// Pushed to the webview as the `connection` event whenever it changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ConnectionStatus {
    pub(crate) connected: bool,
    pub(crate) service_version: Option<String>,
    pub(crate) error: Option<String>,
    pub(crate) token_path: String,
    pub(crate) endpoint: String,
    /// Where the settings are saved (encrypted).
    pub(crate) settings_path: String,
    /// Settings changed while the service was off and not handed over yet.
    pub(crate) config_pending: bool,
    /// Why the service refused the saved settings, if it did.
    pub(crate) config_sync_error: Option<String>,
    /// Why saved settings could not be opened when Captun started, if so.
    pub(crate) settings_notice: Option<String>,
    /// Something about the service to show on screen while not connected:
    /// an older service is being or was stopped (which turned its sharing
    /// off), or another program answered in its place. Unlike `error`, never
    /// just "not running"; cleared once connected.
    pub(crate) service_notice: Option<String>,
    /// The connected service keeps the settings itself (it starts with the
    /// computer, or is a server's): this app reads them from it, and what
    /// it saves is a copy.
    pub(crate) settings_kept_by_service: bool,
}

/// The single service connection shared by all commands, and the saved
/// settings. A background loop owns (re)connecting; commands only borrow the
/// current client.
///
/// The GUI keeps the settings: the service holds them in memory only, is
/// handed the saved ones whenever it (re)connects, and every change it
/// accepts is saved here.
pub(crate) struct AppState {
    client: RwLock<Option<Arc<IpcClient>>>,
    status: Mutex<ConnectionStatus>,
    endpoint: Endpoint,
    token_path: PathBuf,
    settings: Settings,
    /// What is saved now (`None` until something is). Held across a save, so
    /// saves land in the order they were made.
    saved: tokio::sync::Mutex<Option<Config>>,
    older_service: OlderServiceAsked,
}

impl AppState {
    pub(crate) fn new() -> Self {
        Self::at(Endpoint::default_service(), paths::token_path(), Settings::new())
    }

    /// A state that connects at `endpoint` with the key in `token_path`
    /// and keeps its settings in `settings`: the app has one of its own,
    /// and each test one that touches nothing of the app.
    fn at(endpoint: Endpoint, token_path: PathBuf, settings: Settings) -> Self {
        let (saved, notice) = match settings.load() {
            Loaded::Saved(config) => (Some(*config), None),
            Loaded::Missing => (None, None),
            Loaded::Unreadable(why) => (None, Some(why)),
        };
        let status = ConnectionStatus {
            connected: false,
            service_version: None,
            error: None,
            token_path: token_path.display().to_string(),
            endpoint: endpoint.as_str().to_owned(),
            settings_path: settings.location().display().to_string(),
            config_pending: false,
            config_sync_error: None,
            settings_notice: notice,
            service_notice: None,
            settings_kept_by_service: false,
        };
        Self {
            client: RwLock::new(None),
            status: Mutex::new(status),
            endpoint,
            token_path,
            settings,
            saved: tokio::sync::Mutex::new(saved),
            older_service: Mutex::new(None),
        }
    }

    pub(crate) fn token_path(&self) -> &Path {
        &self.token_path
    }

    /// Where the service listens, as the web version is told too.
    pub(crate) fn endpoint(&self) -> &str {
        self.endpoint.as_str()
    }

    /// What the saved settings say about the web version.
    pub(crate) async fn web_settings(&self) -> captun_core::config::WebConfig {
        self.saved.lock().await.as_ref().map(|config| config.web).unwrap_or_default()
    }

    /// The saved settings, or defaults when nothing has been saved yet.
    pub(crate) async fn saved_or_default(&self) -> Config {
        self.saved.lock().await.clone().unwrap_or_default()
    }

    /// Whether the saved settings were refused by the service and wait to be
    /// fixed; until then they, not the service's copy, are what to show.
    pub(crate) fn sync_failed(&self) -> bool {
        self.lock_status().config_sync_error.is_some()
    }

    /// Saves `config` unless that is what is saved already.
    fn persist(&self, saved: &mut Option<Config>, config: &Config) -> Result<(), ConfigError> {
        if saved.as_ref() != Some(config) {
            self.settings.save(config)?;
            *saved = Some(config.clone());
        }
        Ok(())
    }

    /// Saves edits made while the service is off; it gets them when it starts.
    pub(crate) async fn save_offline(&self, app: &AppHandle, config: &Config) -> Result<(), ConfigError> {
        self.persist(&mut *self.saved.lock().await, config)?;
        self.update_status(app, |s| {
            s.config_pending = true;
            s.settings_notice = None;
        });
        Ok(())
    }

    /// Saves settings the service has just accepted.
    pub(crate) async fn save_accepted(&self, app: &AppHandle, config: &Config) -> Result<(), ConfigError> {
        self.persist(&mut *self.saved.lock().await, config)?;
        self.update_status(app, |s| {
            s.config_pending = false;
            s.config_sync_error = None;
            s.settings_notice = None;
        });
        Ok(())
    }

    /// Saves the service's settings after it changed them itself (a device's
    /// profile, a phone it added). Skipped while the saved settings wait to be
    /// fixed, so a refusal never overwrites them.
    pub(crate) async fn save_from_service(&self) {
        // Fetched under the lock, so a slower fetch can never save older settings.
        let mut saved = self.saved.lock().await;
        if self.sync_failed() {
            return;
        }
        match self.call(Request::GetConfig).await {
            Ok(Response::Config(config)) => {
                if let Err(e) = self.persist(&mut saved, &config) {
                    tracing::warn!("cannot save the settings: {e}");
                }
            }
            Ok(other) => tracing::warn!("unexpected answer to GetConfig: {other:?}"),
            Err(e) => tracing::debug!("cannot fetch the settings to save them: {}", e.message),
        }
    }

    /// Settles a fresh connection before any command can use it. A service
    /// this app started (or one that keeps its own settings but has none
    /// yet) gets the saved settings; with nothing saved yet, its settings
    /// are saved as they are. A service that keeps the settings itself is
    /// never handed any: its own are read and kept here as a copy. Returns
    /// who keeps them, and what went wrong if something did.
    async fn hand_over(&self, client: &IpcClient) -> (SettingsHome, Option<String>) {
        let home = match client.call(Request::GetStatus).await {
            Ok(Response::Status(status)) => status.settings,
            // A service that cannot say is one from before it could keep any.
            _ => SettingsHome::App,
        };
        let mut saved = self.saved.lock().await;
        let ours = match home {
            SettingsHome::Service => None,
            SettingsHome::App | SettingsHome::ServiceEmpty => saved.clone(),
        };
        let problem = match ours {
            Some(config) => match client.call(Request::SetConfig(Box::new(config))).await {
                Ok(Response::Ok) => None,
                Ok(other) => Some(format!("Unexpected response from the service: {other:?}")),
                Err(e) => Some(format!("The service did not accept the saved settings: {e}")),
            },
            None => match client.call(Request::GetConfig).await {
                Ok(Response::Config(config)) => {
                    if let Err(e) = self.persist(&mut saved, &config) {
                        tracing::warn!("cannot save the settings: {e}");
                    }
                    None
                }
                Ok(other) => Some(format!("Unexpected response from the service: {other:?}")),
                Err(e) => Some(format!("Cannot read the service's settings: {e}")),
            },
        };
        (home, problem)
    }

    /// Brings the settings of a service that keeps its own back into this
    /// app's file, before that service is removed. With no service running,
    /// the copy this app kept as it went is what there is.
    pub(crate) async fn take_settings_back(&self, app: &AppHandle) -> Result<(), CommandError> {
        let mut saved = self.saved.lock().await;
        match self.call(Request::GetConfig).await {
            Ok(Response::Config(config)) => {
                self.persist(&mut saved, &config).map_err(|e| {
                    CommandError::new(ErrorKind::Internal, format!("The settings could not be saved in this app, so nothing was changed: {e}"))
                })?;
                self.update_status(app, |s| s.settings_notice = None);
                Ok(())
            }
            Ok(other) => Err(CommandError::unexpected(&other)),
            Err(e) if e.code == ErrorKind::NotConnected => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn status(&self) -> ConnectionStatus {
        self.lock_status().clone()
    }

    pub(crate) async fn call(&self, request: Request) -> Result<Response, CommandError> {
        let client = self.client.read().await.clone();
        match client {
            Some(client) if client.is_connected() => Ok(client.call(request).await?),
            _ => Err(CommandError::not_connected()),
        }
    }

    fn lock_status(&self) -> MutexGuard<'_, ConnectionStatus> {
        self.status.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Applies `change` and emits the status only when something actually
    /// changed, so a retry loop against a stopped service does not spam the
    /// webview.
    fn update_status(&self, app: &AppHandle, change: impl FnOnce(&mut ConnectionStatus)) {
        let snapshot = {
            let mut status = self.lock_status();
            let mut next = status.clone();
            change(&mut next);
            if *status == next {
                return;
            }
            *status = next.clone();
            next
        };
        if let Err(e) = app.emit("connection", snapshot) {
            tracing::warn!("cannot emit connection status: {e}");
        }
    }

    async fn connect_once(&self, app: &AppHandle) -> Result<(IpcClient, mpsc::Receiver<Event>), Failure> {
        let token = match Token::read(&self.token_path) {
            Ok(token) => token,
            Err(TokenError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => return Err(Failure::NotRunning),
            // The key of a service that starts with the computer is for
            // the account that set it up.
            Err(TokenError::Io { source, .. }) if source.kind() == io::ErrorKind::PermissionDenied && crate::boot::installed().await => {
                return Err(Failure::Notice(ANOTHER_ACCOUNTS));
            }
            Err(other) => return Err(Failure::Other(other.to_string())),
        };
        match IpcClient::connect(&self.endpoint, &token).await {
            Ok(connected) => Ok(connected),
            // It keeps the name the new service needs: stop it, then the
            // usual start (or reconnect) follows.
            Err(e) if e.is_older_service() => {
                let stopping = || self.update_status(app, |s| s.service_notice = Some(OLDER_SERVICE_STOPPING.to_owned()));
                Err(Failure::Notice(stop_older_service(&self.endpoint, &token, &self.older_service, stopping).await))
            }
            Err(e) => Err(failure(e)),
        }
    }
}

/// Why an attempt to connect failed.
#[derive(Debug, PartialEq, Eq)]
enum Failure {
    /// No token, or nothing holds the service's name.
    NotRunning,
    /// Also shown on screen, as `service_notice`.
    Notice(&'static str),
    Other(String),
}

impl Failure {
    /// For `error`.
    fn into_message(self) -> String {
        match self {
            Self::NotRunning => NOT_RUNNING.to_owned(),
            Self::Notice(notice) => notice.to_owned(),
            Self::Other(message) => message,
        }
    }
}

/// A failed [`IpcClient::connect`], other than an older service.
fn failure(e: CallError) -> Failure {
    match e {
        CallError::NotTheService => Failure::Notice(NOT_THE_SERVICE),
        CallError::Io(io) if io.kind() == io::ErrorKind::NotFound => Failure::NotRunning,
        e => Failure::Other(CommandError::from(e).message),
    }
}

/// The notice to show after a failed attempt. That an older service was
/// stopped explains why none is running, so "not running" leaves it up; any
/// other lasts only as long as what it describes.
fn notice_after(shown: Option<String>, failure: &Failure) -> Option<String> {
    match failure {
        Failure::Notice(notice) => Some((*notice).to_owned()),
        Failure::NotRunning if shown.as_deref() == Some(OLDER_SERVICE_STOPPED) => shown,
        Failure::NotRunning | Failure::Other(_) => None,
    }
}

/// Asks a service from before this app's protocol to stop, once per run of
/// it, over its own protocol and with nothing but that request. `stopping`
/// runs just before it is asked, as waiting for it to go can take a while.
async fn stop_older_service(
    endpoint: &Endpoint,
    token: &Token,
    asked: &OlderServiceAsked,
    stopping: impl FnOnce(),
) -> &'static str {
    let earlier = lock(asked).as_ref().filter(|(before, _)| before == token).map(|&(_, outcome)| outcome);
    if let Some(outcome) = earlier {
        return outcome;
    }
    stopping();
    let outcome = match IpcClient::shutdown_legacy(endpoint, token).await {
        Ok(()) => {
            tracing::info!("stopped an older Captun service so the new one can start");
            OLDER_SERVICE_STOPPED
        }
        Err(e) => {
            tracing::warn!("cannot stop the older Captun service: {e}");
            OLDER_SERVICE_KEPT
        }
    };
    *lock(asked) = Some((token.clone(), outcome));
    outcome
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Keeps one live connection to the service, retrying every couple of
/// seconds, and forwards the service's events to the webview as `ipc-event`
/// (see [`forward`]).
pub(crate) fn spawn_connection_loop(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            let state = app.state::<AppState>();
            let current = state.client.read().await.clone();
            if !current.as_ref().is_some_and(|c| c.is_connected()) {
                // A connection that was up has gone down: the service stopped.
                if current.is_some() {
                    tauri::async_runtime::spawn(after_service_lost(app.clone()));
                }
                state.client.write().await.take();
                match state.connect_once(&app).await {
                    Ok((client, events)) => {
                        let version = client.service_version().to_owned();
                        let (home, sync_error) = state.hand_over(&client).await;
                        if let Some(message) = &sync_error {
                            tracing::warn!("{message}");
                        }
                        *state.client.write().await = Some(Arc::new(client));
                        state.update_status(&app, |s| {
                            s.connected = true;
                            s.service_version = Some(version);
                            s.error = None;
                            s.service_notice = None;
                            s.config_pending &= sync_error.is_some();
                            s.config_sync_error = sync_error;
                            s.settings_kept_by_service = home != SettingsHome::App;
                        });
                        forward_events(app.clone(), events);
                    }
                    Err(failure) => state.update_status(&app, |s| {
                        s.connected = false;
                        s.service_version = None;
                        s.service_notice = notice_after(s.service_notice.take(), &failure);
                        s.error = Some(failure.into_message());
                    }),
                }
            }
            tokio::time::sleep(RECONNECT_INTERVAL).await;
        }
    });
}

/// The service went away without turning sharing off first (a crash, a
/// kill; a clean stop turns the hotspot off before it goes): Windows keeps the
/// hotspot up and shares this computer's internet with it directly, around
/// every outbound. With the kill switch on, the GUI turns the hotspot off.
async fn after_service_lost(app: AppHandle) {
    let config = app.state::<AppState>().saved_or_default().await;
    if !(config.network.transparent_routing && config.network.kill_switch) {
        return;
    }
    let backend = captun_platform::default_backend();
    if !backend.state().await.is_ok_and(|state| state.running) {
        return;
    }
    // A service is back already (it was started again, or one that starts
    // with the computer took over): the hotspot is its to run.
    if app.state::<AppState>().status().connected {
        return;
    }
    tracing::warn!("the service stopped while sharing; turning the hotspot off so devices do not go out directly");
    if let Err(e) = backend.stop().await {
        tracing::warn!("cannot turn the hotspot off: {e}");
    }
}

fn forward_events(app: AppHandle, events: mpsc::Receiver<Event>) {
    tauri::async_runtime::spawn(async move {
        forward(events, |event| {
            if matches!(event, Event::ConfigChanged) {
                let app = app.clone();
                tauri::async_runtime::spawn(async move { app.state::<AppState>().save_from_service().await });
            }
            if let Err(e) = app.emit("ipc-event", &event) {
                tracing::warn!("cannot forward service event: {e}");
            }
        })
        .await;
    });
}

/// How often name lookups go to the webview, together.
const LOOKUPS_EVERY: Duration = Duration::from_millis(250);
/// The most lookups one batch carries; the newest are kept.
const LOOKUPS_KEPT: usize = 500;

/// Hands the service's events to `emit` until the connection drops. Name
/// lookups go as one `DnsQueries` batch per [`LOOKUPS_EVERY`], since one
/// webview message per lookup can flood it on a busy network; the service's
/// log is not passed on, as the webview shows none. The rest goes at once,
/// the devices' speeds (`Traffic`, once a second at most) among them.
async fn forward(mut events: mpsc::Receiver<Event>, mut emit: impl FnMut(Event)) {
    let mut lookups = Lookups::default();
    // The first tick a full interval in, so the first lookups are not split.
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + LOOKUPS_EVERY, LOOKUPS_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Some(event) => {
                    if let Some(event) = lookups.sort(event) {
                        emit(event);
                    }
                }
                // The client closes the channel when the connection drops.
                None => break,
            },
            _ = tick.tick() => {
                if let Some(batch) = lookups.take() {
                    emit(Event::DnsQueries(batch));
                }
            }
        }
    }
    // What came in before the drop still goes.
    if let Some(batch) = lookups.take() {
        emit(Event::DnsQueries(batch));
    }
}

/// Name lookups waiting for the next batch: the newest [`LOOKUPS_KEPT`],
/// oldest first, and how many were left out.
#[derive(Debug, Default)]
struct Lookups {
    entries: VecDeque<DnsQueryLog>,
    dropped: u32,
}

impl Lookups {
    /// Keeps name lookups for the next batch and leaves out the service's
    /// log; anything else is handed back to go at once.
    fn sort(&mut self, event: Event) -> Option<Event> {
        match event {
            Event::DnsQuery(entry) => self.push(entry),
            Event::DnsQueries(batch) => {
                self.dropped = self.dropped.saturating_add(batch.dropped);
                batch.entries.into_iter().for_each(|entry| self.push(entry));
            }
            Event::Log(_) => {}
            other => return Some(other),
        }
        None
    }

    fn push(&mut self, entry: DnsQueryLog) {
        if self.entries.len() >= LOOKUPS_KEPT {
            self.entries.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        self.entries.push_back(entry);
    }

    /// The batch to send, if anything came in since the last one.
    fn take(&mut self) -> Option<DnsQueryBatch> {
        if self.entries.is_empty() && self.dropped == 0 {
            return None;
        }
        Some(DnsQueryBatch { entries: self.entries.drain(..).collect(), dropped: std::mem::take(&mut self.dropped) })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use captun_ipc::{IpcListener, PipeAccess, split};
    use serde_json::{Value, json};

    use super::*;

    fn test_endpoint(name: &str) -> Endpoint {
        #[cfg(windows)]
        return Endpoint::new(format!(r"\\.\pipe\captun-desktop-test-{name}-{}", std::process::id()));
        #[cfg(unix)]
        return Endpoint::new(std::env::temp_dir().join(format!("captun-desktop-test-{name}-{}.sock", std::process::id())).display().to_string());
    }

    /// A service from before version 2 that stops when asked, counting the
    /// connections it gets.
    fn spawn_old_service(endpoint: &Endpoint, connections: Arc<AtomicUsize>) {
        let mut listener = IpcListener::bind(endpoint, &PipeAccess::InteractiveUsers).unwrap();
        tokio::spawn(async move {
            while let Ok(stream) = listener.accept().await {
                connections.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let (mut rx, mut tx) = split::<_, Value, Value>(stream);
                    let Ok(Some(_greeting)) = rx.next().await else { return };
                    tx.send(&json!({ "type": "welcome", "version": 1, "service_version": "0.0.9" })).await.unwrap();
                    while let Ok(Some(frame)) = rx.next().await {
                        if frame["request"]["method"] == "shutdown" {
                            let stopped = json!({ "type": "response", "id": frame["id"], "result": { "Ok": { "kind": "ok" } } });
                            tx.send(&stopped).await.unwrap();
                            return;
                        }
                    }
                });
            }
        });
    }

    /// What a stand-in service was asked, in order.
    type Asked = Arc<Mutex<Vec<String>>>;

    /// A service of today's protocol with `settings` of its own, that says
    /// `home` keeps them, takes whatever it is handed and stops when asked.
    fn spawn_service(endpoint: &Endpoint, token: Token, home: SettingsHome, settings: Config, asked: Asked) {
        use captun_ipc::{ClientFrame, ServerFrame, ServiceStatus, handshake};
        let mut listener = IpcListener::bind(endpoint, &PipeAccess::InteractiveUsers).unwrap();
        tokio::spawn(async move {
            let settings = Arc::new(Mutex::new(settings));
            while let Ok(stream) = listener.accept().await {
                let (token, settings, asked) = (token.clone(), settings.clone(), asked.clone());
                let (mut rx, mut tx) = split::<_, ClientFrame, ServerFrame>(stream);
                if handshake::accept(&mut rx, &mut tx, &token, "0.1.0").await.is_err() {
                    continue;
                }
                while let Ok(Some(ClientFrame::Request { id, request })) = rx.next().await {
                    let (name, answer, stop) = match request {
                        Request::GetStatus => {
                            // Only who keeps the settings matters here.
                            let status: ServiceStatus = serde_json::from_value(json!({
                                "service_version": "0.1.0", "platform": "test", "uptime_secs": 1,
                                "hotspot": { "state": "stopped", "ssid": null, "interface": null, "gateway": null, "max_clients": null, "error": null },
                                "clients_online": 0, "dns_running": false,
                                "capabilities": { "hotspot": true, "band_selection": true, "per_client_routing": true, "tls_inspection": false, "wifi_isolation": false, "notes": [] },
                                "settings": home,
                            }))
                            .unwrap();
                            ("get_status", Response::Status(Box::new(status)), false)
                        }
                        Request::GetConfig => ("get_config", Response::Config(Box::new(lock(&settings).clone())), false),
                        Request::SetConfig(config) => {
                            *lock(&settings) = *config;
                            ("set_config", Response::Ok, false)
                        }
                        Request::Shutdown => ("shutdown", Response::Ok, true),
                        _ => ("other", Response::Ok, false),
                    };
                    lock(&asked).push(name.to_owned());
                    tx.send(&ServerFrame::Response { id, result: Ok(answer) }).await.unwrap();
                    if stop {
                        // Gone, name and all.
                        return;
                    }
                }
            }
        });
    }

    fn named(ssid: &str) -> Config {
        let mut config = Config::default();
        config.hotspot.ssid = ssid.into();
        config
    }

    /// An app state of its own in a new folder, with `saved` as its settings.
    fn state_with(name: &str, endpoint: Endpoint, saved: Option<&Config>) -> (AppState, PathBuf) {
        let dir = std::env::temp_dir().join(format!("captun-desktop-state-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let settings = Settings::at(None, &dir);
        if let Some(config) = saved {
            settings.save(config).unwrap();
        }
        (AppState::at(endpoint, dir.join("no-key"), settings), dir)
    }

    /// The rule that keeps both sides' settings safe: a service this app
    /// started gets the app's; one that keeps its own is never handed any,
    /// and the app takes a copy of its instead; one that keeps its own but
    /// has none yet takes the app's as its own.
    #[tokio::test]
    async fn settings_go_to_a_service_that_keeps_none_and_come_from_one_that_keeps_its_own() {
        for (home, service_ends_with, app_ends_with, pushed) in [
            (SettingsHome::App, "The app's", "The app's", true),
            (SettingsHome::ServiceEmpty, "The app's", "The app's", true),
            (SettingsHome::Service, "The service's", "The service's", false),
        ] {
            let name = format!("{home:?}").to_lowercase();
            let endpoint = test_endpoint(&name);
            let token = Token::generate();
            let asked = Asked::default();
            spawn_service(&endpoint, token.clone(), home, named("The service's"), asked.clone());
            let (state, dir) = state_with(&name, endpoint.clone(), Some(&named("The app's")));
            let (client, _events) = IpcClient::connect(&endpoint, &token).await.unwrap();

            let (told, problem) = state.hand_over(&client).await;
            assert_eq!((told, problem), (home, None));
            assert_eq!(lock(&asked).contains(&"set_config".to_owned()), pushed, "{home:?}: {:?}", lock(&asked));
            let Ok(Response::Config(service)) = client.call(Request::GetConfig).await else { panic!("no settings") };
            assert_eq!(service.hotspot.ssid, service_ends_with, "{home:?}");
            assert_eq!(state.saved_or_default().await.hotspot.ssid, app_ends_with, "{home:?}");
            // And what is on disk is what the app holds: the next start reads it.
            let Loaded::Saved(on_disk) = Settings::at(None, &dir).load() else { panic!("nothing saved") };
            assert_eq!(on_disk.hotspot.ssid, app_ends_with, "{home:?}");
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// With nothing saved yet (a first run), the app keeps what the service
    /// has, whoever keeps the settings.
    #[tokio::test]
    async fn an_app_with_no_settings_yet_takes_the_services() {
        let endpoint = test_endpoint("first-run");
        let token = Token::generate();
        let asked = Asked::default();
        spawn_service(&endpoint, token.clone(), SettingsHome::App, named("The service's"), asked.clone());
        let (state, dir) = state_with("first-run", endpoint.clone(), None);
        let (client, _events) = IpcClient::connect(&endpoint, &token).await.unwrap();
        assert_eq!(state.hand_over(&client).await, (SettingsHome::App, None));
        assert!(!lock(&asked).contains(&"set_config".to_owned()));
        assert_eq!(state.saved_or_default().await.hotspot.ssid, "The service's");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn each_run_of_an_older_service_is_asked_to_stop_once() {
        let endpoint = test_endpoint("older");
        let connections = Arc::new(AtomicUsize::new(0));
        spawn_old_service(&endpoint, connections.clone());
        let asked = OlderServiceAsked::default();
        let told = AtomicUsize::new(0);
        let stopping = || {
            told.fetch_add(1, Ordering::SeqCst);
        };

        let token = Token::generate();
        assert_eq!(stop_older_service(&endpoint, &token, &asked, stopping).await, OLDER_SERVICE_STOPPED);
        assert_eq!(stop_older_service(&endpoint, &token, &asked, stopping).await, OLDER_SERVICE_STOPPED);
        assert_eq!(connections.load(Ordering::SeqCst), 1, "the same run is asked once");
        assert_eq!(told.load(Ordering::SeqCst), 1, "and the window told once that it is being stopped");

        // Another run writes another token, and is asked in its turn.
        assert_eq!(stop_older_service(&endpoint, &Token::generate(), &asked, stopping).await, OLDER_SERVICE_STOPPED);
        assert_eq!((connections.load(Ordering::SeqCst), told.load(Ordering::SeqCst)), (2, 2));
    }

    #[tokio::test]
    async fn an_older_service_that_cannot_be_reached_is_reported() {
        let endpoint = test_endpoint("gone");
        let asked = OlderServiceAsked::default();
        let token = Token::generate();
        assert_eq!(stop_older_service(&endpoint, &token, &asked, || {}).await, OLDER_SERVICE_KEPT);
        assert_eq!(stop_older_service(&endpoint, &token, &asked, || {}).await, OLDER_SERVICE_KEPT);
    }

    #[test]
    fn what_holds_the_name_is_shown_on_screen_and_not_running_is_not() {
        assert_eq!(failure(CallError::NotTheService), Failure::Notice(NOT_THE_SERVICE));
        assert_eq!(failure(CallError::Io(io::ErrorKind::NotFound.into())), Failure::NotRunning);
        let Failure::Other(other) = failure(CallError::Timeout) else { panic!("a timeout is no notice") };
        assert_eq!(Failure::Other(other.clone()).into_message(), other);
        assert_eq!(Failure::NotRunning.into_message(), NOT_RUNNING);
        assert_eq!(Failure::Notice(NOT_THE_SERVICE).into_message(), NOT_THE_SERVICE);
    }

    #[test]
    fn the_note_that_an_older_service_was_stopped_outlasts_not_running() {
        let stopped = Some(OLDER_SERVICE_STOPPED.to_owned());
        assert_eq!(notice_after(stopped.clone(), &Failure::NotRunning), stopped);
        assert_eq!(notice_after(stopped.clone(), &Failure::Other("Something else".into())), None);
        assert_eq!(notice_after(stopped, &Failure::Notice(NOT_THE_SERVICE)).as_deref(), Some(NOT_THE_SERVICE));
        // Being stopped, then stopped: the outcome replaces the wait.
        let stopping = Some(OLDER_SERVICE_STOPPING.to_owned());
        assert_eq!(notice_after(stopping, &Failure::Notice(OLDER_SERVICE_STOPPED)).as_deref(), Some(OLDER_SERVICE_STOPPED));
        // Another program, or an older service that would not stop, is
        // news only while it holds the name.
        for gone in [NOT_THE_SERVICE, OLDER_SERVICE_KEPT] {
            assert_eq!(notice_after(Some(gone.to_owned()), &Failure::NotRunning), None, "{gone}");
        }
        assert_eq!(notice_after(None, &Failure::NotRunning), None);
    }

    fn lookup(at_ms: u64) -> DnsQueryLog {
        DnsQueryLog {
            at_ms,
            client: None,
            client_ip: std::net::Ipv4Addr::new(192, 168, 137, 2).into(),
            name: "example.com".into(),
            qtype: "A".into(),
            outcome: "NOERROR".into(),
            answers: Vec::new(),
            upstream: None,
            latency_ms: 1,
        }
    }

    fn times(batch: &DnsQueryBatch) -> Vec<u64> {
        batch.entries.iter().map(|entry| entry.at_ms).collect()
    }

    #[test]
    fn a_batch_keeps_the_newest_lookups_oldest_first_and_counts_the_rest() {
        let mut lookups = Lookups::default();
        assert_eq!(lookups.take(), None, "nothing came in");
        let total = LOOKUPS_KEPT as u64 + 20;
        for at in 0..total {
            assert!(lookups.sort(Event::DnsQuery(lookup(at))).is_none());
        }
        let batch = lookups.take().unwrap();
        assert_eq!(batch.dropped, 20);
        assert_eq!(times(&batch), (20..total).collect::<Vec<_>>());
        assert_eq!(lookups.take(), None, "each lookup goes once");
    }

    #[test]
    fn the_services_own_batches_and_counts_join_in() {
        let mut lookups = Lookups::default();
        assert!(lookups.sort(Event::DnsQuery(lookup(1))).is_none());
        let from_service = DnsQueryBatch { entries: vec![lookup(2), lookup(3)], dropped: 7 };
        assert!(lookups.sort(Event::DnsQueries(from_service)).is_none());
        let batch = lookups.take().unwrap();
        assert_eq!((times(&batch), batch.dropped), (vec![1, 2, 3], 7));

        // A batch over the limit keeps its newest, and its count adds up.
        let big = DnsQueryBatch { entries: (0..LOOKUPS_KEPT as u64 + 5).map(lookup).collect(), dropped: 1 };
        assert!(lookups.sort(Event::DnsQueries(big)).is_none());
        let batch = lookups.take().unwrap();
        assert_eq!((batch.entries.len(), batch.dropped, batch.entries[0].at_ms), (LOOKUPS_KEPT, 6, 5));

        // Only a count still reaches the webview.
        assert!(lookups.sort(Event::DnsQueries(DnsQueryBatch { entries: Vec::new(), dropped: 2 })).is_none());
        assert_eq!(lookups.take(), Some(DnsQueryBatch { entries: Vec::new(), dropped: 2 }));
    }

    #[test]
    fn the_log_stays_behind_and_the_rest_goes_at_once() {
        let mut lookups = Lookups::default();
        let line =
            captun_ipc::LogLine { at_ms: 1, level: captun_ipc::LogLevel::Info, target: "t".into(), message: "m".into() };
        assert!(lookups.sort(Event::Log(line)).is_none());
        assert_eq!(lookups.take(), None);
        assert!(matches!(lookups.sort(Event::ConfigChanged), Some(Event::ConfigChanged)));
        assert!(matches!(lookups.sort(Event::Hotspot(Default::default())), Some(Event::Hotspot(_))));
        // Device speeds, once a second: as they come, never held for a batch.
        let speeds = captun_ipc::DeviceTraffic {
            mac: "02:00:00:00:00:07".parse().unwrap(),
            rx_bytes: 10,
            tx_bytes: 20,
            rx_bps: 80,
            tx_bps: 160,
            active_flows: 1,
        };
        let Some(Event::Traffic(passed)) = lookups.sort(Event::Traffic(vec![speeds])) else { panic!("held back") };
        assert_eq!(passed, [speeds]);
        assert_eq!(lookups.take(), None);
        // How an update of the online lists goes, as it comes, for the Rules page.
        let progress = captun_ipc::ListsProgress { updating: true, done: 3, total: 8, lists: Vec::new() };
        assert!(matches!(lookups.sort(Event::Lists(progress.clone())), Some(Event::Lists(sent)) if sent == progress));
    }

    #[tokio::test]
    async fn lookups_reach_the_webview_as_one_batch_per_tick() {
        let (tx, rx) = mpsc::channel(16);
        for at in 0..3 {
            tx.send(Event::DnsQuery(lookup(at))).await.unwrap();
        }
        tx.send(Event::ConfigChanged).await.unwrap();
        let emitted = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn({
            let emitted = emitted.clone();
            forward(rx, move |event| lock(&emitted).push(event))
        });

        // At once for the rest, on the next tick for the lookups.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while lock(&emitted).len() < 2 {
            assert!(tokio::time::Instant::now() < deadline, "no batch");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        {
            let seen = lock(&emitted);
            assert!(matches!(seen[0], Event::ConfigChanged));
            let Event::DnsQueries(batch) = &seen[1] else { panic!("not a batch: {:?}", seen[1]) };
            assert_eq!((times(batch), batch.dropped), (vec![0, 1, 2], 0));
        }

        // Lookups that came in just before the connection dropped still go.
        tx.send(Event::DnsQuery(lookup(9))).await.unwrap();
        drop(tx);
        tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
        let seen = lock(&emitted);
        assert_eq!(seen.len(), 3, "nothing else, no empty batches: {seen:?}");
        let Event::DnsQueries(last) = &seen[2] else { panic!("not a batch: {:?}", seen[2]) };
        assert_eq!(times(last), vec![9]);
    }
}
