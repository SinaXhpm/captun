//! "Manage from other devices": Captun's web version, run beside the native
//! app so its pages open in a browser on a phone or another computer on this
//! computer's networks.
//!
//! The app starts `captun-web`, the program a server runs, as the user and
//! without any rights of its own: it connects to the service as the app
//! does. It is started with a pipe for its input that the app holds for as
//! long as it should run. Closing the pipe stops it, and so does the app
//! ending in any way, since the system closes the pipe then. It answers this
//! computer's own networks only (`--local-only`), over HTTPS with a
//! certificate of its own, and nobody signs in before an admin password is
//! set, which the app does here (`--set-password`, the password on its
//! input, never among its arguments).
//!
//! It is started once the service says the firewall lets it in
//! (`ServiceStatus::web_access`): where the system would otherwise ask the
//! user about a program that starts listening, the rule is there first.

use std::{
    collections::VecDeque,
    io::{BufRead, BufReader, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{Arc, Mutex, MutexGuard},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use captun_core::{InterfaceKind, config::WebConfig};
use captun_ipc::{Request, Response, WebAccessState};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroizing;

use crate::{
    error::{CommandError, ErrorKind},
    paths,
    state::AppState,
};

/// How often the web version is looked at: whether it still runs, and
/// whether the settings ask for something else.
const TICK: Duration = Duration::from_secs(1);
/// How long after it stopped by itself it is started again.
const RETRY: Duration = Duration::from_secs(15);
/// How long it gets to stop when told to, before it is ended.
const STOP_PATIENCE: Duration = Duration::from_secs(3);
/// How long it has to stay up before it shows as running: one that cannot
/// listen (its port taken) gives up well within this.
const SETTLED: Duration = Duration::from_millis(1500);
/// The newest lines of what it said on its way out that are kept.
const LAST_WORDS: usize = 8;
/// What the web version itself asks of a password.
const MIN_PASSWORD: usize = 8;
const MAX_PASSWORD: usize = 1024;
/// The HTTPS certificate the web version makes on its first start.
const CERTIFICATE: &str = "https-certificate.der";
const PASSWORD_FILE: &str = "admin-password.json";

/// The web version's parts, when this copy of Captun came with them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Files {
    program: PathBuf,
    pages: PathBuf,
}

impl Files {
    /// The program beside the app, and the built pages: in `web` beside the
    /// app, else among the app's resources, else (a development build) where
    /// `npm run build` puts them.
    pub(crate) fn find(resources: Option<PathBuf>) -> Option<Self> {
        let app = std::env::current_exe().ok()?;
        let program = app.with_file_name(if cfg!(windows) { "captun-web.exe" } else { "captun-web" });
        let mut folders = vec![app.with_file_name("web")];
        folders.extend(resources.map(|dir| dir.join("web")));
        if cfg!(debug_assertions) {
            folders.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("dist"));
        }
        Self::among(program, &folders)
    }

    fn among(program: PathBuf, folders: &[PathBuf]) -> Option<Self> {
        let pages = folders.iter().find(|dir| dir.join("index.html").is_file())?.clone();
        program.is_file().then_some(Self { program, pages })
    }
}

/// Everything the web version is started with but its port.
#[derive(Clone, Debug)]
struct Launch {
    files: Files,
    /// Its admin password's hash and its HTTPS certificate, in the user's
    /// own Captun folder.
    data_dir: PathBuf,
    token: PathBuf,
    endpoint: String,
    /// Every address of this computer; only tests listen elsewhere.
    listen: IpAddr,
}

impl Launch {
    fn command(&self, port: u16) -> Command {
        let mut command = Command::new(&self.files.program);
        command
            .arg("--listen")
            .arg(SocketAddr::new(self.listen, port).to_string())
            .arg("--data-dir")
            .arg(&self.data_dir)
            .arg("--assets")
            .arg(&self.files.pages)
            .arg("--token-file")
            .arg(&self.token)
            .arg("--endpoint")
            .arg(&self.endpoint)
            .args(["--local-only", "--stop-with-parent", "--log-level", "warn"])
            // Its input is how it is told to stop; what it says on its way
            // out is read; the rest of what it says goes nowhere.
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        no_console(&mut command);
        command
    }

    /// The program run to set the admin password, which it reads from its
    /// input: among its arguments, any program on this computer could read it.
    fn password_command(&self) -> Command {
        let mut command = Command::new(&self.files.program);
        command.arg("--set-password").arg("--data-dir").arg(&self.data_dir);
        command.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped());
        no_console(&mut command);
        command
    }

    /// Sets the admin password: one line on the program's input.
    fn set_password(&self, password: &str) -> Result<(), String> {
        let mut child =
            self.password_command().spawn().map_err(|e| format!("Captun's web version could not be started: {e}"))?;
        if let Some(mut input) = child.stdin.take() {
            // A program that ended early says why below.
            let _ = input.write_all(password.as_bytes()).and_then(|()| input.write_all(b"\n"));
        }
        let output = child.wait_with_output().map_err(|e| format!("Captun's web version did not finish: {e}"))?;
        if output.status.success() {
            return Ok(());
        }
        let said = String::from_utf8_lossy(&output.stderr);
        let why = plain(said.lines().rev().find(|line| !line.trim().is_empty()));
        Err(why.unwrap_or_else(|| "The password could not be set.".to_owned()))
    }
}

/// A console program started from a windowed one would open a console
/// window of its own on Windows.
#[cfg(windows)]
fn no_console(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn no_console(_: &mut Command) {}

/// What the web version last said, as a sentence of the app's: without the
/// "Error:" its program puts first, with a capital and a full stop.
fn plain(line: Option<&str>) -> Option<String> {
    let line = line?.trim();
    let line = line.strip_prefix("Error:").unwrap_or(line).trim();
    let mut letters = line.chars();
    let first = letters.next()?;
    let mut sentence: String = first.to_uppercase().chain(letters).collect();
    if !sentence.ends_with(['.', '!', '?']) {
        sentence.push('.');
    }
    Some(sentence)
}

/// The web version while it runs.
struct Running {
    child: Child,
    /// Held for as long as it should run: letting go tells it to stop.
    input: Option<ChildStdin>,
    port: u16,
    last_words: Arc<Mutex<VecDeque<String>>>,
    /// Reads what it says on its way out, until it has gone.
    listener: Option<JoinHandle<()>>,
    started: Instant,
    /// When it was told to stop, if it was.
    stopping: Option<Instant>,
}

impl Running {
    fn stop(&mut self, now: Instant) {
        if self.stopping.is_none() {
            self.input.take();
            self.stopping = Some(now);
        }
    }

    /// What it said last, once it has gone.
    fn said(&mut self) -> Option<String> {
        if let Some(listener) = self.listener.take() {
            let _ = listener.join();
        }
        let words = lock(&self.last_words);
        plain(words.iter().rev().map(String::as_str).find(|line| !line.trim().is_empty()))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // Not left behind by a supervisor that goes away (a test, the app
        // closing): its input closes, and what is still there is ended.
        self.input.take();
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// How the web version stands, for the pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RunState {
    /// Not asked for.
    Off,
    /// Asked for, and not started yet: `message` says what it waits for.
    Waiting,
    Running,
    /// It could not be started or stopped by itself: `message` says why. It
    /// is tried again now and then.
    Failed,
}

/// What the supervisor shows of itself.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Shown {
    state: RunState,
    message: Option<String>,
    port: u16,
}

/// What to do next, after [`Supervisor::settle`].
#[derive(Debug, PartialEq, Eq)]
enum Next {
    Settled,
    /// Start it on this port, once the firewall lets it in.
    Start(u16),
}

/// Whether the web version may be started.
#[derive(Debug, PartialEq, Eq)]
enum WayIn {
    /// Yes; with what was left undone, if anything (the firewall).
    Open(Option<String>),
    /// Not yet, and why.
    Wait(String),
}

/// Starts, watches and stops the web version as the settings ask.
struct Supervisor {
    /// `None`: this copy of Captun came without its web version.
    launch: Option<Launch>,
    running: Option<Running>,
    /// Why it is not running though asked for: the port, why, and since when.
    failed: Option<(u16, String, Instant)>,
    /// What was left undone when it was started (the firewall).
    note: Option<String>,
}

impl Supervisor {
    fn new(launch: Option<Launch>) -> Self {
        Self { launch, running: None, failed: None, note: None }
    }

    /// Looks at the web version: notes that it went, stops it when the
    /// settings no longer ask for it or ask for another port, and says
    /// whether it is to be started. Never waits.
    fn settle(&mut self, wanted: WebConfig, now: Instant) -> Next {
        if let Some(running) = &mut self.running {
            match running.child.try_wait() {
                Ok(None) => {
                    if let Some(since) = running.stopping {
                        if now.saturating_duration_since(since) >= STOP_PATIENCE {
                            let _ = running.child.kill();
                        }
                        // Nothing more until it has gone.
                        return Next::Settled;
                    }
                }
                gone => {
                    let (port, asked) = (running.port, running.stopping.is_some());
                    let said = running.said();
                    self.running = None;
                    if !asked {
                        let why = said.unwrap_or_else(|| match gone {
                            Ok(Some(status)) => format!("Captun's web version stopped by itself ({status})."),
                            _ => "Captun's web version stopped by itself.".to_owned(),
                        });
                        tracing::warn!(port, "the web version stopped: {why}");
                        self.failed = Some((port, why, now));
                    }
                }
            }
        }
        if !wanted.enabled {
            self.failed = None;
            if let Some(running) = &mut self.running {
                running.stop(now);
            }
            return Next::Settled;
        }
        if let Some(running) = &mut self.running {
            if running.port != wanted.port {
                running.stop(now);
            }
            return Next::Settled;
        }
        if self.launch.is_none() {
            return Next::Settled;
        }
        let lately = |(port, _, at): &(u16, String, Instant)| *port == wanted.port && now.saturating_duration_since(*at) < RETRY;
        if self.failed.as_ref().is_some_and(lately) {
            return Next::Settled;
        }
        Next::Start(wanted.port)
    }

    /// Starts it on `port`. `note` is what the service left undone for it.
    fn start(&mut self, port: u16, note: Option<String>, now: Instant) {
        let Some(launch) = &self.launch else { return };
        match launch.command(port).spawn() {
            Ok(mut child) => {
                let last_words = Arc::new(Mutex::new(VecDeque::new()));
                let listener = child.stderr.take().map(|said| {
                    let kept = last_words.clone();
                    std::thread::spawn(move || keep_last_words(said, &kept))
                });
                let input = child.stdin.take();
                tracing::info!(port, "the web version started");
                self.running = Some(Running { child, input, port, last_words, listener, started: now, stopping: None });
                self.failed = None;
                self.note = note;
            }
            Err(e) => {
                tracing::warn!("the web version could not be started: {e}");
                self.failed = Some((port, format!("Captun's web version could not be started: {e}"), now));
            }
        }
    }

    /// What to show at `now`, with why it waits when it does.
    fn shown(&self, wanted: WebConfig, waiting: Option<String>, now: Instant) -> Shown {
        let port = wanted.port;
        let show = |state, message| Shown { state, message, port };
        if !wanted.enabled || self.launch.is_none() {
            return show(RunState::Off, None);
        }
        if let Some(running) = &self.running
            && running.port == port
            && running.stopping.is_none()
            && now.saturating_duration_since(running.started) >= SETTLED
        {
            return show(RunState::Running, self.note.clone());
        }
        match &self.failed {
            Some((failed, why, _)) if *failed == port => show(RunState::Failed, Some(why.clone())),
            _ => show(RunState::Waiting, Some(waiting.unwrap_or_else(|| "Starting.".to_owned()))),
        }
    }
}

/// Keeps the newest lines the web version says on its error output, until
/// it closes. The pipe is always read, so the program never waits on it.
fn keep_last_words(said: impl std::io::Read, kept: &Mutex<VecDeque<String>>) {
    let mut said = BufReader::new(said);
    let mut line = Vec::new();
    loop {
        line.clear();
        match said.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let mut kept = lock(kept);
                if kept.len() >= LAST_WORDS {
                    kept.pop_front();
                }
                kept.push_back(String::from_utf8_lossy(&line).trim_end().chars().take(400).collect());
            }
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The web version beside this app, shared by its commands and the loop
/// that keeps it as the settings ask.
pub(crate) struct WebVersion {
    supervisor: tokio::sync::Mutex<Supervisor>,
    shown: Mutex<Shown>,
    /// Told when the settings changed, so the loop looks at once.
    wake: tokio::sync::Notify,
    launch: Option<Launch>,
}

impl WebVersion {
    pub(crate) fn new(files: Option<Files>, state: &AppState) -> Self {
        let launch = files.map(|files| Launch {
            files,
            data_dir: paths::settings_dir().join("web"),
            token: state.token_path().to_owned(),
            endpoint: state.endpoint().to_owned(),
            listen: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        });
        Self {
            supervisor: tokio::sync::Mutex::new(Supervisor::new(launch.clone())),
            shown: Mutex::new(Shown { state: RunState::Off, message: None, port: WebConfig::default().port }),
            wake: tokio::sync::Notify::new(),
            launch,
        }
    }

    /// Has the loop look now: the settings changed.
    pub(crate) fn look_now(&self) {
        self.wake.notify_one();
    }

    async fn step(&self, state: &AppState) -> Shown {
        let wanted = state.web_settings().await;
        let mut supervisor = self.supervisor.lock().await;
        let now = Instant::now();
        let waiting = match supervisor.settle(wanted, now) {
            Next::Settled => None,
            Next::Start(port) => match way_in(state, port).await {
                WayIn::Open(note) => {
                    supervisor.start(port, note, now);
                    None
                }
                WayIn::Wait(why) => Some(why),
            },
        };
        supervisor.shown(wanted, waiting, now)
    }
}

/// Asks the service whether the firewall lets the web version in on `port`.
async fn way_in(state: &AppState, port: u16) -> WayIn {
    match state.call(Request::GetStatus).await {
        Ok(Response::Status(status)) => way_in_from(&status.web_access, port),
        Ok(_) => WayIn::Wait("The Captun service gave an answer this app does not know.".to_owned()),
        Err(e) if e.code == ErrorKind::NotConnected => WayIn::Wait("Starts when the Captun service is running.".to_owned()),
        Err(e) => WayIn::Wait(e.message),
    }
}

fn way_in_from(access: &captun_ipc::WebAccessStatus, port: u16) -> WayIn {
    if access.port != Some(port) {
        // It has other settings: an older service, or one that refused ours.
        return WayIn::Wait("Waiting for the Captun service to take this setting.".to_owned());
    }
    match access.state {
        WebAccessState::Open => WayIn::Open(None),
        // Started all the same: the system may ask about it, or other
        // devices may be kept out; said beside the address.
        WebAccessState::Failed => WayIn::Open(Some(format!(
            "The firewall could not be opened for it, so other devices may be kept out ({}).",
            access.error.as_deref().unwrap_or("no reason given")
        ))),
        WebAccessState::Opening | WebAccessState::Off => WayIn::Wait("Opening the firewall for it.".to_owned()),
    }
}

/// Keeps the web version as the settings ask, for as long as the app runs,
/// and tells the pages (`web-access`) when what they show of it changes.
pub(crate) fn spawn_supervisor(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            let web = app.state::<WebVersion>();
            let shown = web.step(&app.state::<AppState>()).await;
            let changed = {
                let mut before = lock(&web.shown);
                let changed = *before != shown;
                *before = shown;
                changed
            };
            if changed && let Err(e) = app.emit("web-access", ()) {
                tracing::warn!("cannot tell the window about the web version: {e}");
            }
            tokio::select! {
                () = web.wake.notified() => {}
                () = tokio::time::sleep(TICK) => {}
            }
        }
    });
}

/// One address other devices open the web version at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct WebAddress {
    address: String,
    /// The adapter it is on, by the name the system shows.
    adapter: String,
    /// What that adapter is: the page leaves out those other devices never
    /// see (a virtual machine's), unless Captun shares on one.
    kind: InterfaceKind,
    /// On the adapter this computer's own internet comes through: most
    /// likely the network the user's other devices are on.
    main: bool,
}

/// What the pages show of the web version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct WebAccess {
    /// Whether this copy of Captun came with its web version.
    available: bool,
    state: RunState,
    /// What it waits for, why it failed, or what was left undone while it
    /// runs (the firewall).
    message: Option<String>,
    /// The port it runs on, or would.
    port: u16,
    /// Whether an admin password is set: nobody signs in before.
    password_set: bool,
    /// This computer's addresses, the likeliest first.
    addresses: Vec<WebAddress>,
    /// The SHA-256 fingerprint of its HTTPS certificate, which a browser
    /// asks about the first time, once it has made one.
    fingerprint: Option<String>,
}

/// This computer's IPv4 addresses on adapters that are up, the one its own
/// internet comes through first. Only those on a private network: the web
/// version turns away every other device (`--local-only`), so an address
/// facing the internet would never work.
fn addresses(adapters: &[captun_platform::iface::Interface]) -> Vec<WebAddress> {
    captun_platform::iface::lan_addresses(adapters)
        .into_iter()
        .map(|(address, adapter)| WebAddress {
            address: address.to_string(),
            adapter: adapter.name.clone(),
            kind: adapter.kind,
            main: adapter.default_route,
        })
        .collect()
}

/// A certificate's SHA-256 fingerprint the way browsers write it.
fn fingerprint(certificate: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, certificate);
    digest.as_ref().iter().map(|byte| format!("{byte:02X}")).collect::<Vec<_>>().join(":")
}

type CommandResult<T> = Result<T, CommandError>;

/// How the web version stands, and where other devices open it.
#[tauri::command]
pub(crate) async fn web_access(web: State<'_, WebVersion>) -> CommandResult<WebAccess> {
    let shown = lock(&web.shown).clone();
    let data_dir = web.launch.as_ref().map(|launch| launch.data_dir.clone());
    let adapters = captun_platform::iface::list_async().await;
    let (password_set, fingerprint) = match data_dir {
        Some(dir) => (
            std::fs::metadata(dir.join(PASSWORD_FILE)).is_ok_and(|file| file.len() > 0),
            std::fs::read(dir.join(CERTIFICATE)).ok().map(|certificate| fingerprint(&certificate)),
        ),
        None => (false, None),
    };
    Ok(WebAccess {
        available: web.launch.is_some(),
        state: shown.state,
        message: shown.message,
        port: shown.port,
        password_set,
        addresses: addresses(&adapters),
        fingerprint,
    })
}

/// Sets the web version's admin password. Everyone signed in with the old
/// one has to sign in again.
#[tauri::command]
pub(crate) async fn set_web_password(web: State<'_, WebVersion>, password: String) -> CommandResult<()> {
    let password = Zeroizing::new(password);
    let refuse = |message: &str| Err(CommandError::new(ErrorKind::BadRequest, message));
    if password.chars().count() < MIN_PASSWORD {
        return refuse("Use at least 8 characters.");
    }
    if password.len() > MAX_PASSWORD {
        return refuse("That password is too long.");
    }
    // It goes to the program as one line.
    if password.contains(['\n', '\r']) {
        return refuse("A password cannot have a line break in it.");
    }
    let Some(launch) = web.launch.clone() else {
        return Err(CommandError::new(ErrorKind::Unsupported, "This copy of Captun came without its web version."));
    };
    tauri::async_runtime::spawn_blocking(move || launch.set_password(&password))
        .await
        .map_err(|e| CommandError::new(ErrorKind::Internal, format!("The password could not be set: {e}")))?
        .map_err(|message| CommandError::new(ErrorKind::Internal, message))
}

#[cfg(test)]
mod tests {
    use captun_ipc::WebAccessStatus;

    use super::*;

    /// The real web version, built beside the tests (`target/<profile>`),
    /// and a folder of its own to run in. `None` when this build has none:
    /// `cargo test --workspace` builds it, a test of this crate alone may not.
    fn launch(name: &str) -> Option<Launch> {
        let tests = std::env::current_exe().ok()?;
        let program = tests.parent()?.parent()?.join(if cfg!(windows) { "captun-web.exe" } else { "captun-web" });
        let dir = std::env::temp_dir().join(format!("captun-app-web-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).ok()?;
        std::fs::write(dir.join("index.html"), "<!doctype html><title>Captun</title>").ok()?;
        let Some(files) = Files::among(program, std::slice::from_ref(&dir)) else {
            eprintln!("skipped: this build has no captun-web beside its tests");
            return None;
        };
        let endpoint = if cfg!(windows) {
            format!(r"\\.\pipe\captun-app-web-test-{name}-{}", std::process::id())
        } else {
            dir.join("no-service.sock").display().to_string()
        };
        Some(Launch {
            files,
            data_dir: dir.join("data"),
            token: dir.join("no-key"),
            endpoint,
            // Never beyond this computer from a test.
            listen: IpAddr::V4(Ipv4Addr::LOCALHOST),
        })
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    fn answers(port: u16) -> bool {
        use std::io::Read;
        let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) else { return false };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        if write!(stream, "GET /api/session HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").is_err() {
            return false;
        }
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer);
        answer.starts_with("HTTP/1.1 200")
    }

    /// Looks at the web version every 50 ms, as the app's loop does every
    /// second, until `done` or 20 s have passed.
    fn settle_until(supervisor: &mut Supervisor, wanted: WebConfig, mut done: impl FnMut(&mut Supervisor) -> bool) -> bool {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(20) {
            if let Next::Start(port) = supervisor.settle(wanted, Instant::now()) {
                supervisor.start(port, None, Instant::now());
            }
            if done(supervisor) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    fn on(port: u16) -> WebConfig {
        WebConfig { enabled: true, port, devices: false }
    }

    /// A moment after now: the app's next look at a web version just started.
    fn soon() -> Instant {
        Instant::now() + SETTLED
    }

    #[test]
    fn it_runs_while_asked_for_follows_its_port_and_stops_when_turned_off() {
        let Some(launch) = launch("runs") else { return };
        let mut supervisor = Supervisor::new(Some(launch));
        let off = WebConfig::default();
        assert_eq!(supervisor.settle(off, Instant::now()), Next::Settled, "not asked for: nothing to do");
        assert_eq!(supervisor.shown(off, None, soon()).state, RunState::Off);

        let first = free_port();
        assert_eq!(supervisor.settle(on(first), Instant::now()), Next::Start(first));
        assert_eq!(supervisor.shown(on(first), Some("Opening the firewall for it.".into()), soon()).state, RunState::Waiting);
        let started = Instant::now();
        supervisor.start(first, None, started);
        // Not called running the moment it starts: it may yet fail to listen.
        assert_eq!(supervisor.shown(on(first), None, started).state, RunState::Waiting);
        assert!(settle_until(&mut supervisor, on(first), |_| answers(first)), "it answers on its port");
        assert_eq!(supervisor.shown(on(first), None, soon()), Shown { state: RunState::Running, message: None, port: first });

        // Another port: the one running is told to stop, then it starts there.
        let second = free_port();
        assert!(settle_until(&mut supervisor, on(second), |_| answers(second)), "it answers on the new port");
        assert!(!answers(first), "and no longer on the old one");
        assert_eq!(supervisor.shown(on(second), None, soon()).state, RunState::Running);

        // Turned off: it stops, and that is not a failure.
        assert!(settle_until(&mut supervisor, off, |s| s.running.is_none()), "it stops");
        assert!(!answers(second));
        assert_eq!(supervisor.shown(off, None, soon()), Shown { state: RunState::Off, message: None, port: off.port });
        assert_eq!(supervisor.failed, None);
    }

    #[test]
    fn a_port_that_is_taken_is_said_and_tried_again_later() {
        let Some(launch) = launch("taken") else { return };
        let mut supervisor = Supervisor::new(Some(launch));
        let holder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = holder.local_addr().unwrap().port();
        let start = Instant::now();
        assert_eq!(supervisor.settle(on(port), start), Next::Start(port));
        supervisor.start(port, None, start);
        // It gives up at once; the next looks find it gone.
        let started = Instant::now();
        while supervisor.running.is_some() && started.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(supervisor.settle(on(port), start), Next::Settled, "not started again at once");
        }
        let shown = supervisor.shown(on(port), None, soon());
        assert_eq!(shown.state, RunState::Failed);
        assert_eq!(shown.message.as_deref(), Some(format!("Port {port} is taken by another program.").as_str()));
        // Tried again after a while, or at once on another port.
        assert_eq!(supervisor.settle(on(port), start + Duration::from_secs(5)), Next::Settled);
        assert_eq!(supervisor.settle(on(port), start + RETRY), Next::Start(port));
        let other = free_port();
        assert_eq!(supervisor.settle(on(other), start + Duration::from_secs(5)), Next::Start(other));
        assert_eq!(supervisor.shown(on(other), None, soon()).state, RunState::Waiting, "another port is another question");
        // Turned off, there is nothing left to say.
        assert_eq!(supervisor.settle(WebConfig::default(), start), Next::Settled);
        assert_eq!(supervisor.failed, None);
    }

    #[test]
    fn it_does_not_outlive_what_started_it() {
        let Some(launch) = launch("outlive") else { return };
        let port = free_port();
        let mut supervisor = Supervisor::new(Some(launch));
        supervisor.start(port, None, Instant::now());
        assert!(settle_until(&mut supervisor, on(port), |_| answers(port)));
        drop(supervisor);
        assert!(!answers(port), "gone with the supervisor");
    }

    #[test]
    fn the_admin_password_is_set_through_the_program_and_never_shown() {
        let Some(launch) = launch("password") else { return };
        let file = launch.data_dir.join(PASSWORD_FILE);
        assert!(!file.exists());
        // The program's own rule, said in its words.
        assert_eq!(launch.set_password("short").unwrap_err(), "Use at least 8 characters.");
        assert!(!file.exists());
        launch.set_password("correct horse battery").unwrap();
        let kept = std::fs::read_to_string(&file).unwrap();
        assert!(kept.contains("\"hash\""), "{kept}");
        assert!(!kept.contains("correct horse"), "only its hash is kept");
        // Never among the arguments, which the system's process list shows.
        let command = launch.password_command();
        let arguments: Vec<&std::ffi::OsStr> = command.get_args().collect();
        assert_eq!(arguments, [std::ffi::OsStr::new("--set-password"), "--data-dir".as_ref(), launch.data_dir.as_os_str()]);
        // A new one replaces it, with no need of the old one: the app is
        // this computer's own.
        launch.set_password("another one entirely").unwrap();
        assert_ne!(std::fs::read_to_string(&file).unwrap(), kept);
    }

    #[test]
    fn it_is_started_to_answer_this_computers_networks_and_to_stop_with_the_app() {
        let launch = Launch {
            files: Files { program: "captun-web".into(), pages: "pages".into() },
            data_dir: "data".into(),
            token: "key".into(),
            endpoint: "pipe".into(),
            listen: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        let arguments: Vec<String> = launch.command(7373).get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(
            arguments,
            [
                "--listen", "0.0.0.0:7373", "--data-dir", "data", "--assets", "pages", "--token-file", "key", "--endpoint", "pipe",
                "--local-only", "--stop-with-parent", "--log-level", "warn",
            ]
        );
    }

    #[test]
    fn it_starts_once_the_service_says_the_firewall_lets_it_in() {
        let status = |state, port, error: Option<&str>| WebAccessStatus { state, port, error: error.map(str::to_owned) };
        assert_eq!(way_in_from(&status(WebAccessState::Open, Some(7373), None), 7373), WayIn::Open(None));
        assert!(matches!(way_in_from(&status(WebAccessState::Opening, Some(7373), None), 7373), WayIn::Wait(_)));
        // A service with other settings (an older one says nothing of this).
        assert!(matches!(way_in_from(&WebAccessStatus::default(), 7373), WayIn::Wait(_)));
        assert!(matches!(way_in_from(&status(WebAccessState::Open, Some(8443), None), 7373), WayIn::Wait(_)));
        // A firewall that could not be opened does not keep it from starting.
        let WayIn::Open(Some(note)) = way_in_from(&status(WebAccessState::Failed, Some(7373), Some("access is denied")), 7373) else {
            panic!("it is started all the same");
        };
        assert!(note.contains("access is denied") && note.contains("firewall"), "{note}");
    }

    #[test]
    fn a_copy_without_its_web_version_never_starts_one() {
        let mut supervisor = Supervisor::new(None);
        assert_eq!(supervisor.settle(on(7373), Instant::now()), Next::Settled);
        assert_eq!(supervisor.shown(on(7373), None, soon()).state, RunState::Off);
        // Both parts are needed: the program and its pages.
        let dir = std::env::temp_dir().join(format!("captun-app-web-parts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("web")).unwrap();
        let program = dir.join("captun-web");
        assert_eq!(Files::among(program.clone(), &[dir.join("web")]), None, "neither is there");
        std::fs::write(&program, "").unwrap();
        assert_eq!(Files::among(program.clone(), &[dir.join("web")]), None, "no pages");
        std::fs::write(dir.join("web").join("index.html"), "").unwrap();
        let found = Files::among(program.clone(), &[dir.join("nowhere"), dir.join("web")]).unwrap();
        assert_eq!(found, Files { program, pages: dir.join("web") });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn what_it_says_on_its_way_out_reads_as_a_sentence() {
        assert_eq!(plain(Some("Error: port 7373 is taken by another program")).as_deref(), Some("Port 7373 is taken by another program."));
        assert_eq!(plain(Some("  Use at least 8 characters.  ")).as_deref(), Some("Use at least 8 characters."));
        assert_eq!(plain(Some("   ")), None);
        assert_eq!(plain(None), None);
        // Only the newest lines are kept, however much it says.
        let kept = Mutex::new(VecDeque::new());
        let said: String = (1..=50).map(|n| format!("line {n}\n")).collect();
        keep_last_words(said.as_bytes(), &kept);
        let kept = lock(&kept);
        assert_eq!(kept.len(), LAST_WORDS);
        assert_eq!(kept.back().map(String::as_str), Some("line 50"));
    }

    #[test]
    fn the_address_on_this_computers_own_internet_comes_first() {
        let adapter = |name: &str, ipv4: &[&str], up: bool, default_route: bool| captun_platform::iface::Interface {
            index: 1,
            name: name.into(),
            system_name: name.into(),
            description: None,
            kind: InterfaceKind::Other,
            physical: true,
            mac: None,
            ipv4: ipv4.iter().map(|a| a.parse().unwrap()).collect(),
            ipv6: vec!["fe80::1".parse().unwrap()],
            up,
            loopback: false,
            has_gateway: default_route,
            gateway: None,
            default_route,
            speed_mbps: None,
        };
        let mut loopback = adapter("Loopback", &["127.0.0.1"], true, false);
        loopback.loopback = true;
        let mut hotspot = adapter("Hotspot", &["192.168.137.1"], true, false);
        hotspot.kind = InterfaceKind::Virtual;
        let adapters = [
            loopback,
            hotspot,
            adapter("Wi-Fi", &["192.168.1.50"], true, true),
            adapter("Ethernet", &["10.0.0.9"], false, false),
            adapter("No address yet", &["169.254.7.7"], true, false),
            // Straight on the internet: nobody there would be answered.
            adapter("Modem", &["203.0.113.80"], true, false),
        ];
        let found = addresses(&adapters);
        let listed: Vec<(&str, &str, bool)> = found.iter().map(|a| (a.address.as_str(), a.adapter.as_str(), a.main)).collect();
        assert_eq!(listed, [("192.168.1.50", "Wi-Fi", true), ("192.168.137.1", "Hotspot", false)]);
        // Windows' hotspot runs on a software adapter: it is said, and the
        // page keeps the address when Captun shares on it.
        assert_eq!(found[1].kind, InterfaceKind::Virtual);
        assert_eq!(serde_json::to_value(&found[0]).unwrap()["kind"], "other");
    }

    #[test]
    fn a_certificates_fingerprint_reads_as_browsers_write_it() {
        let print = fingerprint(b"abc");
        assert!(print.starts_with("BA:78:16:BF:8F:01:CF:EA"), "{print}");
        assert_eq!(print.len(), 32 * 3 - 1);
    }
}
