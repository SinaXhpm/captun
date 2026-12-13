//! The privileged Captun service. It owns the hotspot and the network
//! plumbing, and serves the unprivileged GUI over authenticated local IPC.
//! Started by the GUI, it keeps the settings in memory and the GUI stores
//! them; run on its own, it keeps them in a config file.

mod capacity;
mod capture;
mod dns;
mod door;
mod egress_health;
mod engine_glue;
mod env;
mod hub;
mod inbound_names;
mod ipc_server;
mod lists;
mod local_access;
mod local_dns;
mod logging;
mod monitor;
mod names;
mod paths;
mod pcap;
mod tether;
mod traffic;
mod usage;

use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::Parser;
use captun_core::Config;
use captun_ipc::{Endpoint, IpcListener, PipeAccess, Token};
use tokio::sync::broadcast;
use tracing::{error, info, warn};

use crate::hub::Hub;

#[derive(Debug, Parser)]
#[command(name = "captun-daemon", version, about = "Captun service")]
struct Args {
    /// Config file (created with defaults on first save).
    #[arg(long)]
    config: Option<PathBuf>,
    /// Keep no config file: the GUI that started the service stores the
    /// settings (encrypted, next to the app) and hands them over when it
    /// connects. Autostart waits until then.
    #[arg(long, conflicts_with = "config")]
    settings_from_gui: bool,
    /// Named pipe (Windows) or Unix socket path to listen on.
    #[arg(long)]
    endpoint: Option<String>,
    /// Where to write the per-run IPC token for the GUI. Its folder must be
    /// one only root or administrators can change, as the default is (beside
    /// the socket on Unix, the data folder on Windows).
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// SID of the account allowed to open the service pipe and read the token
    /// file (Windows). Without it any interactive user may open the pipe, and
    /// only SYSTEM and Administrators may read the token.
    #[arg(long)]
    allow_user: Option<String>,
    /// User ID that should own the token file (Unix). Defaults to the user
    /// who ran sudo or pkexec.
    #[arg(long)]
    owner_uid: Option<u32>,
    /// tracing filter, e.g. `info` or `captun=debug,info`.
    #[arg(long, default_value = "info")]
    log_level: String,
    /// Install Captun's USB driver for Android phones (Windows, from an
    /// elevated prompt), say what happened and exit. The installer runs it.
    #[arg(long, conflicts_with = "remove_usb_driver")]
    install_usb_driver: bool,
    /// Remove Captun's USB driver for Android phones and its certificate
    /// (Windows, from an elevated prompt), say what happened and exit. The
    /// uninstaller runs it.
    #[arg(long)]
    remove_usb_driver: bool,
    /// Run as a service of Windows, which is what started this program
    /// (Windows only; it is in the command line Windows keeps for the
    /// service, never typed).
    #[arg(long, conflicts_with_all = ["settings_from_gui", "install_service", "remove_service"])]
    service: bool,
    /// Set this service up to start with the computer and start it, say
    /// what happened and exit (as administrator or root). Whoever may
    /// manage it besides administrators is named with `--allow-user`
    /// (Windows) or `--owner-uid` (Linux). From then on it keeps its
    /// settings in its own file.
    #[arg(long, conflicts_with_all = ["settings_from_gui", "remove_service"])]
    install_service: bool,
    /// With `--install-service`: start without settings of its own, so it
    /// takes the ones the app hands it when it connects. Settings a service
    /// set up earlier left behind are removed first.
    #[arg(long, requires = "install_service")]
    take_settings_from_app: bool,
    /// Stop this service and take it out of what starts with the computer,
    /// say what happened and exit (as administrator or root).
    #[arg(long)]
    remove_service: bool,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    // One-off jobs, before anything of the service: no pipe, no log, no
    // settings.
    if args.install_service || args.remove_service {
        std::process::exit(boot_service_job(&args));
    }
    if args.install_usb_driver || args.remove_usb_driver {
        let install = args.install_usb_driver;
        std::process::exit(runtime()?.block_on(usb_driver_job(install)));
    }
    // Started by Windows as a service: its body runs on the thread Windows
    // makes for it, and Windows is told how it goes.
    #[cfg(windows)]
    if args.service {
        return captun_platform::boot_service::run_as_service(move |service| {
            let served = runtime().map_err(anyhow::Error::from).and_then(|runtime| run_to_end(runtime, serve(args, Some(service))));
            // The log, if it was opened, has the reason; Windows gets the fact.
            u32::from(served.is_err())
        })
        .context("Windows did not start this program as a service (--service is for Windows to pass, not to type)");
    }
    run_to_end(runtime()?, serve(args, None))
}

/// The async runtime everything of the service runs on.
fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread().enable_all().build()
}

/// Runs `work` to its end, then lets the runtime go without waiting long
/// for work still on its blocking threads: a system tool that never returns
/// must not keep the service from ending (a Windows service would stay
/// "Stopping", holding the pipe a new start needs).
fn run_to_end<T>(runtime: tokio::runtime::Runtime, work: impl std::future::Future<Output = T>) -> T {
    let result = runtime.block_on(work);
    runtime.shutdown_timeout(std::time::Duration::from_secs(10));
    result
}

/// What tells this program how it stands as a service of the system, where
/// that is a thing of its own (Windows; systemd watches the process).
#[cfg(windows)]
type SystemService = captun_platform::boot_service::ServiceRun;
#[cfg(not(windows))]
type SystemService = std::convert::Infallible;

/// Tells the system the service is up, when the system started it.
fn started(_service: &Option<SystemService>) {
    #[cfg(windows)]
    if let Some(service) = _service {
        service.started();
    }
}

/// Returns when the system asks the service it started to stop; never,
/// when the system did not start it.
async fn system_stop(_service: &mut Option<SystemService>) {
    #[cfg(windows)]
    if let Some(service) = _service {
        service.stop_asked().await;
        return;
    }
    std::future::pending::<()>().await;
}

/// Runs the service until it is told to stop.
async fn serve(args: Args, mut service: Option<SystemService>) -> anyhow::Result<()> {

    // Before any file work: junctions other accounts made are not followed
    // (where Windows offers that), and the data folder is made Captun's
    // alone, so the log, the lists and the phone key never land in a folder
    // or through a link someone else controls.
    #[cfg(windows)]
    let _ = captun_ipc::enforce_redirection_trust();
    let data_dir_notes = match paths::prepare_data_dir() {
        Ok(notes) => notes,
        // No log: it would be written into that very folder. Returned, the
        // reason is written out once, to the console if there is one.
        Err(why) => anyhow::bail!(
            "Captun's data folder cannot be made safe to use: {why}. Restart the computer, then start Captun again; if this keeps happening, delete what is named here first."
        ),
    };
    // Before Hub::new, which looks for the Xray program.
    register_program_check();

    // The name first, the token after: a run that cannot have the name
    // (another service, or another program, holds it) leaves no fresh token
    // for the GUI to offer whoever does. Before the log too, as opening it
    // moves the last one aside: such a run says why in a log of its own and
    // leaves the running service's alone.
    let endpoint = args.endpoint.map(Endpoint::new).unwrap_or_else(Endpoint::default_service);
    let access = args.allow_user.clone().map(PipeAccess::User).unwrap_or_default();
    let bound = IpcListener::bind(&endpoint, &access);
    let (events, _) = broadcast::channel(1024);
    logging::init(&args.log_level, events.clone(), &log_file(bound.is_ok()))?;
    for note in data_dir_notes {
        warn!("{note}");
    }
    let listener = match bound {
        Ok(listener) => listener,
        Err(e) => {
            // The service has no console: the log is where this is read.
            error!(
                "cannot open {} for the Captun app: {e}. Another Captun service, or another program, may be using it.",
                endpoint.as_str()
            );
            return Err(e).with_context(|| format!("cannot listen on {} (is another Captun service running?)", endpoint.as_str()));
        }
    };
    let (config_file, config, settings_notice) = if args.settings_from_gui {
        (None, take_legacy_config(&paths::default_config()), None)
    } else {
        let path = args.config.unwrap_or_else(paths::default_config);
        let (config, notice) = load_own_settings(&path)?;
        (Some(path), config, notice)
    };
    size_the_engine().await;
    let user = paths::invoking_uid(args.owner_uid);
    let hub = Hub::new(config_file.clone(), config, captun_platform::default_backend(), events, user);
    hub.set_settings_notice(settings_notice);

    let token = Token::generate();
    let token_path = args.token_file.unwrap_or_else(paths::default_token);
    // Removed again on every way out of this function.
    let token_file = match token.write_for(&token_path, user, args.allow_user.as_deref()) {
        Ok(file) => file,
        Err(e) => {
            error!("cannot write the key the Captun app needs: {e}");
            return Err(e).context("cannot write the IPC token");
        }
    };
    info!(
        version = env!("CARGO_PKG_VERSION"),
        config = %config_file.as_deref().map_or_else(|| "kept by the GUI".into(), |p| p.display().to_string()),
        endpoint = endpoint.as_str(),
        // Whether Windows started it as one of its services, and who keeps
        // the settings: what to look for first when it did not come up
        // with the computer as expected.
        as_a_windows_service = service.is_some(),
        settings = ?hub.settings_home(),
        "Captun service started"
    );
    // Only now, as the one service running: a run that stopped abruptly may
    // have left device rules behind, and the firewall open to the web
    // version (or, from an older Captun, to its proxy server). Before any
    // are put in, which reuse names.
    let _ = tokio::join!(
        tokio::task::spawn_blocking(captun_platform::reach::clear_leftovers),
        tokio::task::spawn_blocking(captun_platform::listen_firewall::clear_leftovers),
    );

    let monitor = tokio::spawn(monitor::run(hub.clone()));
    // Device speeds for the GUI, once a second while one is connected.
    let traffic = tokio::spawn(traffic::run(hub.clone()));
    // Each device's data use, for the Usage page and the data allowances.
    let usage = tokio::spawn(usage::run(hub.clone()));
    // Each outbound's health, for the app and for backups to take over.
    let egress_health = tokio::spawn(egress_health::run(hub.clone()));
    // Recorded devices' connections, for the Capture page.
    let capture = tokio::spawn(capture::run(hub.clone()));
    // Without settings yet (the GUI keeps them, or this service's own file
    // is still to be made), autostart runs once they arrive.
    // Patiently: when the computer has just started, its own internet may
    // not be there yet.
    if hub.settings_home() == captun_ipc::SettingsHome::Service {
        hub.autostart(true);
    }

    // Up: an app can connect. Whoever started a service of the system
    // stops waiting for it.
    started(&service);

    tokio::select! {
        result = ipc_server::serve(listener, hub.clone(), token) => result?,
        () = shutdown_signal() => info!("shutting down"),
        () = hub.shutdown_requested() => info!("shutting down at the GUI's request"),
        () = system_stop(&mut service) => info!("shutting down: the system stopped the service"),
    }

    // No new connection is served any more, so the token goes first.
    drop(token_file);
    monitor.abort();
    traffic.abort();
    usage.abort();
    egress_health.abort();
    capture.abort();
    // Cable devices keep their addresses across the restart.
    hub.save_cable_leases().await;
    // Undoing what the service changed (sharing, rules, firewall), within
    // a limit: one stuck tool must not keep the service from stopping.
    if tokio::time::timeout(std::time::Duration::from_secs(60), hub.shutdown()).await.is_err() {
        error!("undoing what the service changed took over a minute; it stops anyway");
    }
    // What was counted since the last save.
    if tokio::time::timeout(std::time::Duration::from_secs(10), hub.save_usage()).await.is_err() {
        warn!("saving the data use took too long; the last minute of it may be lost");
    }
    Ok(())
}

/// Makes every program the service runs pass [`program_check`] first: in
/// Windows release builds only. A development build runs from `target\`,
/// which its user can change, and would otherwise lose VPN links.
fn register_program_check() {
    #[cfg(all(windows, not(debug_assertions)))]
    captun_xray::set_program_check(program_check);
}

/// Refuses a program file that anyone but Windows and the administrators
/// could change (or a DLL planted beside it), in the form the Xray module
/// takes: the reason in plain words, as permission denied.
#[cfg(any(test, all(windows, not(debug_assertions))))]
fn program_check(path: &Path) -> std::io::Result<()> {
    captun_platform::trust::check_program_file(path)
        .map_err(|why| std::io::Error::new(std::io::ErrorKind::PermissionDenied, why.to_string()))
}

/// Sets the service up to start with the computer, or takes that away
/// again, and says what happened. Returns the exit code: 0 when it is done,
/// 1 when it is not. Needs an administrator's or root's rights, which
/// whoever started this program for it gave it.
fn boot_service_job(args: &Args) -> i32 {
    use captun_platform::boot_service::{self, Manager};

    let done = if args.remove_service {
        boot_service::remove().map(|()| "Captun's service no longer starts with this computer.".to_owned())
    } else {
        let manager = match (&args.allow_user, paths::invoking_uid(args.owner_uid)) {
            (Some(sid), _) if cfg!(windows) => Ok(Manager::Sid(sid.clone())),
            (_, Some(uid)) if cfg!(unix) => Ok(Manager::Uid(uid)),
            _ if cfg!(windows) => Err("name the account that may manage it with --allow-user <SID>".to_owned()),
            _ => Err("name the user that may manage it with --owner-uid <number>".to_owned()),
        };
        let fresh = args.take_settings_from_app;
        // The data folder is read (the running service's key) and may be
        // changed (earlier settings removed) below: made Captun's alone
        // first, as the service does before it touches it, so nothing here
        // goes through a folder or a link someone else controls.
        #[cfg(windows)]
        let _ = captun_ipc::enforce_redirection_trust();
        let manager = manager.and_then(|manager| {
            paths::prepare_data_dir().map(|_notes| manager).map_err(|why| format!("Captun's data folder cannot be made safe to use: {why}"))
        });
        manager
            .and_then(|manager| {
                let program = std::env::current_exe().map_err(|e| format!("cannot find this program's own file: {e}"))?;
                // Run while the service of the system is stopped, just
                // before it starts: a service started another way (by the
                // app) makes way, and with it stopped its settings can go.
                boot_service::install(&program, &manager, &|| {
                    stop_running_service(&Endpoint::default_service(), &paths::default_token(), MAKE_WAY_PATIENCE)?;
                    if fresh { forget_own_settings(&paths::default_config()) } else { Ok(()) }
                })
            })
            .map(|()| "Captun's service starts with this computer from now on, and is running.".to_owned())
    };
    match done {
        Ok(done) => {
            println!("{done}");
            0
        }
        Err(why) => {
            eprintln!("Captun's service could not be {}: {why}.", if args.remove_service { "taken out of what starts with this computer" } else { "set up to start with this computer" });
            1
        }
    }
}

/// How long a running service gets to stop and let go of its name.
const MAKE_WAY_PATIENCE: std::time::Duration = std::time::Duration::from_secs(20);

/// Asks a Captun service that is running (one the app started, not the
/// system) to stop, and waits until its name at `endpoint` is free: the
/// service about to start listens there. It is asked as the app asks, with
/// the key it wrote in `token_file`, so it stops cleanly, sharing turned
/// off first. With none running there is nothing to do.
fn stop_running_service(endpoint: &Endpoint, token_file: &Path, patience: std::time::Duration) -> Result<(), String> {
    if !endpoint.is_in_use() {
        return Ok(());
    }
    let token = match Token::read(token_file) {
        Ok(token) => token,
        Err(e) => return Err(format!("a Captun service is running whose key cannot be read ({e}); stop it, then try again")),
    };
    let asked = runtime().map_err(|e| e.to_string())?.block_on(async {
        match captun_ipc::IpcClient::connect(endpoint, &token).await {
            Ok((client, _events)) => client.call(captun_ipc::Request::Shutdown).await.map(|_| ()),
            // One from before today's greeting stops when asked its own way.
            Err(e) if e.is_older_service() => captun_ipc::IpcClient::shutdown_legacy(endpoint, &token).await,
            Err(e) => Err(e),
        }
    });
    if let Err(e) = asked {
        // It may have gone meanwhile: what counts is whether the name is free.
        if endpoint.is_in_use() {
            return Err(format!("the Captun service that is running could not be asked to stop ({e})"));
        }
    }
    let started = std::time::Instant::now();
    while endpoint.is_in_use() {
        if started.elapsed() >= patience {
            return Err("the Captun service that is running did not stop; restart the computer, then try again".to_owned());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Ok(())
}

/// Removes the settings file a service set up earlier left behind, so the
/// one starting now has none of its own and takes the app's.
fn forget_own_settings(file: &Path) -> Result<(), String> {
    match std::fs::remove_file(file) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot remove the earlier settings in {}: {e}", file.display())),
    }
}

/// Installs (or removes) Captun's USB driver for phones and says what
/// happened, which the installer keeps in its log. Returns the exit code: 0
/// when it is done, 1 when it is not.
async fn usb_driver_job(install: bool) -> i32 {
    let job = tokio::task::spawn_blocking(move || {
        if install {
            captun_usbdriver::install()
                .map(|done| done.to_string())
                .map_err(|e| format!("Captun could not install the USB driver for Android phones: {e}."))
        } else {
            captun_usbdriver::remove()
                .map(|done| done.to_string())
                .map_err(|e| format!("Captun could not remove its USB driver for Android phones: {e}."))
        }
    })
    .await;
    match job {
        Ok(Ok(done)) => {
            println!("{done}");
            0
        }
        Ok(Err(failed)) => {
            eprintln!("{failed}");
            1
        }
        Err(e) => {
            eprintln!("Captun could not finish with the USB driver for Android phones: the job stopped ({e}).");
            1
        }
    }
}

/// The service's log, or for a run that could not take the pipe name (and so
/// stops at once) a log of its own beside it.
fn log_file(bound: bool) -> PathBuf {
    let log = paths::log_file();
    if bound { log } else { log.with_extension("not-started.log") }
}

/// Lets the service hold as many open files as the system allows (every
/// connection it carries is one or two), then sizes the routing engine to
/// them and to the memory it may use, and says so in the log.
async fn size_the_engine() {
    /// What a Windows engine may count on: under the 16,384 ports Windows
    /// gives out for outgoing connections by default, per pool.
    #[cfg(windows)]
    const OPEN_FILES_WITHOUT_A_LIMIT: u64 = 32_768;
    /// What a Unix system gives a process without being asked.
    #[cfg(not(windows))]
    const OPEN_FILES_WITHOUT_A_LIMIT: u64 = 1_024;
    let open_files = match captun_platform::raise_open_file_limit() {
        Some((soft, hard)) => {
            if soft < 16_384 {
                warn!(soft, hard, "this service may hold only {soft} open files, so it carries fewer connections; raise its limit (LimitNOFILE in its systemd unit)");
            }
            soft
        }
        None => OPEN_FILES_WITHOUT_A_LIMIT,
    };
    // A child process on macOS: off the async threads.
    let memory = tokio::task::spawn_blocking(captun_platform::usable_memory_bytes).await.ok().flatten();
    // Without a reading, what today's fixed amounts were sized for.
    let limits = captun_engine::EngineLimits::scaled(memory.unwrap_or(2 << 30), open_files);
    info!(
        memory_mib = memory.map(|m| m >> 20),
        open_files,
        connections = limits.tcp,
        udp_flows = limits.udp,
        per_device = limits.tcp_per_device,
        "the routing engine is sized for this computer"
    );
    hub::set_engine_limits(limits);
}

/// The service's own settings file, and what to tell the admin about it.
///
/// Settings a newer version wrote, which this one does not know, are left
/// out (going back a version must not stop the service). A file this
/// version cannot use at all (damaged, or failing a check a newer version
/// added) is set aside beside itself and the service starts without
/// settings, as on its first start: it stays reachable from the app and the
/// web page, where they can be set again, rather than failing every start.
/// Only a file that cannot be read stops it, with the reason in the log.
fn load_own_settings(path: &Path) -> anyhow::Result<(Config, Option<String>)> {
    match Config::load_lenient(path) {
        Ok(loaded) if loaded.ignored.is_empty() => Ok((loaded.config, None)),
        Ok(loaded) => {
            let names = loaded.ignored.join(", ");
            warn!("the settings file {} has settings this version does not know; they are left out: {names}", path.display());
            let notice = format!("Settings this version of Captun does not know were left out: {names}. Saving settings drops them for good.");
            Ok((loaded.config, Some(notice)))
        }
        Err(captun_core::config::ConfigError::Io(e)) => {
            error!("cannot read the settings file {}: {e}", path.display());
            Err(e).with_context(|| format!("cannot read the settings file {}", path.display()))
        }
        Err(why) => {
            let seconds = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let aside = path.with_extension(format!("toml.bad-{seconds}"));
            if let Err(e) = std::fs::rename(path, &aside) {
                error!("the settings file {} cannot be used ({why}), nor set aside: {e}", path.display());
                return Err(e).with_context(|| format!("cannot use or set aside the settings file {}", path.display()));
            }
            error!(
                "the settings file {} cannot be used ({why}); it was set aside as {} and the service starts without settings",
                path.display(),
                aside.display()
            );
            let notice = format!(
                "The saved settings could not be used ({why}). They were set aside as {}, and Captun started without settings: set them again here.",
                aside.display()
            );
            Ok((Config::default(), Some(notice)))
        }
    }
}

/// The plain-text config file older versions kept. It holds secrets, so once
/// read into memory it is removed: the GUI takes the settings over and stores
/// them encrypted. A file that cannot be read is left alone.
fn take_legacy_config(path: &Path) -> Config {
    match Config::load_or_default(path) {
        Ok(config) => {
            match std::fs::remove_file(path) {
                Ok(()) => info!("moved the old settings file {} into memory for the GUI", path.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => warn!("cannot remove the old settings file {}: {e}", path.display()),
            }
            config
        }
        Err(e) => {
            warn!("ignoring the old settings file {}: {e}", path.display());
            Config::default()
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
                return;
            }
            Err(e) => warn!("cannot watch SIGTERM: {e}"),
        }
    }
    if let Err(e) = tokio::signal::ctrl_c().await {
        warn!("cannot watch Ctrl+C: {e}");
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_usb_driver_jobs_are_flags_of_their_own() {
        let parse = |args: &[&str]| Args::try_parse_from(std::iter::once("captun-daemon").chain(args.iter().copied()));
        let install = parse(&["--install-usb-driver"]).unwrap();
        assert!(install.install_usb_driver && !install.remove_usb_driver);
        let remove = parse(&["--remove-usb-driver"]).unwrap();
        assert!(remove.remove_usb_driver && !remove.install_usb_driver);
        assert!(parse(&["--install-usb-driver", "--remove-usb-driver"]).is_err());
        let service = parse(&[]).unwrap();
        assert!(!service.install_usb_driver && !service.remove_usb_driver);
    }

    #[test]
    fn starting_with_the_computer_is_set_up_and_taken_away_by_flags_of_their_own() {
        let parse = |args: &[&str]| Args::try_parse_from(std::iter::once("captun-daemon").chain(args.iter().copied()));
        let install = parse(&["--install-service", "--allow-user", "S-1-5-21-1-2-3-1001", "--take-settings-from-app"]).unwrap();
        assert!(install.install_service && install.take_settings_from_app && !install.service && !install.remove_service);
        assert!(parse(&["--remove-service"]).unwrap().remove_service);
        // As Windows runs it: it keeps its settings itself.
        let run = parse(&["--service", "--allow-user", "S-1-5-21-1-2-3-1001"]).unwrap();
        assert!(run.service && !run.settings_from_gui && run.config.is_none());
        for wrong in [
            &["--service", "--settings-from-gui"][..],
            &["--install-service", "--remove-service"],
            &["--install-service", "--settings-from-gui"],
            &["--take-settings-from-app"],
            &["--service", "--install-service"],
        ] {
            assert!(parse(wrong).is_err(), "{wrong:?}");
        }
    }

    /// Before the service that starts with the computer takes the name, a
    /// service already running (the one the app started) is asked to stop,
    /// the way the app asks, and waited for. None running: nothing to do.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_running_service_makes_way_for_the_one_that_starts_with_the_computer() {
        use captun_ipc::{ClientFrame, Request, Response, ServerFrame, handshake, split};

        let dir = std::env::temp_dir().join(format!("captun-make-way-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(windows)]
        let endpoint = Endpoint::new(format!(r"\\.\pipe\captun-daemon-test-make-way-{}", std::process::id()));
        #[cfg(unix)]
        let endpoint = Endpoint::new(dir.join("service.sock").display().to_string());
        let key = dir.join("ipc.token");
        let patience = std::time::Duration::from_secs(10);
        // The job runs outside any async runtime, as it does in the program.
        let stop = |endpoint: Endpoint, key: PathBuf| async move {
            tokio::task::spawn_blocking(move || std::thread::spawn(move || stop_running_service(&endpoint, &key, patience)).join().unwrap())
                .await
                .unwrap()
        };

        assert_eq!(stop(endpoint.clone(), key.clone()).await, Ok(()), "nothing runs: nothing to stop, no key needed");

        // A service that stops when asked with its key.
        let token = Token::generate();
        // Written plainly: as the service writes it on Windows, only
        // administrators could read it back, and a test is not one.
        std::fs::write(&key, token.as_str()).unwrap();
        let mut listener = IpcListener::bind(&endpoint, &PipeAccess::InteractiveUsers).unwrap();
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (service_token, was_asked) = (token.clone(), asked.clone());
        tokio::spawn(async move {
            while let Ok(stream) = listener.accept().await {
                let (mut rx, mut tx) = split::<_, ClientFrame, ServerFrame>(stream);
                if handshake::accept(&mut rx, &mut tx, &service_token, "0.1.0").await.is_err() {
                    continue;
                }
                while let Ok(Some(ClientFrame::Request { id, request })) = rx.next().await {
                    let stop = matches!(request, Request::Shutdown);
                    tx.send(&ServerFrame::Response { id, result: Ok(Response::Ok) }).await.unwrap();
                    if stop {
                        was_asked.store(true, std::sync::atomic::Ordering::SeqCst);
                        // Gone, name and all.
                        return;
                    }
                }
            }
        });
        assert!(endpoint.is_in_use());
        assert_eq!(stop(endpoint.clone(), key.clone()).await, Ok(()));
        assert!(asked.load(std::sync::atomic::Ordering::SeqCst), "asked as the app asks");
        assert!(!endpoint.is_in_use(), "its name is free for the next");

        // One whose key cannot be read is left alone, and said.
        let holder = IpcListener::bind(&endpoint, &PipeAccess::InteractiveUsers).unwrap();
        let refused = stop(endpoint.clone(), dir.join("no-such-key")).await.unwrap_err();
        assert!(refused.contains("key cannot be read"), "{refused}");
        drop(holder);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn settings_an_earlier_service_left_are_forgotten_when_the_apps_are_to_be_taken() {
        let dir = std::env::temp_dir().join(format!("captun-forget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("captun.toml");
        assert_eq!(forget_own_settings(&file), Ok(()), "nothing there is fine");
        Config::default().save(&file).unwrap();
        assert_eq!(forget_own_settings(&file), Ok(()));
        assert!(!file.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_run_that_cannot_take_the_name_keeps_off_the_services_log() {
        let (running, extra) = (log_file(true), log_file(false));
        assert_eq!(running, paths::log_file());
        assert_eq!(extra.parent(), running.parent());
        assert_eq!(extra.file_name().unwrap(), "captun-daemon.not-started.log");
        // Opening a log moves the previous one to `.1`: never the service's.
        assert_ne!(extra.with_extension("log.1"), running.with_extension("log.1"));
        assert_ne!(extra.with_extension("log.1"), running);
    }

    #[test]
    fn a_program_others_can_change_is_refused_in_plain_words() {
        let dir = std::env::temp_dir().join(format!("captun-program-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("xray.exe");
        std::fs::write(&program, b"not really").unwrap();
        let checked = program_check(&program);
        // %TEMP% is the user's own: on Windows that is exactly what is refused.
        #[cfg(windows)]
        {
            let refused = checked.unwrap_err();
            assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(!refused.to_string().contains("Untrusted"), "a sentence, not a type name: {refused}");
            assert!(std::fs::read(&program).is_ok(), "only looked at");
        }
        // Elsewhere the program's own owner and mode checks apply instead.
        #[cfg(not(windows))]
        assert!(checked.is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_old_plain_settings_file_is_read_once_then_removed() {
        let dir = std::env::temp_dir().join(format!("captun-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("captun.toml");

        let mut config = Config::default();
        config.hotspot.ssid = "Old settings".into();
        config.save(&file).unwrap();
        assert_eq!(take_legacy_config(&file).hotspot.ssid, "Old settings");
        assert!(!file.exists());

        // Nothing there: defaults. Unreadable: defaults, and the file is kept.
        assert_eq!(take_legacy_config(&file), Config::default());
        std::fs::write(&file, "not = [valid").unwrap();
        assert_eq!(take_legacy_config(&file), Config::default());
        assert!(file.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
