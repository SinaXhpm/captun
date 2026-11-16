//! Captun's web version: the app's pages in any browser. On a computer with a
//! desktop it runs beside the native app (to manage Captun from a phone, say);
//! on one without (a server, a MikroTik router's container) it is how Captun
//! is managed at all. A program of its own, without the service's rights: it
//! signs the user in, serves the pages, and passes their requests to the
//! service over the same connection the native app uses.

mod api;
mod auth;
mod http;
mod service;
mod tls;

use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::Context;
use captun_ipc::Endpoint;
use clap::Parser;
use tokio::net::TcpListener;
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(name = "captun-web", version, about = "Captun's web version")]
struct Args {
    /// Where to listen, as address:port; may be given more than once.
    /// Loopback addresses serve plain HTTP, any other HTTPS with a
    /// certificate made on first start.
    #[arg(long = "listen", default_value = "127.0.0.1:7373")]
    listen: Vec<SocketAddr>,
    /// The service's named pipe (Windows) or Unix socket.
    #[arg(long)]
    endpoint: Option<String>,
    /// The service's per-run key, which it writes for this program's account.
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Where the admin password's hash and the HTTPS certificate are kept.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// The built pages (apps/desktop/dist).
    #[arg(long)]
    assets: Option<PathBuf>,
    /// Names this computer is reached by, besides its addresses and
    /// "localhost". Others are refused (against DNS rebinding).
    #[arg(long = "hostname")]
    hostnames: Vec<String>,
    /// tracing filter, e.g. `info` or `captun_web=debug,info`.
    #[arg(long, default_value = "info")]
    log_level: String,
    /// Set the admin password from one line on standard input, then exit:
    /// for a computer reached over SSH. A running web version takes it at
    /// once and signs everyone out. Run it as the web version's account.
    #[arg(long)]
    set_password: bool,
    /// Answer only devices on this computer's own networks: an address
    /// from the internet is turned away before anything is read from it.
    /// The native app starts the web version this way.
    #[arg(long)]
    local_only: bool,
    /// Stop when standard input closes. The program that started this one
    /// (the native app) holds its other end, so the web version never
    /// outlives it, however that program ends.
    #[arg(long)]
    stop_with_parent: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let filter = tracing_subscriber::EnvFilter::try_new(&args.log_level).unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // Plain lines for the journal; colours only on a terminal.
    let colour = std::io::IsTerminal::is_terminal(&std::io::stdout());
    tracing_subscriber::fmt().with_env_filter(filter).with_ansi(colour).init();

    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    std::fs::create_dir_all(&data_dir).with_context(|| format!("cannot make {}", data_dir.display()))?;
    let auth = Arc::new(auth::Auth::load(&data_dir).with_context(|| format!("cannot read the admin password in {}", data_dir.display()))?);
    if args.set_password {
        eprintln!("Type the new admin password for Captun's web version and press Enter (it shows as you type):");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).context("cannot read the password")?;
        auth.set(line.trim_end_matches(['\r', '\n'])).map_err(|e| anyhow::anyhow!("{e}"))?;
        eprintln!("Admin password set. Everyone signed in has to sign in again.");
        return Ok(());
    }
    // For a computer with no browser of its own (a router's container): the
    // first password, from the environment. It never replaces one set since.
    if let Ok(password) = std::env::var("CAPTUN_WEB_PASSWORD") {
        match auth.set_initial(&password) {
            Ok(true) => info!("admin password set from CAPTUN_WEB_PASSWORD"),
            Ok(false) => {}
            Err(e) => warn!("CAPTUN_WEB_PASSWORD not used: {e}"),
        }
    }
    if !auth.is_set() {
        warn!("no admin password yet: set one from a browser on this computer, or start with CAPTUN_WEB_PASSWORD");
    }

    let endpoint = args.endpoint.map(Endpoint::new).unwrap_or_else(Endpoint::default_service);
    let service = service::Service::new(endpoint, args.token_file.unwrap_or_else(default_token));
    tokio::spawn(service.clone().run());

    let hostnames: Vec<String> = args.hostnames.iter().map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty()).collect();
    let state = Arc::new(http::State {
        auth,
        service,
        assets: args.assets.unwrap_or_else(default_assets),
        hostnames: hostnames.clone(),
        local_only: args.local_only,
        limits: http::Limits::default(),
    });
    let mut tls = None;
    for addr in &args.listen {
        let secure = !addr.ip().is_loopback();
        let acceptor = if secure {
            if tls.is_none() {
                tls = Some(tls::acceptor(&data_dir, &args.listen, &hostnames)?);
            }
            tls.clone()
        } else {
            None
        };
        let listener = TcpListener::bind(addr).await.map_err(|e| listen_error(*addr, &e))?;
        info!(%addr, https = secure, "web version listening");
        tokio::spawn(http::serve(listener, acceptor, state.clone()));
    }
    tokio::select! {
        () = shutdown_signal() => info!("stopping"),
        () = parent_gone(), if args.stop_with_parent => info!("the app that started the web version is gone: stopping"),
    }
    Ok(())
}

/// Why `addr` cannot be listened on, in words the app can show as they are.
fn listen_error(addr: SocketAddr, e: &std::io::Error) -> anyhow::Error {
    if e.kind() == std::io::ErrorKind::AddrInUse {
        anyhow::anyhow!("port {} is taken by another program", addr.port())
    } else {
        anyhow::anyhow!("cannot listen on port {}: {e}", addr.port())
    }
}

/// Returns once standard input has closed: the program holding its other
/// end has ended, or closed it to say stop.
async fn parent_gone() {
    let (gone, wait) = tokio::sync::oneshot::channel::<()>();
    // Reading standard input blocks, so on a thread of its own. Whatever
    // arrives is not looked at.
    std::thread::spawn(move || {
        use std::io::Read;
        let mut stdin = std::io::stdin().lock();
        let mut unread = [0u8; 256];
        loop {
            match stdin.read(&mut unread) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = gone.send(());
    });
    let _ = wait.await;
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
            }
            Err(_) => drop(tokio::signal::ctrl_c().await),
        }
    }
    #[cfg(not(unix))]
    drop(tokio::signal::ctrl_c().await);
}

/// The service's per-run key, where the native app looks for it too.
fn default_token() -> PathBuf {
    #[cfg(windows)]
    return program_data().join("Captun").join("ipc.token");
    #[cfg(target_os = "macos")]
    return PathBuf::from("/var/run/captun/ipc.token");
    #[cfg(all(unix, not(target_os = "macos")))]
    return PathBuf::from("/run/captun/ipc.token");
}

fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    return program_data().join("Captun").join("web");
    #[cfg(target_os = "macos")]
    return PathBuf::from("/Library/Application Support/Captun/web");
    #[cfg(all(unix, not(target_os = "macos")))]
    return PathBuf::from("/var/lib/captun/web");
}

#[cfg(windows)]
fn program_data() -> PathBuf {
    std::env::var_os("ProgramData").map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from)
}

/// The built pages: `web` beside this program, else where packages put them.
fn default_assets() -> PathBuf {
    let beside = std::env::current_exe().ok().and_then(|exe| exe.parent().map(|dir| dir.join("web")));
    match beside {
        Some(dir) if dir.join("index.html").is_file() => dir,
        _ => PathBuf::from("/usr/share/captun/web"),
    }
}
