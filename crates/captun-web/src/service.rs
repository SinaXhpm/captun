//! The connection to the Captun service: the same one the desktop app opens,
//! with the per-run key the service writes for this program's account. It
//! connects again by itself when the service restarts, and hands the
//! service's events to every page that is open, as server-sent events.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, RwLock},
    time::Duration,
};

use bytes::Bytes;
use captun_ipc::{CallError, Endpoint, Event, IpcClient, PROTOCOL_VERSION, Request, Response, Token};
use serde::Serialize;
use tokio::sync::{broadcast, mpsc};
use tracing::{info, warn};

use crate::api::{ApiError, Code};

const RETRY: Duration = Duration::from_secs(2);
/// Event frames kept for the page that has taken the fewest. Each page's
/// stream takes them as they come and is ended when it falls behind, so
/// this only covers the moment before it runs; kept small, as one frame
/// may be a batch of recorded connections of up to 1 MiB.
const EVENT_FRAMES: usize = 64;

/// What the pages show about the connection: the desktop app's
/// `ConnectionStatus`, with nothing pending (the service keeps the settings).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ConnectionStatus {
    connected: bool,
    service_version: Option<String>,
    error: Option<String>,
    token_path: String,
    endpoint: String,
    settings_path: String,
    config_pending: bool,
    config_sync_error: Option<String>,
    settings_notice: Option<String>,
    service_notice: Option<String>,
}

#[derive(Debug)]
pub(crate) struct Service {
    endpoint: Endpoint,
    token_path: PathBuf,
    client: RwLock<Option<Arc<IpcClient>>>,
    status: Mutex<ConnectionStatus>,
    /// Events as ready-made server-sent event frames, shared by every
    /// page's stream rather than copied for each.
    events: broadcast::Sender<Bytes>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One server-sent event: its name and one line of JSON.
pub(crate) fn frame(name: &str, json: &str) -> Bytes {
    Bytes::from(format!("event: {name}\ndata: {json}\n\n"))
}

impl Service {
    pub(crate) fn new(endpoint: Endpoint, token_path: PathBuf) -> Arc<Self> {
        let status = ConnectionStatus {
            connected: false,
            service_version: None,
            error: Some("Connecting to the Captun service…".into()),
            token_path: token_path.display().to_string(),
            endpoint: endpoint.as_str().to_string(),
            settings_path: "kept by the Captun service".into(),
            config_pending: false,
            config_sync_error: None,
            settings_notice: None,
            service_notice: None,
        };
        let (events, _) = broadcast::channel(EVENT_FRAMES);
        Arc::new(Self { endpoint, token_path, client: RwLock::new(None), status: Mutex::new(status), events })
    }

    pub(crate) fn status(&self) -> ConnectionStatus {
        lock(&self.status).clone()
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<Bytes> {
        self.events.subscribe()
    }

    /// Connects, passes events on, and connects again whenever the
    /// connection is lost, for as long as the program runs.
    pub(crate) async fn run(self: Arc<Self>) {
        loop {
            match self.connect().await {
                Ok(mut events) => {
                    while let Some(event) = events.recv().await {
                        self.pass_on(&event);
                    }
                    *self.client.write().unwrap_or_else(|p| p.into_inner()) = None;
                    warn!("the connection to the Captun service was lost");
                    self.set_status(false, None, Some("The connection to the Captun service was lost.".into()));
                }
                Err(why) => self.set_status(false, None, Some(why)),
            }
            tokio::time::sleep(RETRY).await;
        }
    }

    async fn connect(&self) -> Result<mpsc::Receiver<Event>, String> {
        let token = Token::read(&self.token_path).map_err(|e| {
            format!("The Captun service is not running, or its key cannot be read ({}): {e}", self.token_path.display())
        })?;
        let (client, events) = IpcClient::connect(&self.endpoint, &token).await.map_err(|e| describe(&e))?;
        let version = client.service_version().to_string();
        *self.client.write().unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(client));
        info!(service = %version, "connected to the Captun service");
        self.set_status(true, Some(version), None);
        Ok(events)
    }

    fn pass_on(&self, event: &Event) {
        match serde_json::to_string(event) {
            // No page open is no error.
            Ok(json) => drop(self.events.send(frame("ipc", &json))),
            Err(e) => warn!("an event could not be passed on: {e}"),
        }
    }

    /// Notes the connection's state, and tells the pages when it changed.
    fn set_status(&self, connected: bool, version: Option<String>, error: Option<String>) {
        let snapshot = {
            let mut status = lock(&self.status);
            let changed = status.connected != connected || status.error != error || status.service_version != version;
            if !changed {
                return;
            }
            status.connected = connected;
            status.service_version = version;
            status.error = error;
            status.clone()
        };
        if let Ok(json) = serde_json::to_string(&snapshot) {
            drop(self.events.send(frame("connection", &json)));
        }
    }

    /// Sends `request` to the service.
    pub(crate) async fn call(&self, request: Request) -> Result<Response, ApiError> {
        let client = self.client.read().unwrap_or_else(|p| p.into_inner()).clone();
        let client = client.ok_or_else(ApiError::not_connected)?;
        client.call(request).await.map_err(|e| from_call(&e))
    }
}

/// Why the service could not be reached, in the app's words.
fn describe(e: &CallError) -> String {
    from_call(e).message
}

fn from_call(e: &CallError) -> ApiError {
    match e {
        CallError::Service(err) => ApiError::new(Code::from(err.code), err.message.clone()),
        CallError::Disconnected => ApiError::not_connected(),
        CallError::Timeout => ApiError::new(Code::Timeout, e.to_string()),
        CallError::NotTheService => ApiError::new(
            Code::Transport,
            "Another program answered instead of the Captun service, so Captun did not send it anything.",
        ),
        CallError::OlderService => ApiError::new(Code::Transport, "An older Captun service is running."),
        CallError::VersionMismatch { service } if *service > PROTOCOL_VERSION => {
            ApiError::new(Code::Transport, "A newer Captun service is running. Update Captun's web version.")
        }
        CallError::VersionMismatch { .. } => ApiError::new(Code::Transport, "An older Captun service is running."),
        CallError::Io(_) | CallError::Frame(_) | CallError::Handshake(_) => ApiError::new(Code::Transport, e.to_string()),
    }
}
