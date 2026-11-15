//! The app's commands, by the names and arguments the pages already use with
//! the desktop app (`apps/desktop/src/api.ts`), each answered by the service.
//! A few are the desktop's own and mean nothing here: links and exports are
//! the browser's to open and save, and the service is started and stopped by
//! the system, not by a program without its rights.

use std::fmt;

use captun_core::{Config, EgressId, MacAddr, ShareLink, TargetAddr, config::{ClientProfile, Protocol}};
use captun_ipc::{ErrorCode, Request, ReverseTetherMethod, Response};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use crate::service::Service;

pub(crate) const WEBSITE: &str = "https://captun.sinaxhpm.com";
pub(crate) const REPOSITORY: &str = "https://github.com/SinaXhpm/captun";

/// The same codes as the desktop app's, so the pages read errors alike.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Code {
    Unauthorized,
    BadRequest,
    InvalidConfig,
    NotFound,
    Unsupported,
    HotspotFailed,
    Internal,
    NotConnected,
    Transport,
    Timeout,
}

impl From<ErrorCode> for Code {
    fn from(code: ErrorCode) -> Self {
        match code {
            ErrorCode::Unauthorized => Self::Unauthorized,
            ErrorCode::BadRequest => Self::BadRequest,
            ErrorCode::InvalidConfig => Self::InvalidConfig,
            ErrorCode::NotFound => Self::NotFound,
            ErrorCode::Unsupported => Self::Unsupported,
            ErrorCode::HotspotFailed => Self::HotspotFailed,
            ErrorCode::Internal => Self::Internal,
        }
    }
}

/// `{ code, message }`, as the desktop app's commands fail.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct ApiError {
    pub(crate) code: Code,
    pub(crate) message: String,
}

impl ApiError {
    pub(crate) fn new(code: Code, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }

    pub(crate) fn not_connected() -> Self {
        Self::new(Code::NotConnected, "Not connected to the Captun service.")
    }

    fn unexpected(response: &Response) -> Self {
        Self::new(Code::Internal, format!("Unexpected response from the service: {response:?}"))
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// The argument `name` (as the pages name it), or `null` when not given.
fn arg<T: DeserializeOwned>(args: &Map<String, Value>, name: &str) -> Result<T, ApiError> {
    let value = args.get(name).cloned().unwrap_or(Value::Null);
    serde_json::from_value(value).map_err(|e| ApiError::new(Code::BadRequest, format!("invalid args `{name}`: {e}")))
}

fn json(value: impl Serialize) -> Result<Value, ApiError> {
    serde_json::to_value(value).map_err(|e| ApiError::new(Code::Internal, e.to_string()))
}

/// Answers `command` with `args`.
pub(crate) async fn call(service: &Service, command: &str, args: &Map<String, Value>) -> Result<Value, ApiError> {
    // Each service request and the response it calls for.
    macro_rules! ask {
        ($request:expr, $pattern:pat => $value:expr) => {
            match service.call($request).await? {
                $pattern => json($value),
                other => Err(ApiError::unexpected(&other)),
            }
        };
    }
    match command {
        "connection_status" => json(service.status()),
        "get_status" => ask!(Request::GetStatus, Response::Status(status) => status),
        "start_hotspot" => ask!(Request::StartHotspot, Response::Ok => ()),
        "stop_hotspot" => ask!(Request::StopHotspot, Response::Ok => ()),
        "start_access_network" => ask!(Request::StartAccessNetwork, Response::Ok => ()),
        "stop_access_network" => ask!(Request::StopAccessNetwork, Response::Ok => ()),
        "list_clients" => ask!(Request::ListClients, Response::Clients(clients) => clients),
        "set_client_profile" => {
            let profile: ClientProfile = arg(args, "profile")?;
            ask!(Request::SetClientProfile(profile), Response::Ok => ())
        }
        "forget_client" => {
            let mac: MacAddr = arg(args, "mac")?;
            ask!(Request::ForgetClient { mac }, Response::Ok => ())
        }
        "get_config" => ask!(Request::GetConfig, Response::Config(config) => config),
        "set_config" => {
            let config: Config = arg(args, "config")?;
            ask!(Request::SetConfig(Box::new(config)), Response::Ok => ())
        }
        "list_interfaces" => ask!(Request::ListInterfaces, Response::Interfaces(interfaces) => interfaces),
        "test_egress" => {
            let id: EgressId = arg(args, "id")?;
            let target: Option<TargetAddr> = arg(args, "target")?;
            ask!(Request::TestEgress { id, target }, Response::EgressTest(result) => result)
        }
        "get_lists" => ask!(Request::GetLists, Response::Lists(progress) => progress),
        "update_lists" => {
            let through: Option<EgressId> = arg(args, "through")?;
            ask!(Request::UpdateLists { through }, Response::Lists(progress) => progress)
        }
        "get_rule_hits" => ask!(Request::GetRuleHits, Response::RuleHits(hits) => hits),
        "test_rules" => {
            let target: String = arg(args, "target")?;
            let device: Option<MacAddr> = arg(args, "device")?;
            let port: Option<u16> = arg(args, "port")?;
            let protocol: Option<Protocol> = arg(args, "protocol")?;
            ask!(Request::TestRules { target, device, port, protocol }, Response::RuleTest(result) => result)
        }
        "list_adb_devices" => ask!(Request::ListAdbDevices, Response::AdbDevices(devices) => devices),
        "set_reverse_tether" => {
            let serial: String = arg(args, "serial")?;
            let enable: bool = arg(args, "enable")?;
            let method: ReverseTetherMethod = arg(args, "method")?;
            ask!(Request::SetReverseTether { serial, enable, method }, Response::Tether(outcome) => outcome)
        }
        "get_usage" => {
            let bounds: Vec<u64> = arg(args, "bounds")?;
            let device: Option<MacAddr> = arg(args, "device")?;
            let by_device: Option<bool> = arg(args, "byDevice")?;
            ask!(Request::GetUsage { bounds, device, by_device: by_device.unwrap_or(false) }, Response::Usage(report) => report)
        }
        "reset_quota" => {
            let mac: MacAddr = arg(args, "mac")?;
            ask!(Request::ResetQuota { mac }, Response::Ok => ())
        }
        "add_quota" => {
            let mac: MacAddr = arg(args, "mac")?;
            let mb: u64 = arg(args, "mb")?;
            ask!(Request::AddQuota { mac, mb }, Response::Ok => ())
        }
        "get_capture" => ask!(Request::GetCapture, Response::Capture(batch) => batch),
        "clear_capture" => ask!(Request::ClearCapture, Response::Ok => ()),
        "capture_pcap" => {
            let ids: Option<Vec<u64>> = arg(args, "ids")?;
            ask!(Request::CapturePcap { ids: ids.unwrap_or_default() }, Response::Pcap(file) => file)
        }
        // Answered here: they need no rights and the service may be away.
        "hotspot_support" => {
            let support = tokio::task::spawn_blocking(captun_platform::hotspot_support)
                .await
                .map_err(|e| ApiError::new(Code::Internal, format!("Wi-Fi check failed: {e}")))?;
            json(support)
        }
        "describe_link" => {
            let link: String = arg(args, "link")?;
            let summary = ShareLink::parse(&link).map(|l| l.summary()).map_err(|e| ApiError::new(Code::InvalidConfig, e.to_string()))?;
            json(summary)
        }
        "app_info" => json(serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "website": WEBSITE,
            "repository": REPOSITORY,
        })),
        "check_update" => Err(ApiError::new(Code::Unsupported, "The web version cannot look for updates yet.")),
        "start_service" | "stop_service" => Err(ApiError::new(
            Code::Unsupported,
            "The Captun service is started and stopped by this computer's service manager, not from the web version.",
        )),
        "open_link" | "save_export" | "show_export" => {
            Err(ApiError::new(Code::Unsupported, "The browser opens links and saves files itself."))
        }
        _ => Err(ApiError::new(Code::NotFound, format!("There is no command `{command}`."))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_read_by_the_names_the_pages_use() {
        let args: Map<String, Value> =
            serde_json::from_str(r#"{"bounds":[1,2],"device":null,"byDevice":true,"mac":"02:00:00:00:00:01"}"#).unwrap();
        let bounds: Vec<u64> = arg(&args, "bounds").unwrap();
        let by_device: Option<bool> = arg(&args, "byDevice").unwrap();
        let device: Option<MacAddr> = arg(&args, "device").unwrap();
        let missing: Option<u16> = arg(&args, "port").unwrap();
        assert_eq!((bounds, by_device, device, missing), (vec![1, 2], Some(true), None, None));
        let mac: MacAddr = arg(&args, "mac").unwrap();
        assert_eq!(mac.to_string(), "02:00:00:00:00:01");
        let wrong = arg::<u64>(&args, "mac").unwrap_err();
        assert_eq!(wrong.code, Code::BadRequest);
        assert!(wrong.message.starts_with("invalid args `mac`"), "{}", wrong.message);
    }

    #[test]
    fn errors_have_the_desktop_apps_shape() {
        let error = serde_json::to_value(ApiError::not_connected()).unwrap();
        assert_eq!(error["code"], "not_connected");
        assert_eq!(error["message"], "Not connected to the Captun service.");
    }
}
