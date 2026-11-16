//! The app's commands, by the names and arguments the pages already use with
//! the desktop app (`apps/desktop/src/api.ts`), each answered by the service.
//! A few are the desktop's own and mean nothing here: links and exports are
//! the browser's to open and save, and the service is started and stopped by
//! the system, not by a program without its rights.

use std::{fmt, marker::PhantomData};

use captun_core::{Config, EgressId, MacAddr, ShareLink, TargetAddr, config::{ClientProfile, Protocol}};
use captun_ipc::{ErrorCode, Request, ReverseTetherMethod, Response};
use serde::{
    Deserialize, Deserializer as _, Serialize,
    de::{DeserializeOwned, IgnoredAny, MapAccess, Visitor},
};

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

/// The argument `name` (as the pages name it) of `command`, read from the
/// request's JSON body straight into its type, or `null` when not given.
/// The rest of the body is skipped, not kept.
fn arg<T: DeserializeOwned>(command: &str, body: &[u8], name: &str) -> Result<T, ApiError> {
    // In the desktop app's words, which the pages know.
    let invalid = |e: serde_json::Error| ApiError::new(Code::BadRequest, format!("invalid args `{name}` for command `{command}`: {e}"));
    let found = if body.trim_ascii().is_empty() {
        None
    } else {
        let mut reader = serde_json::Deserializer::from_slice(body);
        let found = reader.deserialize_map(Pick { name, kind: PhantomData::<T> }).map_err(invalid)?;
        reader.end().map_err(invalid)?;
        found
    };
    match found {
        Some(value) => Ok(value),
        None => serde_json::from_slice(b"null").map_err(invalid),
    }
}

/// Reads the entry `name` of a JSON object as a `T`, skipping the others.
struct Pick<'a, T> {
    name: &'a str,
    kind: PhantomData<T>,
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for Pick<'_, T> {
    type Value = Option<T>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the command's arguments, by name")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Option<T>, A::Error> {
        let mut found = None;
        while let Some(key) = map.next_key::<String>()? {
            if found.is_none() && key == self.name {
                found = Some(map.next_value::<T>()?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(found)
    }
}

/// `value` as JSON text, written straight from it.
fn json(value: impl Serialize) -> Result<String, ApiError> {
    serde_json::to_string(&value).map_err(|e| ApiError::new(Code::Internal, e.to_string()))
}

/// Answers `command`, its arguments in `body` (a JSON object), as JSON text.
pub(crate) async fn call(service: &Service, command: &str, body: &[u8]) -> Result<String, ApiError> {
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
            let profile: ClientProfile = arg(command, body, "profile")?;
            ask!(Request::SetClientProfile(profile), Response::Ok => ())
        }
        "forget_client" => {
            let mac: MacAddr = arg(command, body, "mac")?;
            ask!(Request::ForgetClient { mac }, Response::Ok => ())
        }
        "get_config" => ask!(Request::GetConfig, Response::Config(config) => config),
        "set_config" => {
            let config: Config = arg(command, body, "config")?;
            ask!(Request::SetConfig(Box::new(config)), Response::Ok => ())
        }
        "list_interfaces" => ask!(Request::ListInterfaces, Response::Interfaces(interfaces) => interfaces),
        "test_egress" => {
            let id: EgressId = arg(command, body, "id")?;
            let target: Option<TargetAddr> = arg(command, body, "target")?;
            ask!(Request::TestEgress { id, target }, Response::EgressTest(result) => result)
        }
        "get_lists" => ask!(Request::GetLists, Response::Lists(progress) => progress),
        "update_lists" => {
            let through: Option<EgressId> = arg(command, body, "through")?;
            ask!(Request::UpdateLists { through }, Response::Lists(progress) => progress)
        }
        "get_rule_hits" => ask!(Request::GetRuleHits, Response::RuleHits(hits) => hits),
        "test_rules" => {
            let target: String = arg(command, body, "target")?;
            let device: Option<MacAddr> = arg(command, body, "device")?;
            let port: Option<u16> = arg(command, body, "port")?;
            let protocol: Option<Protocol> = arg(command, body, "protocol")?;
            ask!(Request::TestRules { target, device, port, protocol }, Response::RuleTest(result) => result)
        }
        "list_adb_devices" => ask!(Request::ListAdbDevices, Response::AdbDevices(devices) => devices),
        "set_reverse_tether" => {
            let serial: String = arg(command, body, "serial")?;
            let enable: bool = arg(command, body, "enable")?;
            let method: ReverseTetherMethod = arg(command, body, "method")?;
            ask!(Request::SetReverseTether { serial, enable, method }, Response::Tether(outcome) => outcome)
        }
        "get_usage" => {
            let bounds: Vec<u64> = arg(command, body, "bounds")?;
            let device: Option<MacAddr> = arg(command, body, "device")?;
            let by_device: Option<bool> = arg(command, body, "byDevice")?;
            ask!(Request::GetUsage { bounds, device, by_device: by_device.unwrap_or(false) }, Response::Usage(report) => report)
        }
        "reset_quota" => {
            let mac: MacAddr = arg(command, body, "mac")?;
            ask!(Request::ResetQuota { mac }, Response::Ok => ())
        }
        "add_quota" => {
            let mac: MacAddr = arg(command, body, "mac")?;
            let mb: u64 = arg(command, body, "mb")?;
            ask!(Request::AddQuota { mac, mb }, Response::Ok => ())
        }
        "get_capture" => ask!(Request::GetCapture, Response::Capture(batch) => batch),
        "clear_capture" => ask!(Request::ClearCapture, Response::Ok => ()),
        "capture_pcap" => {
            let ids: Option<Vec<u64>> = arg(command, body, "ids")?;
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
            let link: String = arg(command, body, "link")?;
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
        let args = br#"{"bounds":[1,2],"device":null,"byDevice":true,"mac":"02:00:00:00:00:01"}"#;
        let bounds: Vec<u64> = arg("get_usage", args, "bounds").unwrap();
        let by_device: Option<bool> = arg("get_usage", args, "byDevice").unwrap();
        let device: Option<MacAddr> = arg("get_usage", args, "device").unwrap();
        let missing: Option<u16> = arg("test_rules", args, "port").unwrap();
        assert_eq!((bounds, by_device, device, missing), (vec![1, 2], Some(true), None, None));
        let mac: MacAddr = arg("reset_quota", args, "mac").unwrap();
        assert_eq!(mac.to_string(), "02:00:00:00:00:01");
        let wrong = arg::<u64>("add_quota", args, "mac").unwrap_err();
        assert_eq!(wrong.code, Code::BadRequest);
        // As the desktop app says it, so the pages explain it alike.
        assert!(wrong.message.starts_with("invalid args `mac` for command `add_quota`: "), "{}", wrong.message);
        let not_given = arg::<bool>("set_reverse_tether", args, "enable").unwrap_err();
        assert!(not_given.message.starts_with("invalid args `enable`"), "{}", not_given.message);
    }

    #[test]
    fn only_the_arguments_asked_for_are_read() {
        // Whatever else a body holds is skipped, deep or not.
        let deep = format!(r#"{{"junk":{}0{},"mac":"02:00:00:00:00:02","more":[1,2,3]}}"#, "[".repeat(100), "]".repeat(100));
        let mac: MacAddr = arg("forget_client", deep.as_bytes(), "mac").unwrap();
        assert_eq!(mac.to_string(), "02:00:00:00:00:02");
        // No body, or an empty one, gives nothing at all.
        for empty in [&b""[..], b"  ", b"{}"] {
            assert_eq!(arg::<Option<Vec<u64>>>("capture_pcap", empty, "ids").unwrap(), None);
        }
        for bad in [&b"[1,2]"[..], b"{\"mac\":", b"{\"mac\":\"02:00:00:00:00:02\"} trailing", b"nope"] {
            assert_eq!(arg::<MacAddr>("forget_client", bad, "mac").unwrap_err().code, Code::BadRequest, "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn errors_have_the_desktop_apps_shape() {
        let error = serde_json::to_value(ApiError::not_connected()).unwrap();
        assert_eq!(error["code"], "not_connected");
        assert_eq!(error["message"], "Not connected to the Captun service.");
    }
}
