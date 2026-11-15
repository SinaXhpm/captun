//! "Start with the computer": Captun's service set up as a service of the
//! system, so it starts before anyone signs in and keeps sharing without
//! this app.
//!
//! - **Turning it on** runs the service program once with an
//!   administrator's rights to set itself up (`--install-service`) for
//!   this account, and to start without settings of its own. That job also
//!   stops the service this app started, if one runs: only once the
//!   administrator prompt was answered, so declining it changes nothing.
//!   This app hands its settings over when it
//!   connects, as it does to a service it started, and from then on the
//!   service keeps them in its own file: the app reads them from it and
//!   never hands its own over again (`SettingsHome`).
//! - **Turning it off** first takes the service's settings back into this
//!   app's own (encrypted) file, then has the service program take itself
//!   out again (`--remove-service`).
//!
//! Whether it is on is asked of the system every time, never remembered:
//! an administrator can remove the service behind this app's back.

use captun_platform::boot_service::{self, Standing};
use serde::Serialize;
use tauri::{AppHandle, State};

use crate::{
    error::{CommandError, ErrorKind},
    launch,
    state::AppState,
};

type CommandResult<T> = Result<T, CommandError>;

/// What the pages show of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct BootService {
    /// Whether this system and this copy of Captun can do it.
    supported: bool,
    /// Why not, in plain words.
    reason: Option<String>,
    /// Captun's service is set to start with the computer.
    installed: bool,
    /// And it is running now.
    running: bool,
}

impl BootService {
    fn from(supported: Result<(), String>, standing: Result<Standing, String>) -> Self {
        let standing = standing.unwrap_or_default();
        Self { supported: supported.is_ok(), reason: supported.err(), installed: standing.installed, running: standing.running }
    }

    fn now() -> Self {
        Self::from(boot_service::supported(), boot_service::standing())
    }
}

/// Asks the system, off the async threads.
async fn look() -> CommandResult<BootService> {
    tauri::async_runtime::spawn_blocking(BootService::now)
        .await
        .map_err(|e| CommandError::new(ErrorKind::Internal, format!("Could not ask the system about Captun's service: {e}")))
}

/// Whether the service is set to start with the computer. Asked of the
/// system; `false` when it cannot say.
pub(crate) async fn installed() -> bool {
    look().await.is_ok_and(|boot| boot.installed)
}

/// What the service program is started with to set itself up for this
/// account, without settings of its own.
fn install_arguments() -> Result<Vec<String>, String> {
    // On Windows the account is named; on Linux the service program reads
    // who asked from what pkexec tells it.
    #[cfg(windows)]
    let named = vec!["--allow-user".to_owned(), launch::current_user_sid()?];
    #[cfg(not(windows))]
    let named = Vec::new();
    Ok(["--install-service".to_owned(), "--take-settings-from-app".to_owned()].into_iter().chain(named).collect())
}

/// Runs one of the service program's jobs with an administrator's rights.
async fn job(arguments: Vec<String>) -> CommandResult<i32> {
    tauri::async_runtime::spawn_blocking(move || {
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        launch::run_service_job(&arguments)
    })
    .await
    .map_err(|e| CommandError::new(ErrorKind::LaunchFailed, format!("Launcher task failed: {e}")))?
    .map_err(|message| CommandError::new(ErrorKind::LaunchFailed, message))
}

/// How Captun's service stands with the system.
#[tauri::command]
pub(crate) async fn boot_service() -> CommandResult<BootService> {
    look().await
}

/// Sets Captun's service to start with the computer, or takes that away
/// again. The system asks for an administrator first. Returns how it
/// stands afterwards.
#[tauri::command]
pub(crate) async fn set_boot_service(app: AppHandle, state: State<'_, AppState>, enable: bool) -> CommandResult<BootService> {
    let before = look().await?;
    if let Some(why) = &before.reason {
        return Err(CommandError::new(ErrorKind::Unsupported, why.clone()));
    }
    if enable == before.installed {
        return Ok(before);
    }
    if enable {
        let arguments = install_arguments().map_err(|message| CommandError::new(ErrorKind::LaunchFailed, message))?;
        // The job stops the service this app started, which holds the name
        // the new one needs; the new one turns on again what the settings
        // say comes up with it, once this app has handed them over.
        job(arguments).await?;
        let after = look().await?;
        if !after.installed {
            return Err(CommandError::new(ErrorKind::LaunchFailed, "The system did not take Captun's service. Nothing was changed."));
        }
        if !after.running {
            return Err(CommandError::new(
                ErrorKind::LaunchFailed,
                "Captun's service is set to start with this computer, but it did not stay running. Press Start on Home; if it stops again, turn this off.",
            ));
        }
        Ok(after)
    } else {
        // Its settings come back to this app before it goes.
        state.take_settings_back(&app).await?;
        job(vec!["--remove-service".to_owned()]).await?;
        let after = look().await?;
        if after.installed {
            return Err(CommandError::new(ErrorKind::LaunchFailed, "Captun's service is still set to start with this computer: the system did not remove it."));
        }
        Ok(after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_pages_see_follows_what_the_system_says() {
        let on = BootService::from(Ok(()), Ok(Standing { installed: true, running: true }));
        assert_eq!(on, BootService { supported: true, reason: None, installed: true, running: true });
        // A system that cannot do it says why, and nothing is on.
        let cannot = BootService::from(Err("This copy of Captun is an AppImage.".into()), Ok(Standing::default()));
        assert_eq!((cannot.supported, cannot.installed), (false, false));
        assert_eq!(cannot.reason.as_deref(), Some("This copy of Captun is an AppImage."));
        // A system that could not be asked counts as off: nothing is claimed.
        let unknown = BootService::from(Ok(()), Err("cannot reach Windows' list of services".into()));
        assert!(unknown.supported && !unknown.installed && !unknown.running);
        assert_eq!(serde_json::to_value(&on).unwrap(), serde_json::json!({ "supported": true, "reason": null, "installed": true, "running": true }));
    }

    #[test]
    fn the_service_is_set_up_for_this_account_and_without_settings_of_its_own() {
        let arguments = install_arguments().unwrap();
        assert_eq!(&arguments[..2], ["--install-service", "--take-settings-from-app"]);
        #[cfg(windows)]
        {
            assert_eq!(arguments[2], "--allow-user");
            assert!(arguments[3].starts_with("S-1-5-"), "{arguments:?}");
            assert_eq!(arguments.len(), 4);
        }
        #[cfg(not(windows))]
        assert_eq!(arguments.len(), 2);
    }

    /// Asked without any rights, on a computer where it was never set up.
    #[test]
    fn the_system_can_be_asked_by_anyone() {
        let boot = BootService::now();
        assert!(boot.installed || !boot.running, "{boot:?}");
    }
}
