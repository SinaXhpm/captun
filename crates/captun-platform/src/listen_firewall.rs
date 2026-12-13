//! Windows Firewall and what Captun lets other devices on this computer's
//! networks reach: its web version, where the native app runs it for them.
//!
//! Windows refuses a program's visitors until a rule lets them in. For one
//! that listens without a rule it asks the user the first time, refuses its
//! visitors meanwhile, and keeps refusing them when the question is closed
//! unanswered; for a service nobody is asked at all. The service lets each
//! in instead, before it listens: that program alone, on its port, from
//! this computer's own networks (never from across a router), for as long
//! as its setting is on. The rule is lifted when the returned [`Firewall`]
//! is dropped, and a rule a run that stopped abruptly left behind is lifted
//! by [`clear_leftovers`], as are the rules an older Captun made for what it
//! no longer has ([`RETIRED`]).
//!
//! Elsewhere there is nothing of Captun's to open: Linux firewalls are the
//! user's to set, and macOS asks about the program itself.

use std::path::{Path, PathBuf};

/// Which of Captun's programs a door is for. Each has one rule at most.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DoorKind {
    /// Captun's pages in a browser, served by `captun-web`.
    WebVersion,
}

/// The rules' groups an older Captun made for programs it no longer runs:
/// its proxy server (until 2026-11), which left Captun.
#[cfg_attr(not(windows), allow(dead_code))]
const RETIRED: [&str; 1] = ["Captun proxy server"];

impl DoorKind {
    pub const ALL: [Self; 1] = [Self::WebVersion];

    /// The rule's name, and its group, by which a leftover is found.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn rule(self) -> &'static str {
        match self {
            Self::WebVersion => "Captun web version",
        }
    }

    /// What the rule is for, as Windows' own firewall pages show it.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn description(self) -> &'static str {
        match self {
            Self::WebVersion => {
                "Lets other devices on the networks of this computer open Captun in a browser. Removed when that is turned off or Captun stops."
            }
        }
    }

    /// The same, in a few words, for messages.
    pub fn what(self) -> &'static str {
        match self {
            Self::WebVersion => "the web version",
        }
    }
}

/// What the firewall lets in: one of Captun's programs, on its port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Door {
    pub kind: DoorKind,
    /// The program's file, by its full path.
    pub program: PathBuf,
    pub port: u16,
}

/// Whether this system's firewall is Captun's to open for its programs.
pub fn managed() -> bool {
    cfg!(windows)
}

/// Keeps the firewall open for a [`Door`]; dropping it closes it again.
#[derive(Debug)]
pub struct Firewall {
    door: Door,
}

impl Firewall {
    pub fn door(&self) -> &Door {
        &self.door
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Err(e) = run(&close_script(self.door.kind.rule()), None) {
            tracing::warn!("closing the firewall to {} failed: {e}", self.door.kind.what());
        }
    }
}

/// Lets `door` in. Blocking: on Windows it runs PowerShell.
pub fn open(door: &Door) -> Result<Firewall, String> {
    #[cfg(windows)]
    run(&open_script(door.kind, door.port), Some(&door.program))?;
    Ok(Firewall { door: door.clone() })
}

/// Lifts the rules a previous run could not lift itself, and those an older
/// Captun made for what it no longer has ([`RETIRED`]). Blocking.
pub fn clear_leftovers() {
    #[cfg(windows)]
    for kind in DoorKind::ALL {
        if let Err(e) = run(&close_script(kind.rule()), None) {
            tracing::warn!("cannot check the firewall for an old rule for {}: {e}", kind.what());
        }
    }
    #[cfg(windows)]
    for rule in RETIRED {
        if let Err(e) = run(&close_script(rule), None) {
            tracing::warn!("cannot check the firewall for an old rule '{rule}': {e}");
        }
    }
}

/// The program's path reaches PowerShell in this variable, never as part of
/// the script: no quoting to get wrong, whatever the folder is called.
#[cfg_attr(not(windows), allow(dead_code))]
const PROGRAM_VARIABLE: &str = "CAPTUN_DOOR_PROGRAM";

/// Replaces any rule of `kind` with one for the program in
/// [`PROGRAM_VARIABLE`] on `port`, from the networks this computer is on.
#[cfg_attr(not(windows), allow(dead_code))]
fn open_script(kind: DoorKind, port: u16) -> String {
    let (rule, description) = (kind.rule(), kind.description());
    format!(
        "Remove-NetFirewallRule -Group '{rule}' -ErrorAction SilentlyContinue; \
         New-NetFirewallRule -DisplayName '{rule}' -Group '{rule}' \
         -Description '{description}' \
         -Direction Inbound -Action Allow -Profile Any -Program $env:{PROGRAM_VARIABLE} -Protocol TCP -LocalPort {port} \
         -RemoteAddress LocalSubnet -ErrorAction Stop | Out-Null"
    )
}

/// Lifts every rule of the group `rule`. Removing none is not a failure (PowerShell
/// ends with an error code when nothing matched, which a start with no
/// leftover always is): it only fails when a rule is still there afterwards.
#[cfg_attr(not(windows), allow(dead_code))]
fn close_script(rule: &str) -> String {
    format!(
        "Remove-NetFirewallRule -Group '{rule}' -ErrorAction SilentlyContinue; \
         if (Get-NetFirewallRule -Group '{rule}' -ErrorAction SilentlyContinue) {{ Write-Output 'the rule is still there'; exit 1 }}; \
         exit 0"
    )
}

/// Runs `script` in Windows' own PowerShell, with `program` in
/// [`PROGRAM_VARIABLE`].
#[cfg(windows)]
fn run(script: &str, program: Option<&Path>) -> Result<(), String> {
    let mut command = crate::tools::command(&crate::tools::system_tool(crate::tools::POWERSHELL));
    command.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    if let Some(program) = program {
        command.env(PROGRAM_VARIABLE, program);
    }
    let output = crate::tools::output(&mut command).map_err(|e| format!("cannot run PowerShell: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let why = if stderr.trim().is_empty() { stdout } else { stderr };
    Err(reason(&why).unwrap_or_else(|| format!("PowerShell gave no reason ({})", output.status)))
}

/// What PowerShell said went wrong, as one line: its errors run over
/// several ("New-NetFirewallRule : Access is denied." and where in the
/// script), of which the first says it all, after the command's name.
#[cfg_attr(not(windows), allow(dead_code))]
fn reason(said: &str) -> Option<String> {
    let line = said.lines().map(str::trim).find(|line| !line.is_empty())?;
    let told = match line.split_once(" : ") {
        Some((command, rest)) if !command.contains(' ') && !rest.is_empty() => rest,
        _ => line,
    };
    Some(told.to_owned())
}

/// The web version's program beside `service`, the service's own program
/// file: the two are installed together, in a folder only administrators
/// can change. Never a path a client of the service names.
pub fn web_program_beside(service: &Path) -> PathBuf {
    service.with_file_name(if cfg!(windows) { "captun-web.exe" } else { "captun-web" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rule_is_for_the_program_on_its_port_from_this_computers_networks() {
        let script = open_script(DoorKind::WebVersion, 7373);
        assert!(script.starts_with("Remove-NetFirewallRule -Group 'Captun web version'"), "replaces a leftover: {script}");
        assert!(script.contains("New-NetFirewallRule -DisplayName 'Captun web version' -Group 'Captun web version'"), "{script}");
        assert!(script.contains("-Direction Inbound -Action Allow -Profile Any -Program $env:CAPTUN_DOOR_PROGRAM -Protocol TCP -LocalPort 7373"), "{script}");
        assert!(script.contains("-RemoteAddress LocalSubnet"), "never from across a router: {script}");
        assert!(script.contains("-ErrorAction Stop"), "a rule that could not be made is an error: {script}");
        // Closing: nothing to remove is fine, a rule left behind is not.
        let close = close_script(DoorKind::WebVersion.rule());
        assert!(close.starts_with("Remove-NetFirewallRule -Group 'Captun web version' -ErrorAction SilentlyContinue; "), "{close}");
        assert!(close.contains("if (Get-NetFirewallRule -Group 'Captun web version' -ErrorAction SilentlyContinue) { Write-Output 'the rule is still there'; exit 1 }"), "{close}");
        assert!(close.ends_with("; exit 0"), "{close}");
        assert!(!close.contains("New-NetFirewallRule"), "{close}");
    }

    #[test]
    fn the_scripts_quote_only_what_is_ours() {
        for kind in DoorKind::ALL {
            let (open, close) = (open_script(kind, 1), close_script(kind.rule()));
            // The program's path is never part of the script, so no folder
            // name can end a quoted string in it. Every quote in it is one
            // of ours, and none of the words in it brings one.
            assert_eq!(open.matches('\'').count() % 2, 0, "{open}");
            assert!(!open.contains('"') && !close.contains('"'), "{open} {close}");
            assert!(!kind.rule().contains('\'') && !kind.description().contains('\''), "{kind:?}");
            assert!(open.contains("$env:CAPTUN_DOOR_PROGRAM"), "{open}");
        }
    }

    /// An older Captun's proxy server rule is lifted with the leftovers,
    /// and never mistaken for the web version's.
    #[test]
    fn the_rules_of_what_captun_no_longer_has_are_lifted() {
        for rule in RETIRED {
            let close = close_script(rule);
            assert!(close.starts_with(&format!("Remove-NetFirewallRule -Group '{rule}' -ErrorAction SilentlyContinue; ")), "{close}");
            assert!(!rule.contains('\''), "{rule}");
            assert!(DoorKind::ALL.iter().all(|kind| kind.rule() != rule), "{rule} is still in use");
        }
        assert_eq!(RETIRED, ["Captun proxy server"]);
    }

    #[test]
    fn what_powershell_says_went_wrong_is_told_in_one_line() {
        let said = "New-NetFirewallRule : Access is denied. \r\nAt line:1 char:84\r\n+ ... inue; New-NetFirewallRule -DisplayName 'Captun web version' ...\r\n    + CategoryInfo          : PermissionDenied";
        assert_eq!(reason(said).as_deref(), Some("Access is denied."));
        assert_eq!(reason("\r\nthe rule is still there\r\n").as_deref(), Some("the rule is still there"));
        // Not every colon is a command's name.
        assert_eq!(reason("The address is invalid : see above").as_deref(), Some("The address is invalid : see above"));
        assert_eq!(reason("  \r\n "), None);
    }

    #[test]
    fn the_web_version_is_the_one_installed_beside_the_service() {
        let service = if cfg!(windows) { r"C:\Program Files\Captun\captun-daemon.exe" } else { "/usr/bin/captun-daemon" };
        let web = web_program_beside(Path::new(service));
        assert_eq!(web.parent(), Path::new(service).parent());
        assert_eq!(web.file_stem().unwrap(), "captun-web");
    }

    /// Other systems have no firewall of Captun's to open: nothing runs,
    /// and the door counts as open.
    #[cfg(not(windows))]
    #[test]
    fn elsewhere_there_is_nothing_to_open() {
        assert!(!managed());
        let door = Door { kind: DoorKind::WebVersion, program: "/usr/bin/captun-web".into(), port: 7373 };
        assert_eq!(open(&door).unwrap().door(), &door);
        clear_leftovers();
    }
}
