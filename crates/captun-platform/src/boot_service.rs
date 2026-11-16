//! Captun's service as a service of the system: started with the computer,
//! before anyone signs in, and kept running without the app.
//!
//! - **Windows:** a service of the Service Control Manager, run as
//!   LocalSystem and started automatically. The account that turned it on
//!   may start and stop it without administrator rights (its own entry on
//!   the service, beside what Windows gives everyone); only administrators
//!   can change or remove it. When it fails, Windows starts it again, twice.
//! - **Linux:** a systemd unit, enabled for `multi-user.target`.
//! - **Elsewhere:** not yet ([`supported`] says why).
//!
//! Asking how it stands ([`standing`]) and starting it ([`start`]) need no
//! rights of their own. Setting it up and removing it ([`install`],
//! [`remove`]) need an administrator or root: the service program does both
//! itself, started for it with those rights, so nothing else ever tells the
//! system what to run. The command lines and the unit are built by pure
//! functions, tested on any system.

use std::path::Path;

/// The service's name on Windows (and what is shown for it there).
pub const NAME: &str = "Captun";
/// The systemd unit on Linux.
pub const UNIT: &str = "captun.service";

/// How the service stands with the system.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Standing {
    /// It is set to start with the computer.
    pub installed: bool,
    /// It is running now (or just starting).
    pub running: bool,
}

/// Who may manage the service besides administrators: the account that
/// turned it on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Manager {
    /// A Windows account, by SID (`S-1-5-21-…`).
    Sid(String),
    /// A Unix user.
    Uid(u32),
}

/// Why the service cannot start with this computer, in plain words; `Ok`
/// when it can.
pub fn supported() -> Result<(), String> {
    #[cfg(windows)]
    return Ok(());
    #[cfg(target_os = "linux")]
    return linux::supported();
    #[cfg(not(any(windows, target_os = "linux")))]
    Err("Starting with the computer is not there yet on this system.".to_owned())
}

/// How the service stands. Needs no rights. Blocking, briefly.
pub fn standing() -> Result<Standing, String> {
    #[cfg(windows)]
    return windows::standing();
    #[cfg(target_os = "linux")]
    return linux::standing();
    #[cfg(not(any(windows, target_os = "linux")))]
    Ok(Standing::default())
}

/// Starts the installed service and waits until it runs. On Windows the
/// account that turned it on (and any administrator) may; on Linux the
/// system asks for a password. Blocking.
pub fn start() -> Result<(), String> {
    #[cfg(windows)]
    return windows::start();
    #[cfg(target_os = "linux")]
    return linux::start();
    #[cfg(not(any(windows, target_os = "linux")))]
    Err("Starting with the computer is not there yet on this system.".to_owned())
}

/// What [`install`] does while the service is stopped, just before it
/// starts it.
pub type BeforeStart<'a> = &'a dyn Fn() -> Result<(), String>;

/// Sets the service up to start with the computer, running `program` (the
/// service's own program file) for `manager`, and starts it. Needs an
/// administrator or root. One that is set up already is stopped, pointed at
/// `program` and `manager`, and started again. `before_start` runs while
/// it is stopped, just before it starts. Blocking.
pub fn install(program: &Path, manager: &Manager, before_start: BeforeStart<'_>) -> Result<(), String> {
    #[cfg(windows)]
    return windows::install(program, manager, before_start);
    #[cfg(target_os = "linux")]
    return linux::install(program, manager, before_start);
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (program, manager, before_start);
        Err("Starting with the computer is not there yet on this system.".to_owned())
    }
}

/// Stops the service and takes it out of what starts with the computer.
/// Needs an administrator or root. Fine when it was never set up. Blocking.
pub fn remove() -> Result<(), String> {
    #[cfg(windows)]
    return windows::remove();
    #[cfg(target_os = "linux")]
    return linux::remove();
    #[cfg(not(any(windows, target_os = "linux")))]
    Ok(())
}

/// Whether `sid` reads as a Windows account's SID: `S-1-` and numbers
/// between dashes, nothing else. It goes into a security descriptor and a
/// command line.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else { return false };
    sid.len() <= 184 && !rest.is_empty() && rest.split('-').all(|part| !part.is_empty() && part.len() <= 10 && part.bytes().all(|b| b.is_ascii_digit()))
}

/// One argument quoted as `CommandLineToArgvW` reads it back, so a path
/// with spaces or quotes survives in the command line Windows keeps for
/// the service.
#[cfg_attr(not(windows), allow(dead_code))]
fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// The command line Windows runs for the service: the program, told that
/// Windows started it as a service, and whose app may connect. It keeps
/// its settings in its own file, which is what a service run without
/// `--settings-from-gui` does.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_command_line(program: &Path, sid: &str) -> Result<String, String> {
    if !is_sid(sid) {
        return Err(format!("{sid:?} is not a Windows account's SID"));
    }
    let program = program.to_str().ok_or("the service's program file has a name Windows cannot keep")?;
    // Always in quotes: an unquoted path with a space in it is read as
    // several, and Windows would try `C:\Program.exe` first.
    let program = if program.contains('"') { quote_arg(program) } else { format!("\"{program}\"") };
    Ok(format!("{program} --service --allow-user {sid}"))
}

/// Who may do what with the Windows service: what Windows gives every
/// service (SYSTEM and administrators everything it takes to run and
/// manage it, signed-in users and other services a look), and for `sid`
/// also starting and stopping it. In the order of the rights' letters:
/// CC query its settings, LC its state, SW its dependents, RP start, WP
/// stop, LO ask it how it is, RC read this list.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_service_sddl(sid: &str) -> Result<String, String> {
    if !is_sid(sid) {
        return Err(format!("{sid:?} is not a Windows account's SID"));
    }
    Ok(format!(
        "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCLCSWRPWPLORC;;;{sid})"
    ))
}

/// The systemd unit for the service: run as root, with its settings in
/// `/etc/captun` (root's alone) and its key handed to user `uid`, started
/// again when it fails.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn systemd_unit(program: &Path, uid: u32) -> Result<String, String> {
    let program = program.to_str().ok_or("the service's program file has a name systemd cannot keep")?;
    // systemd reads spaces, quotes, `%` and `$` in a command line its own
    // way: a path with none of them needs no escaping at all.
    let plain = program.starts_with('/')
        && program.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'));
    if !plain {
        return Err(format!("Captun's service is at {program}, a path systemd cannot be given as it is. Install Captun from its package."));
    }
    // An AppImage is mounted under /tmp while it is open: nothing there is
    // around when the computer starts.
    if program.starts_with("/tmp/") || program.contains("/.mount_") {
        return Err("This copy of Captun runs from a temporary folder (an AppImage), which is not there when the computer starts. Install Captun's .deb or .rpm package".to_owned());
    }
    Ok(format!(
        "[Unit]\n\
         Description=Captun service: sharing this computer's internet with devices\n\
         Documentation=https://github.com/SinaXhpm/captun\n\
         After=network-online.target NetworkManager.service\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         # Keeps its settings in /etc/captun (readable by root alone) and hands its\n\
         # per-run key to the account that set this up, whose app manages it.\n\
         ExecStart={program} --config /etc/captun/captun.toml --owner-uid {uid}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         TimeoutStopSec=20\n\
         # Every device connection the service carries is an open file: far\n\
         # more than the 1024 systemd gives by default.\n\
         LimitNOFILE=65536\n\
         RuntimeDirectory=captun\n\
         RuntimeDirectoryMode=0755\n\
         ConfigurationDirectory=captun\n\
         ConfigurationDirectoryMode=0700\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    ))
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{path::Path, time::Duration};

    use super::{BeforeStart, Manager, Standing, UNIT, systemd_unit};

    /// Where a unit set up on this computer (not by a package) goes.
    const UNIT_FILE: &str = "/etc/systemd/system/captun.service";

    pub(super) fn supported() -> Result<(), String> {
        if !Path::new("/run/systemd/system").is_dir() {
            return Err("This system does not use systemd, which is what starts Captun with the computer.".to_owned());
        }
        // An AppImage is mounted when it is opened: nothing of it is there
        // when the computer starts.
        if std::env::var_os("APPIMAGE").is_some_and(|image| !image.is_empty()) {
            return Err("This copy of Captun is an AppImage, which is not there before you sign in. Install Captun's .deb or .rpm package to start it with the computer.".to_owned());
        }
        Ok(())
    }

    /// How long `systemctl` gets: longer than systemd's own default wait
    /// for a unit to start (90 s), so its own answer comes first.
    const SYSTEMCTL_LIMIT: Duration = Duration::from_secs(120);

    /// What `systemctl <args>` printed, and whether it said yes.
    fn systemctl(args: &[&str]) -> Result<(bool, String), String> {
        let output = crate::tools::output_within(std::process::Command::new("systemctl").args(args), SYSTEMCTL_LIMIT)
            .map_err(|e| format!("cannot run systemctl: {e}"))?;
        let said = if output.stdout.is_empty() { &output.stderr } else { &output.stdout };
        Ok((output.status.success(), String::from_utf8_lossy(said).trim().to_owned()))
    }

    fn must(args: &[&str]) -> Result<(), String> {
        match systemctl(args)? {
            (true, _) => Ok(()),
            (false, said) => Err(format!("`systemctl {}` failed: {said}", args.join(" "))),
        }
    }

    pub(super) fn standing() -> Result<Standing, String> {
        if supported().is_err() {
            return Ok(Standing::default());
        }
        // "enabled" and "active" are the only answers that count; a unit
        // that is not there says so with a failure, which is a no.
        let installed = systemctl(&["is-enabled", UNIT]).is_ok_and(|(yes, said)| yes && said == "enabled");
        let running = systemctl(&["is-active", UNIT]).is_ok_and(|(_, said)| said == "active" || said == "activating");
        Ok(Standing { installed, running })
    }

    pub(super) fn start() -> Result<(), String> {
        // As a user this goes through polkit, which asks for a password.
        must(&["start", UNIT])
    }

    pub(super) fn install(program: &Path, manager: &Manager, before_start: BeforeStart<'_>) -> Result<(), String> {
        supported()?;
        let Manager::Uid(uid) = manager else { return Err("on Linux the service is managed by a user, named by number".to_owned()) };
        let unit = systemd_unit(program, *uid)?;
        // One that runs already may have been set up for another account,
        // or another copy of the program: stopped first (no failure when
        // there was none), and started as the new unit says.
        let _ = systemctl(&["stop", UNIT]);
        std::fs::write(UNIT_FILE, unit).map_err(|e| format!("cannot write {UNIT_FILE}: {e}"))?;
        must(&["daemon-reload"])?;
        must(&["enable", UNIT])?;
        before_start()?;
        must(&["start", UNIT])
    }

    pub(super) fn remove() -> Result<(), String> {
        if !Path::new("/run/systemd/system").is_dir() {
            return Ok(());
        }
        // A unit that was never there is no failure.
        let _ = systemctl(&["disable", "--now", UNIT]);
        match std::fs::remove_file(UNIT_FILE) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot remove {UNIT_FILE}: {e}")),
        }
        must(&["daemon-reload"])?;
        match standing()? {
            Standing { installed: false, running: false } => Ok(()),
            // A package's own unit of that name stays the package's.
            _ => Err(format!("{UNIT} is still there: it belongs to a package, which removes it")),
        }
    }
}

#[cfg(windows)]
pub use windows::{ServiceRun, run_as_service};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use std::{
        ffi::{OsStr, c_void},
        io,
        os::windows::ffi::OsStrExt,
        path::Path,
        ptr,
        sync::{
            Mutex, OnceLock,
            atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering},
        },
        time::{Duration, Instant},
    };

    use windows_sys::{
        Win32::{
            Foundation::{
                ERROR_ACCESS_DENIED, ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
                ERROR_SERVICE_EXISTS, ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_SPECIFIC_ERROR,
                LocalFree, NO_ERROR,
            },
            Security::{Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR},
            System::Services::{
                ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
                OpenSCManagerW, OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_NONE,
                SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_SHUTDOWN,
                SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
                SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
                SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
                SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
                SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceObjectSecurity, SetServiceStatus,
                StartServiceCtrlDispatcherW, StartServiceW,
            },
        },
        core::PWSTR,
    };

    use super::{BeforeStart, Manager, NAME, Standing, windows_command_line, windows_service_sddl};

    /// `DELETE`, the right to remove the service.
    const DELETE: u32 = 0x0001_0000;
    /// `SDDL_REVISION_1`.
    const SDDL_REVISION: u32 = 1;
    /// How long the service gets to start or stop before that is given up.
    const PATIENCE: Duration = Duration::from_secs(30);
    const DESCRIPTION: &str = "Shares this computer's internet with devices over Wi-Fi, a cable or USB, and starts with the computer. Turned on and off in Captun's settings.";

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// The last error of this thread, with what was being done.
    fn failed(what: &str) -> String {
        let error = io::Error::last_os_error();
        match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_ACCESS_DENIED) => format!("{what}: Windows did not allow it (administrator rights are needed, or this account is not the one that turned it on)"),
            _ => format!("{what}: {error}"),
        }
    }

    fn last_error() -> u32 {
        io::Error::last_os_error().raw_os_error().map_or(0, |code| code as u32)
    }

    /// A handle of the service manager or of a service, closed when dropped.
    struct Handle(SC_HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from OpenSCManagerW, OpenServiceW or
            // CreateServiceW, was checked not to be null, and is closed once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    fn manager(rights: u32) -> Result<Handle, String> {
        // SAFETY: null names mean this computer and its active database.
        let handle = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), rights) };
        if handle.is_null() { Err(failed("cannot reach Windows' list of services")) } else { Ok(Handle(handle)) }
    }

    /// The service, opened with `rights`; `None` when it is not set up.
    fn service(manager: &Handle, rights: u32) -> Result<Option<Handle>, String> {
        let name = wide(NAME);
        // SAFETY: the manager handle is open and `name` is NUL-terminated.
        let handle = unsafe { OpenServiceW(manager.0, name.as_ptr(), rights) };
        if !handle.is_null() {
            return Ok(Some(Handle(handle)));
        }
        match last_error() {
            ERROR_SERVICE_DOES_NOT_EXIST => Ok(None),
            _ => Err(failed("cannot open Captun's service")),
        }
    }

    fn state(service: &Handle) -> Result<u32, String> {
        // SAFETY: SERVICE_STATUS is plain numbers, for which all-zero is a
        // valid value; the call fills it in.
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: the service handle is open with the right to ask, and
        // `status` is a live local the call writes into.
        if unsafe { QueryServiceStatus(service.0, &mut status) } == 0 {
            return Err(failed("cannot ask how Captun's service is"));
        }
        Ok(status.dwCurrentState)
    }

    /// Waits until the service is in `wanted`, or says what it is in instead.
    fn wait_for(service: &Handle, wanted: u32, what: &str) -> Result<(), String> {
        let started = Instant::now();
        loop {
            let now = state(service)?;
            if now == wanted {
                return Ok(());
            }
            // Started and stopped again: it gave up, and its log says why.
            if wanted == SERVICE_RUNNING && now == SERVICE_STOPPED && started.elapsed() > Duration::from_secs(2) {
                return Err(format!("Captun's service {what}: it stopped again at once. Its log (captun-daemon.log in ProgramData\\Captun) says why"));
            }
            if started.elapsed() > PATIENCE {
                return Err(format!("Captun's service {what} within {} s", PATIENCE.as_secs()));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    pub(super) fn standing() -> Result<Standing, String> {
        let manager = manager(SC_MANAGER_CONNECT)?;
        let Some(service) = service(&manager, SERVICE_QUERY_STATUS)? else { return Ok(Standing::default()) };
        let state = state(&service)?;
        Ok(Standing { installed: true, running: state == SERVICE_RUNNING || state == SERVICE_START_PENDING })
    }

    fn start_and_wait(service: &Handle) -> Result<(), String> {
        // SAFETY: the service handle is open with the right to start it; no
        // arguments are passed (its command line holds them).
        if unsafe { StartServiceW(service.0, 0, ptr::null()) } == 0 && last_error() != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(failed("cannot start Captun's service"));
        }
        wait_for(service, SERVICE_RUNNING, "did not start")
    }

    pub(super) fn start() -> Result<(), String> {
        let manager = manager(SC_MANAGER_CONNECT)?;
        let Some(service) = service(&manager, SERVICE_START | SERVICE_QUERY_STATUS)? else {
            return Err("Captun's service is not set up to start with this computer".to_owned());
        };
        start_and_wait(&service)
    }

    fn stop_and_wait(service: &Handle) -> Result<(), String> {
        // SAFETY: as in `state`.
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: the service handle is open with the right to stop it, and
        // `status` is a live local the call writes into.
        if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } == 0 && last_error() != ERROR_SERVICE_NOT_ACTIVE {
            return Err(failed("cannot stop Captun's service"));
        }
        wait_for(service, SERVICE_STOPPED, "did not stop")
    }

    pub(super) fn install(program: &Path, who: &Manager, before_start: BeforeStart<'_>) -> Result<(), String> {
        let Manager::Sid(sid) = who else { return Err("on Windows the service is managed by an account, named by its SID".to_owned()) };
        let command_line = wide(&windows_command_line(program, sid)?);
        let sddl = wide(&windows_service_sddl(sid)?);
        let (name, display) = (wide(NAME), wide(NAME));
        let manager = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
        // SAFETY: the manager handle is open with the right to add a
        // service; every string is NUL-terminated and outlives the call;
        // the nulls mean no load group, no tag, no dependencies, the
        // LocalSystem account and no password.
        let made = unsafe {
            CreateServiceW(
                manager.0,
                name.as_ptr(),
                display.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                command_line.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        };
        let service = if !made.is_null() {
            Handle(made)
        } else if last_error() == ERROR_SERVICE_EXISTS {
            // Set up before: stopped, then pointed at this program and
            // this account.
            let Some(service) = service(&manager, SERVICE_ALL_ACCESS)? else {
                return Err("Captun's service is being removed; try again in a moment".to_owned());
            };
            stop_and_wait(&service)?;
            // SAFETY: the service handle is open with every right; the
            // strings are NUL-terminated and outlive the call; the nulls
            // leave what they stand for as it is.
            let changed = unsafe {
                ChangeServiceConfigW(
                    service.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    command_line.as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    display.as_ptr(),
                )
            };
            if changed == 0 {
                return Err(failed("cannot update Captun's service"));
            }
            service
        } else {
            return Err(failed("cannot set up Captun's service"));
        };

        // What it is, for Windows' own list of services. Not worth failing over.
        let mut description = wide(DESCRIPTION);
        let info = SERVICE_DESCRIPTIONW { lpDescription: description.as_mut_ptr() };
        // SAFETY: the service handle is open with every right, and `info`
        // points at a NUL-terminated string that outlives the call.
        unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_DESCRIPTION, ptr::from_ref(&info).cast()) };

        // Started again when it stops without saying so (a crash): after
        // 5 s, then after 30 s, then left alone until the next day.
        let mut actions = [
            SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5_000 },
            SC_ACTION { Type: SC_ACTION_RESTART, Delay: 30_000 },
            SC_ACTION { Type: SC_ACTION_NONE, Delay: 0 },
        ];
        let recovery = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 24 * 3600,
            lpRebootMsg: ptr::null_mut(),
            lpCommand: ptr::null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        // SAFETY: as above; `recovery` points at `actions`, which outlives
        // the call.
        if unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS, ptr::from_ref(&recovery).cast()) } == 0 {
            tracing::warn!("{}", failed("cannot tell Windows to start Captun's service again when it fails"));
        }

        // The account that turned this on may start and stop it.
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated; on success `descriptor` is
        // allocated by the call and freed below.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION, &mut descriptor, ptr::null_mut()) } == 0 {
            return Err(failed("cannot say who may start Captun's service"));
        }
        // SAFETY: the service handle is open with the right to change who
        // may use it, and `descriptor` is the valid one made above.
        let allowed = unsafe { SetServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION, descriptor) };
        let why = if allowed == 0 { Some(failed("cannot let this account start Captun's service")) } else { None };
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW, freed once.
        unsafe { LocalFree(descriptor) };
        if let Some(why) = why {
            return Err(why);
        }

        before_start()?;
        start_and_wait(&service)
    }

    pub(super) fn remove() -> Result<(), String> {
        let manager = manager(SC_MANAGER_CONNECT)?;
        let Some(service) = service(&manager, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE)? else { return Ok(()) };
        // Taken out even when it will not stop (one that hangs must still
        // be removable): Windows then removes it once it has ended, at the
        // latest when the computer restarts.
        let stopped = stop_and_wait(&service);
        // SAFETY: the service handle is open with the right to remove it.
        if unsafe { DeleteService(service.0) } == 0 && last_error() != ERROR_SERVICE_MARKED_FOR_DELETE {
            return Err(failed("cannot remove Captun's service"));
        }
        stopped.map_err(|why| format!("it no longer starts with the computer, but is still running ({why}); restart the computer to end it"))
    }

    // ---- Running as the service ------------------------------------------

    /// What the service's body is given: how to say it is up, and how it
    /// learns it has to stop.
    pub struct ServiceRun {
        stop: tokio::sync::watch::Receiver<bool>,
    }

    impl std::fmt::Debug for ServiceRun {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("ServiceRun")
        }
    }

    impl ServiceRun {
        /// Tells Windows the service is up: whoever started it stops waiting.
        pub fn started(&self) {
            report(SERVICE_RUNNING, 0);
        }

        /// Returns once Windows asked the service to stop (someone stopped
        /// it, or the computer is shutting down).
        pub async fn stop_asked(&mut self) {
            // The sender lives as long as the process: an error cannot be.
            let _ = self.stop.wait_for(|asked| *asked).await;
        }
    }

    type Body = Box<dyn FnOnce(ServiceRun) -> u32 + Send>;

    /// The service's body, taken by the thread Windows starts for it.
    static BODY: Mutex<Option<Body>> = Mutex::new(None);
    /// Told when Windows asks the service to stop.
    static STOP: OnceLock<tokio::sync::watch::Sender<bool>> = OnceLock::new();
    /// What the service reports its state through (a `SERVICE_STATUS_HANDLE`).
    static STATUS: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    /// Counts the reports of a state that is still under way.
    static CHECKPOINT: AtomicU32 = AtomicU32::new(0);
    /// Set once the body has returned and "stopped" was reported: nothing
    /// is reported after that.
    static ENDED: Mutex<bool> = Mutex::new(false);
    /// A stop is under way, and is being reported again and again.
    static STOPPING: AtomicBool = AtomicBool::new(false);
    /// How often a stop still under way is reported again: well inside the
    /// wait hint ([`PATIENCE`]), so Windows sees a slow stop progressing
    /// rather than hung.
    const STOP_REPORT_EVERY: Duration = Duration::from_secs(5);

    fn ended() -> std::sync::MutexGuard<'static, bool> {
        ENDED.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Reports "stopping" every `every` until `ended` is set, with a new
    /// checkpoint each time (in [`report`]): until the body has done all it
    /// does on a stop (stopping the hotspot, putting the system's settings
    /// back, each tool within its own time limit).
    fn report_stopping_until_ended(ended: &Mutex<bool>, every: Duration, report: impl Fn()) {
        loop {
            std::thread::sleep(every);
            let ended = ended.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if *ended {
                return;
            }
            // While `ended` is held, so never after "stopped".
            report();
        }
    }

    /// Reports the service's state to Windows. `code` is its own exit code,
    /// for a stop that was a failure.
    fn report(state: u32, code: u32) {
        let handle = STATUS.load(Ordering::SeqCst);
        if handle.is_null() {
            return;
        }
        let pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            // Asked to stop only once it runs, as Windows wants of a
            // service that is still starting or already stopping.
            dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
            dwWin32ExitCode: if code == 0 { NO_ERROR } else { ERROR_SERVICE_SPECIFIC_ERROR },
            dwServiceSpecificExitCode: code,
            dwCheckPoint: if pending { CHECKPOINT.fetch_add(1, Ordering::SeqCst) + 1 } else { 0 },
            dwWaitHint: if pending { PATIENCE.as_millis() as u32 } else { 0 },
        };
        // SAFETY: `handle` came from RegisterServiceCtrlHandlerExW (it is
        // never closed), and `status` is a live local the call only reads.
        unsafe { SetServiceStatus(handle, &status) };
    }

    /// What Windows calls when it wants something of the service.
    unsafe extern "system" fn control(control: u32, _event: u32, _data: *mut c_void, _context: *mut c_void) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                // Held while reporting: never "stopping" after "stopped".
                let ended = ended();
                if *ended {
                    return NO_ERROR;
                }
                report(SERVICE_STOP_PENDING, 0);
                drop(ended);
                if !STOPPING.swap(true, Ordering::SeqCst) {
                    let spawned = std::thread::Builder::new().name("captun-stopping".into()).spawn(|| {
                        report_stopping_until_ended(&ENDED, STOP_REPORT_EVERY, || report(SERVICE_STOP_PENDING, 0));
                    });
                    if let Err(e) = spawned {
                        tracing::warn!("cannot keep telling Windows the service is stopping: {e}");
                    }
                }
                if let Some(stop) = STOP.get() {
                    let _ = stop.send(true);
                }
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    /// The service's main function, which Windows runs on a thread of its
    /// own once the dispatcher is connected.
    unsafe extern "system" fn service_main(_count: u32, _arguments: *mut PWSTR) {
        let name = wide(NAME);
        // SAFETY: `name` is NUL-terminated and `control` has the signature
        // Windows calls it with; no context is passed.
        let handle = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), ptr::null()) };
        if handle.is_null() {
            return;
        }
        STATUS.store(handle, Ordering::SeqCst);
        report(SERVICE_START_PENDING, 0);
        let (stop, asked) = tokio::sync::watch::channel(false);
        let _ = STOP.set(stop);
        let body = BODY.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
        // A panic must not cross into Windows' code; it counts as a failure.
        let code = match body {
            Some(body) => std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(ServiceRun { stop: asked }))).unwrap_or(1),
            None => 1,
        };
        let mut ended = ended();
        *ended = true;
        report(SERVICE_STOPPED, code);
    }

    /// Runs `body` as the Windows service: connects this program to the
    /// service manager, which starts `body` on a thread of its own, and
    /// returns once the service has stopped. `body` calls
    /// [`ServiceRun::started`] when it is up and returns its exit code (0
    /// for a stop that was asked for) when [`ServiceRun::stop_asked`] or its
    /// own work ends it.
    ///
    /// Fails at once when Windows did not start this program as a service
    /// (it was run from a console, say).
    pub fn run_as_service(body: impl FnOnce(ServiceRun) -> u32 + Send + 'static) -> io::Result<()> {
        *BODY.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(body));
        let mut name = wide(NAME);
        let table = [
            SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
            // The list ends with an empty entry.
            SERVICE_TABLE_ENTRYW { lpServiceName: ptr::null_mut(), lpServiceProc: None },
        ];
        // SAFETY: `table` is the two entries above, ended as Windows asks,
        // and `name` outlives the call, which returns when the service has
        // stopped.
        if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use windows_sys::Win32::Foundation::ERROR_FAILED_SERVICE_CONTROLLER_CONNECT;

        use super::*;

        #[test]
        fn who_may_start_the_service_is_a_list_windows_takes() {
            let sddl = wide(&windows_service_sddl("S-1-5-21-1-2-3-1001").unwrap());
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
            // SAFETY: as in `install`.
            let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION, &mut descriptor, ptr::null_mut()) };
            assert_ne!(ok, 0, "{}", io::Error::last_os_error());
            // SAFETY: allocated by the call above, freed once.
            unsafe { LocalFree(descriptor) };
        }

        /// As the app asks: no rights needed, and on a computer where it
        /// was never set up (or is, on the developer's own) an answer.
        #[test]
        fn anyone_may_ask_how_the_service_stands() {
            let standing = standing().unwrap();
            assert!(standing.installed || !standing.running, "{standing:?}");
        }

        /// Setting the service up starts by asking Windows for the right to
        /// add one, which only an administrator gets. Only the handle is
        /// opened here: a test never adds a service, whoever runs it.
        #[test]
        fn only_an_administrator_gets_to_add_a_service() {
            match manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE) {
                Ok(_elevated) => {}
                Err(why) => assert!(why.contains("administrator rights are needed"), "{why}"),
            }
        }

        /// A stop still under way is reported again and again, each time
        /// with a new checkpoint, and never once the body has ended.
        #[test]
        fn a_slow_stop_is_reported_until_the_body_ends() {
            use std::sync::{Arc, atomic::AtomicUsize};
            let ended = Arc::new(Mutex::new(false));
            let reports = Arc::new(AtomicUsize::new(0));
            let reporter = {
                let (ended, reports) = (Arc::clone(&ended), Arc::clone(&reports));
                std::thread::spawn(move || {
                    report_stopping_until_ended(&ended, Duration::from_millis(20), || {
                        reports.fetch_add(1, Ordering::SeqCst);
                    })
                })
            };
            std::thread::sleep(Duration::from_millis(300));
            let so_far = reports.load(Ordering::SeqCst);
            assert!(so_far >= 3, "{so_far} reports in 300 ms");
            // The body returns: "stopped" goes out with `ended` held.
            *ended.lock().unwrap() = true;
            let at_end = reports.load(Ordering::SeqCst);
            reporter.join().unwrap();
            assert!(reports.load(Ordering::SeqCst) <= at_end, "nothing after the end");
            assert!(STOP_REPORT_EVERY * 4 < PATIENCE, "well inside the wait hint Windows is given");
        }

        /// Run from a console (as a test is), the program is not a service:
        /// Windows says so at once, and nothing of the body runs.
        #[test]
        fn outside_windows_own_start_it_is_not_a_service() {
            let error = run_as_service(|_| panic!("never started")).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT as i32));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sid_is_numbers_between_dashes_and_nothing_else() {
        for good in ["S-1-5-21-1111111111-2222222222-3333333333-1001", "S-1-5-18", "S-1-5-32-544"] {
            assert!(is_sid(good), "{good}");
        }
        for bad in ["", "S-1-", "S-1-5-", "S-1-5--21", "S-2-5-21", "S-1-5-21-1001;;;WD)", "S-1-5-21-1001 --config x", "s-1-5-21-1", "S-1-5-21-12345678901"] {
            assert!(!is_sid(bad), "{bad}");
        }
    }

    #[test]
    fn windows_runs_the_program_as_a_service_for_the_account_that_turned_it_on() {
        let line = windows_command_line(Path::new(r"C:\Program Files\Captun\captun-daemon.exe"), "S-1-5-21-1-2-3-1001").unwrap();
        assert_eq!(line, r#""C:\Program Files\Captun\captun-daemon.exe" --service --allow-user S-1-5-21-1-2-3-1001"#);
        // Quoted even without a space: Windows never guesses where the program's name ends.
        let plain = windows_command_line(Path::new(r"C:\Captun\captun-daemon.exe"), "S-1-5-18").unwrap();
        assert!(plain.starts_with(r#""C:\Captun\captun-daemon.exe" "#), "{plain}");
        // Nothing but a SID gets into the command line Windows keeps.
        assert!(windows_command_line(Path::new(r"C:\x.exe"), "S-1-5-21-1 --settings-from-gui").is_err());
        assert!(windows_command_line(Path::new(r"C:\x.exe"), "").is_err());
    }

    #[test]
    fn the_account_that_turned_it_on_may_start_and_stop_it_and_no_more() {
        let sddl = windows_service_sddl("S-1-5-21-1-2-3-1001").unwrap();
        assert!(sddl.ends_with("(A;;CCLCSWRPWPLORC;;;S-1-5-21-1-2-3-1001)"), "{sddl}");
        let own = sddl.rsplit('(').next().unwrap();
        for right in ["RP", "WP"] {
            assert!(own.contains(right), "may start and stop: {own}");
        }
        for right in ["DC", "SD", "WD", "WO"] {
            assert!(!own.contains(right), "may not change or remove it: {own}");
        }
        // Signed-in users in general may only look.
        assert!(sddl.contains("(A;;CCLCSWLOCRRC;;;IU)"), "{sddl}");
        assert!(windows_service_sddl("S-1-5-21-1)(A;;GA;;;WD").is_err());
    }

    #[test]
    fn the_systemd_unit_runs_the_service_as_root_for_the_user_that_turned_it_on() {
        let unit = systemd_unit(Path::new("/usr/bin/captun-daemon"), 1000).unwrap();
        assert!(unit.contains("\nExecStart=/usr/bin/captun-daemon --config /etc/captun/captun.toml --owner-uid 1000\n"), "{unit}");
        assert!(unit.contains("\nRestart=on-failure\n") && unit.contains("\nWantedBy=multi-user.target\n"), "{unit}");
        assert!(unit.contains("\nConfigurationDirectoryMode=0700\n"), "its settings are root's alone: {unit}");
        assert!(unit.contains("\nLimitNOFILE=65536\n"), "room for many devices' connections: {unit}");
        assert!(!unit.contains("User="), "as root: {unit}");
        // A path systemd would read its own way is refused, not escaped.
        for odd in ["/opt/My Apps/captun-daemon", "/tmp/.mount_Captun%n/usr/bin/captun-daemon", "captun-daemon", "/usr/bin/captun-daemon;reboot", "/usr/bin/$HOME"] {
            assert!(systemd_unit(Path::new(odd), 1000).is_err(), "{odd}");
        }
        // Nor a program that will not be there when the computer starts.
        let appimage = systemd_unit(Path::new("/tmp/.mount_CaptunAbC123/usr/bin/captun-daemon"), 1000).unwrap_err();
        assert!(appimage.contains("AppImage"), "{appimage}");
    }

    #[test]
    fn arguments_are_quoted_the_way_windows_reads_them_back() {
        assert_eq!(quote_arg("plain"), "plain");
        assert_eq!(quote_arg(r"C:\A B\x.exe"), r#""C:\A B\x.exe""#);
        assert_eq!(quote_arg(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote_arg(r"ends with\ "), r#""ends with\ ""#);
    }
}
