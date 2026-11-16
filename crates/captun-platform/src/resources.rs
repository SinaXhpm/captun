//! What the system gives the service to work with: open files (each device
//! connection is one) and memory, so the engine can size its limits to the
//! computer it runs on.

/// Raises this process's limit on open files (the soft limit) to the most
/// the system allows it (the hard limit), as a server carrying thousands of
/// device connections needs: systemd and most shells start programs with
/// 1024. Returns the soft and hard limits now in force, or `None` where
/// there is no such limit (Windows) or it cannot be read.
pub fn raise_open_file_limit() -> Option<(u64, u64)> {
    #[cfg(unix)]
    return unix::raise_open_file_limit();
    #[cfg(not(unix))]
    None
}

/// The memory this service can use, in bytes: the computer's memory, or the
/// limit of its container (cgroup) when that is lower. `None` when it
/// cannot be told.
pub fn usable_memory_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    return linux_memory();
    #[cfg(windows)]
    return windows::total_memory();
    #[cfg(target_os = "macos")]
    return macos_memory();
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    None
}

/// `MemTotal` from `/proc/meminfo`, in bytes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn meminfo_total(text: &str) -> Option<u64> {
    let line = text.lines().find_map(|line| line.strip_prefix("MemTotal:"))?;
    let mut words = line.split_whitespace();
    let amount: u64 = words.next()?.parse().ok()?;
    match words.next() {
        Some("kB") | None => amount.checked_mul(1024),
        Some(_) => None,
    }
}

/// A cgroup memory limit as its file gives it (`memory.max` in cgroup v2,
/// `memory.limit_in_bytes` in v1): `None` for none ("max", or v1's
/// page-rounded "unlimited", a number near 2^63).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn cgroup_limit(text: &str) -> Option<u64> {
    let text = text.trim();
    if text == "max" {
        return None;
    }
    text.parse::<u64>().ok().filter(|limit| *limit < 1 << 60)
}

/// This process's cgroups as `/proc/self/cgroup` lists them: the v2 one
/// (`0::/path`) and the v1 one holding the memory controller.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Default, PartialEq, Eq)]
struct OwnCgroups {
    unified: Option<String>,
    memory: Option<String>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn own_cgroups(text: &str) -> OwnCgroups {
    let mut own = OwnCgroups::default();
    for line in text.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(_id), Some(controllers), Some(path)) = (parts.next(), parts.next(), parts.next()) else { continue };
        if controllers.is_empty() {
            own.unified = Some(path.to_owned());
        } else if controllers.split(',').any(|c| c == "memory") {
            own.memory = Some(path.to_owned());
        }
    }
    own
}

/// The folders from `root` down to `path` (a cgroup's path, `/a/b`), the
/// deepest first: a limit set on any of them applies.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn cgroup_folders(root: &str, path: &str) -> Vec<std::path::PathBuf> {
    let mut folders = vec![std::path::PathBuf::from(root)];
    for part in path.split('/').filter(|part| !part.is_empty() && *part != "." && *part != "..") {
        let deeper = folders[folders.len() - 1].join(part);
        folders.push(deeper);
    }
    folders.reverse();
    folders
}

/// The lowest of `memory` and every limit found in `files`, read by `read`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn lowest_limit(memory: Option<u64>, files: &[std::path::PathBuf], read: impl Fn(&std::path::Path) -> Option<String>) -> Option<u64> {
    files.iter().filter_map(|file| cgroup_limit(&read(file)?)).chain(memory).min()
}

#[cfg(target_os = "linux")]
fn linux_memory() -> Option<u64> {
    let read = |path: &std::path::Path| std::fs::read_to_string(path).ok();
    let memory = read(std::path::Path::new("/proc/meminfo")).and_then(|text| meminfo_total(&text));
    let own = own_cgroups(&read(std::path::Path::new("/proc/self/cgroup")).unwrap_or_default());
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    // v2: the process's own cgroup and those above it; in a container the
    // root of what it sees is its own.
    let unified = own.unified.as_deref().unwrap_or("/");
    files.extend(cgroup_folders("/sys/fs/cgroup", unified).into_iter().map(|folder| folder.join("memory.max")));
    // v1: the memory controller's folder.
    let memory_path = own.memory.as_deref().unwrap_or("/");
    files.extend(cgroup_folders("/sys/fs/cgroup/memory", memory_path).into_iter().map(|folder| folder.join("memory.limit_in_bytes")));
    lowest_limit(memory, &files, read)
}

#[cfg(target_os = "macos")]
fn macos_memory() -> Option<u64> {
    let out = crate::tools::output(std::process::Command::new("/usr/sbin/sysctl").args(["-n", "hw.memsize"])).ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    /// The computer's physical memory.
    pub(super) fn total_memory() -> Option<u64> {
        // SAFETY: MEMORYSTATUSEX is plain numbers, for which all-zero is a
        // valid value; the call fills it in once its size is set.
        let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        status.dwLength = u32::try_from(size_of::<MEMORYSTATUSEX>()).ok()?;
        // SAFETY: `status` is a live local with `dwLength` set as the call
        // requires; it only writes into it.
        if unsafe { GlobalMemoryStatusEx(&mut status) } == 0 {
            return None;
        }
        (status.ullTotalPhys > 0).then_some(status.ullTotalPhys)
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod unix {
    /// macOS refuses a soft limit above this (`OPEN_MAX`) whatever the hard
    /// limit says.
    #[cfg(target_os = "macos")]
    const MACOS_MOST: libc::rlim_t = 10_240;

    fn limits() -> Option<libc::rlimit> {
        let mut limits = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: `limits` is a live local the call only writes into.
        (unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) } == 0).then_some(limits)
    }

    fn set_soft(limits: libc::rlimit, soft: libc::rlim_t) -> bool {
        let wanted = libc::rlimit { rlim_cur: soft, rlim_max: limits.rlim_max };
        // SAFETY: `wanted` is a live local the call only reads.
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &wanted) == 0 }
    }

    // `rlim_t` is u64 on the systems Captun is built for, not on all.
    #[allow(clippy::useless_conversion)]
    pub(super) fn raise_open_file_limit() -> Option<(u64, u64)> {
        let found = limits()?;
        if found.rlim_cur < found.rlim_max {
            let raised = set_soft(found, found.rlim_max);
            // macOS: as high as it takes.
            #[cfg(target_os = "macos")]
            if !raised {
                let _ = set_soft(found, found.rlim_max.min(MACOS_MOST).max(found.rlim_cur));
            }
            #[cfg(not(target_os = "macos"))]
            let _ = raised;
        }
        let now = limits()?;
        Some((u64::from(now.rlim_cur), u64::from(now.rlim_max)))
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    #[test]
    fn the_computers_memory_is_read_from_meminfo() {
        let text = "MemTotal:       16303428 kB\nMemFree:         1234 kB\nMemAvailable:   8000000 kB\n";
        assert_eq!(meminfo_total(text), Some(16_303_428 * 1024));
        assert_eq!(meminfo_total("MemFree: 1 kB\n"), None);
        assert_eq!(meminfo_total("MemTotal: lots kB\n"), None);
        assert_eq!(meminfo_total("MemTotal: 5 MB\n"), None, "an unknown unit is not guessed");
    }

    #[test]
    fn a_cgroup_without_a_limit_says_so_in_its_own_way() {
        assert_eq!(cgroup_limit("max\n"), None);
        assert_eq!(cgroup_limit("536870912\n"), Some(512 << 20));
        // cgroup v1's "unlimited": the largest page-rounded number.
        assert_eq!(cgroup_limit("9223372036854771712"), None);
        assert_eq!(cgroup_limit(""), None);
    }

    #[test]
    fn the_own_cgroups_are_found_in_proc_self_cgroup() {
        let v2 = "0::/system.slice/captun.service\n";
        assert_eq!(own_cgroups(v2), OwnCgroups { unified: Some("/system.slice/captun.service".into()), memory: None });
        let v1 = "12:pids:/docker/abc\n4:memory:/docker/abc\n1:name=systemd:/docker/abc\n";
        assert_eq!(own_cgroups(v1).memory.as_deref(), Some("/docker/abc"));
        assert_eq!(own_cgroups(v1).unified, None);
        let both = "5:cpu,memory:/x\n0::/y\n";
        assert_eq!(own_cgroups(both), OwnCgroups { unified: Some("/y".into()), memory: Some("/x".into()) });
    }

    #[test]
    fn the_lowest_of_memory_and_every_cgroup_limit_counts() {
        let folders = cgroup_folders("/sys/fs/cgroup", "/system.slice/captun.service");
        assert_eq!(
            folders,
            [
                PathBuf::from("/sys/fs/cgroup/system.slice/captun.service"),
                PathBuf::from("/sys/fs/cgroup/system.slice"),
                PathBuf::from("/sys/fs/cgroup"),
            ]
        );
        assert_eq!(cgroup_folders("/sys/fs/cgroup", "/"), [PathBuf::from("/sys/fs/cgroup")]);
        assert_eq!(cgroup_folders("/r", "/../x"), [PathBuf::from("/r/x"), PathBuf::from("/r")], "never above the root");

        let files: Vec<PathBuf> = folders.iter().map(|folder| folder.join("memory.max")).collect();
        let limits = |slice: &'static str| {
            move |path: &Path| -> Option<String> {
                if path.ends_with("system.slice/memory.max") { Some(slice.to_owned()) } else { Some("max".to_owned()) }
            }
        };
        let gib = 1u64 << 30;
        assert_eq!(lowest_limit(Some(16 * gib), &files, limits("2147483648")), Some(2 * gib), "the slice's limit");
        assert_eq!(lowest_limit(Some(16 * gib), &files, limits("max")), Some(16 * gib), "no limit: the computer's");
        assert_eq!(lowest_limit(Some(gib), &files, limits("2147483648")), Some(gib), "a limit above the memory");
        assert_eq!(lowest_limit(None, &files, |_| None), None);
    }

    #[test]
    fn this_computers_memory_is_known() {
        let memory = usable_memory_bytes();
        if cfg!(any(windows, target_os = "linux")) {
            assert!(memory.is_some_and(|bytes| bytes >= 64 << 20), "{memory:?}");
        }
    }

    #[test]
    fn the_open_file_limit_is_raised_to_what_the_system_allows() {
        let raised = raise_open_file_limit();
        if cfg!(unix) {
            let (soft, hard) = raised.unwrap();
            assert!(soft <= hard);
            assert!(soft >= 1024.min(hard), "{soft}/{hard}");
            // Asking again changes nothing.
            assert_eq!(raise_open_file_limit(), Some((soft, hard)));
        } else {
            assert_eq!(raised, None);
        }
    }
}
