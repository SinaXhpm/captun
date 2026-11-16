//! Linux settings under /proc/sys that sharing a network needs while it
//! runs: forwarding on, and room in the neighbor table (where the system
//! keeps each device's hardware address) for every device. Written directly,
//! not through the `sysctl` program, which a container may not have.
//!
//! Several of Captun's networks may need the same setting at once (cable
//! sharing and the hostapd hotspot), so each is shared: raised while any of
//! them runs, and put back as it was found when the last one stops.

use std::{
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
};

use tracing::{info, warn};

/// IPv4 forwarding: the devices' packets pass through this computer.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
/// Where the IPv4 neighbor table's limits are.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const NEIGH_DEFAULT: &str = "/proc/sys/net/ipv4/neigh/default";
/// The neighbor table's three limits: below the first nothing is ever
/// removed, past the second stale entries go within seconds, past the third
/// none are added. Linux sets 128, 512 and 1024.
const NEIGH_LIMITS: [&str; 3] = ["gc_thresh1", "gc_thresh2", "gc_thresh3"];
/// The most devices one network makes room for: a /16's worth, more than
/// any network Captun hands addresses out on.
const MOST_DEVICES: u64 = 65_534;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) static FORWARDING: LazyLock<Forwarding> = LazyLock::new(|| Forwarding::at(IP_FORWARD));
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) static NEIGHBOR_ROOM: LazyLock<NeighborRoom> = LazyLock::new(|| NeighborRoom::at(NEIGH_DEFAULT));

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The devices a network of `prefix_len` can hold, for [`NeighborRoom`].
pub(crate) fn devices_in(prefix_len: u8) -> u64 {
    let host_bits = 32u32.saturating_sub(u32::from(prefix_len));
    // Less the network's own address and its broadcast.
    1u64.checked_shl(host_bits).unwrap_or(0).saturating_sub(2).min(MOST_DEVICES)
}

/// IPv4 forwarding, turned on while a [`ForwardingHold`] lives.
pub(crate) struct Forwarding {
    path: PathBuf,
    state: Mutex<ForwardingState>,
}

#[derive(Default)]
struct ForwardingState {
    holders: usize,
    /// What was there before Captun turned it on, to put back.
    found: Option<String>,
}

/// Keeps forwarding on; the last one dropped puts back what was found.
pub(crate) struct ForwardingHold {
    forwarding: &'static Forwarding,
}

impl std::fmt::Debug for ForwardingHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardingHold").finish_non_exhaustive()
    }
}

impl Forwarding {
    pub(crate) fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), state: Mutex::new(ForwardingState::default()) }
    }

    /// Turns forwarding on, when it is off, for as long as the hold lives.
    /// Already on, nothing is written: a read-only /proc/sys (a container's)
    /// is then no obstacle. Off and impossible to turn on, it fails.
    pub(crate) fn hold(&'static self) -> Result<ForwardingHold, String> {
        let mut state = lock(&self.state);
        if state.holders == 0 {
            let found = std::fs::read_to_string(&self.path).ok().map(|text| text.trim().to_owned());
            if found.as_deref() != Some("1") {
                if let Err(e) = std::fs::write(&self.path, "1") {
                    return Err(match found.as_deref() {
                        Some(_) => format!(
                            "IPv4 forwarding is off on this system and Captun cannot turn it on ({e}). Turn it on for the system \
                             (net.ipv4.ip_forward = 1 in /etc/sysctl.d), or give Captun's container a writable /proc/sys"
                        ),
                        None => format!("cannot read or turn on IPv4 forwarding at {} ({e})", self.path.display()),
                    });
                }
                info!("turned IPv4 forwarding on for sharing; it goes back off when sharing stops");
                // Unreadable before, so nothing is known to put back.
                state.found = found;
            }
        }
        state.holders += 1;
        Ok(ForwardingHold { forwarding: self })
    }

    fn release(&self) {
        let mut state = lock(&self.state);
        state.holders = state.holders.saturating_sub(1);
        if state.holders > 0 {
            return;
        }
        if let Some(found) = state.found.take() {
            match std::fs::write(&self.path, &found) {
                Ok(()) => info!("put IPv4 forwarding back as it was ({found})"),
                Err(e) => warn!("cannot put IPv4 forwarding back as it was ({found}): {e}"),
            }
        }
    }
}

impl Drop for ForwardingHold {
    fn drop(&mut self) {
        self.forwarding.release();
    }
}

/// The neighbor table's limits for `devices` more neighbors than the system
/// had, given the limits `found`: unchanged while they fit under the first
/// (below which nothing is ever removed), else each raised by that many, so
/// the room the system had for its other networks stays. Never lower than
/// found.
pub(crate) fn neighbor_limits(found: [u64; 3], devices: u64) -> [u64; 3] {
    if devices <= found[0] { found } else { found.map(|limit| limit.saturating_add(devices)) }
}

/// Room in the neighbor table for the devices of every network that holds
/// some. On a big network, an idle device's entry would otherwise be
/// removed, and its first lookups and connections after it wakes refused.
pub(crate) struct NeighborRoom {
    dir: PathBuf,
    state: Mutex<RoomState>,
}

#[derive(Default)]
struct RoomState {
    /// Devices room is held for, every network together.
    devices: u64,
    /// The limits as found before the first hold, while any is held; `None`
    /// when they cannot be read.
    found: Option<[u64; 3]>,
    /// The limits as they are now, as far as Captun wrote them.
    now: [u64; 3],
}

/// Keeps room for a network's devices; dropping it gives the room back.
pub(crate) struct RoomHold {
    room: &'static NeighborRoom,
    devices: u64,
}

impl std::fmt::Debug for RoomHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomHold").field("devices", &self.devices).finish()
    }
}

impl NeighborRoom {
    pub(crate) fn at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into(), state: Mutex::new(RoomState::default()) }
    }

    fn path(&self, limit: &str) -> PathBuf {
        self.dir.join(limit)
    }

    fn read(&self) -> Option<[u64; 3]> {
        let read = |limit: &str| std::fs::read_to_string(self.path(limit)).ok()?.trim().parse::<u64>().ok();
        Some([read(NEIGH_LIMITS[0])?, read(NEIGH_LIMITS[1])?, read(NEIGH_LIMITS[2])?])
    }

    /// Makes room for `devices` more, as long as the hold lives. Best
    /// effort: where /proc/sys cannot be written, a line in the log says so.
    pub(crate) fn hold(&'static self, devices: u64) -> RoomHold {
        let devices = devices.min(MOST_DEVICES);
        let mut state = lock(&self.state);
        if state.devices == 0 {
            state.found = self.read();
            state.now = state.found.unwrap_or_default();
        }
        state.devices = state.devices.saturating_add(devices);
        self.apply(&mut state);
        RoomHold { room: self, devices }
    }

    fn release(&self, devices: u64) {
        let mut state = lock(&self.state);
        state.devices = state.devices.saturating_sub(devices);
        self.apply(&mut state);
        if state.devices == 0 {
            state.found = None;
        }
    }

    /// Writes the limits the devices held for need, where they differ from
    /// what is there.
    fn apply(&self, state: &mut RoomState) {
        let Some(found) = state.found else { return };
        let wanted = neighbor_limits(found, state.devices);
        if wanted == state.now {
            return;
        }
        // Raised highest first and lowered lowest first, so the three never
        // cross on the way.
        let order = if wanted[2] >= state.now[2] { [2, 1, 0] } else { [0, 1, 2] };
        let before = state.now;
        for at in order {
            if wanted[at] == state.now[at] {
                continue;
            }
            if let Err(e) = write_number(&self.path(NEIGH_LIMITS[at]), wanted[at]) {
                info!(
                    "cannot change the limits of the neighbor table, where the system keeps each device's hardware address ({e}): \
                     on a network this big, a device idle for a while may take a moment to be reached again"
                );
                // Nothing more is tried until every network has stopped.
                state.found = (state.now != found).then_some(found);
                return;
            }
            state.now[at] = wanted[at];
        }
        info!(
            devices = state.devices,
            "neighbor table limits (gc_thresh1/2/3) {}/{}/{} -> {}/{}/{}",
            before[0],
            before[1],
            before[2],
            wanted[0],
            wanted[1],
            wanted[2]
        );
    }
}

impl Drop for RoomHold {
    fn drop(&mut self) {
        self.room.release(self.devices);
    }
}

fn write_number(path: &Path, value: u64) -> std::io::Result<()> {
    std::fs::write(path, value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder in the temporary folder, removed when dropped.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("captun-proc-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    fn forwarding(path: &Path) -> &'static Forwarding {
        Box::leak(Box::new(Forwarding::at(path)))
    }

    #[test]
    fn forwarding_that_was_off_is_turned_on_and_back_off_after_the_last_network() {
        let folder = Folder::new("forward-off");
        let path = folder.0.join("ip_forward");
        std::fs::write(&path, "0\n").unwrap();
        let forwarding = forwarding(&path);
        let cable = forwarding.hold().unwrap();
        assert_eq!(read(&path), "1");
        let hotspot = forwarding.hold().unwrap();
        drop(cable);
        assert_eq!(read(&path), "1", "the hotspot still shares");
        drop(hotspot);
        assert_eq!(read(&path), "0", "as it was found");
    }

    /// Read-only, as a container's /proc/sys is (except for root, whom
    /// that does not stop: then the test has nothing to show).
    fn read_only(path: &Path) -> bool {
        let mut permissions = std::fs::metadata(path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(path, permissions).unwrap();
        std::fs::OpenOptions::new().write(true).open(path).is_err()
    }

    fn writable(path: &Path) {
        let mut permissions = std::fs::metadata(path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(path, permissions).unwrap();
    }

    #[test]
    fn forwarding_already_on_is_never_written() {
        let folder = Folder::new("forward-on");
        let path = folder.0.join("ip_forward");
        std::fs::write(&path, "1\n").unwrap();
        read_only(&path);
        let hold = forwarding(&path).hold();
        writable(&path);
        drop(hold.unwrap());
        assert_eq!(read(&path), "1\n", "untouched");
    }

    #[test]
    fn forwarding_that_is_off_and_cannot_be_turned_on_fails_plainly() {
        let folder = Folder::new("forward-stuck");
        // Not there at all.
        let missing = folder.0.join("no-such-dir").join("ip_forward");
        let error = forwarding(&missing).hold().unwrap_err();
        assert!(error.contains("cannot read or turn on IPv4 forwarding"), "{error}");
        // Off, and readable but not writable.
        let path = folder.0.join("ip_forward");
        std::fs::write(&path, "0").unwrap();
        let stuck = read_only(&path);
        let result = forwarding(&path).hold().map(drop);
        writable(&path);
        if stuck {
            let error = result.unwrap_err();
            assert!(error.contains("IPv4 forwarding is off on this system") && error.contains("writable /proc/sys"), "{error}");
        }
    }

    #[test]
    fn a_network_that_fits_under_the_first_limit_changes_nothing() {
        assert_eq!(neighbor_limits([128, 512, 1024], 126), [128, 512, 1024]);
        assert_eq!(neighbor_limits([128, 512, 1024], 254), [382, 766, 1278]);
        assert_eq!(neighbor_limits([128, 512, 1024], 0), [128, 512, 1024]);
        assert_eq!(neighbor_limits([u64::MAX, u64::MAX, u64::MAX], 1), [u64::MAX; 3]);
        assert_eq!(devices_in(24), 254);
        assert_eq!(devices_in(30), 2);
        assert_eq!(devices_in(32), 0);
        assert_eq!(devices_in(8), MOST_DEVICES, "never more than a /16's worth");
    }

    fn limits(dir: &Path) -> [u64; 3] {
        NEIGH_LIMITS.map(|name| read(&dir.join(name)).trim().parse().unwrap())
    }

    #[test]
    fn the_neighbor_table_grows_with_every_network_and_goes_back_as_found() {
        let folder = Folder::new("neigh");
        for (name, value) in NEIGH_LIMITS.iter().zip(["128", "512", "1024"]) {
            std::fs::write(folder.0.join(name), format!("{value}\n")).unwrap();
        }
        let room: &'static NeighborRoom = Box::leak(Box::new(NeighborRoom::at(&folder.0)));
        let small = room.hold(100);
        assert_eq!(limits(&folder.0), [128, 512, 1024], "fits as it is");
        let cable = room.hold(254);
        assert_eq!(limits(&folder.0), [482, 866, 1378], "room for both networks' devices");
        drop(small);
        assert_eq!(limits(&folder.0), [382, 766, 1278]);
        drop(cable);
        assert_eq!(limits(&folder.0), [128, 512, 1024], "as found");
    }

    #[test]
    fn a_neighbor_table_that_cannot_be_changed_is_left_alone() {
        let folder = Folder::new("neigh-missing");
        // Nothing to read: nothing is written either.
        let room: &'static NeighborRoom = Box::leak(Box::new(NeighborRoom::at(folder.0.join("absent"))));
        let hold = room.hold(1000);
        drop(hold);
        assert!(!folder.0.join("absent").exists());
    }
}
