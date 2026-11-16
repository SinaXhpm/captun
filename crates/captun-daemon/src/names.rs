//! Names each device looked up, by the addresses it was given, so that a rule
//! about a name also catches that device's connections that never say which
//! name they are for: QUIC, calls, and apps' own protocols. Each device has
//! names of its own: what one device's lookups return never changes how
//! another's connections are decided, so a guest cannot steer other devices'
//! traffic with lookups of its choosing, nor push out what they learned.
//!
//! Names expire: one neither looked up again nor used by a connection for 15
//! to 30 minutes is forgotten, and a device gone quiet takes no memory, so
//! hundreds of busy devices fit. Past what all devices may take together,
//! the older names of the devices active least recently go first.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use captun_core::MacAddr;

/// Addresses remembered per device and generation. Two generations are kept,
/// so an address stays known for at least this many newer ones of the same
/// device.
const PER_DEVICE: usize = 2048;
/// A device's generations also turn over this often, so a name neither
/// looked up again nor used by a connection is forgotten 15 to 30 minutes
/// after that, and one in use stays known.
const GENERATION: Duration = Duration::from_secs(15 * 60);
/// Devices whose names are kept. A new one past this pushes out the one
/// active least recently. Devices gone quiet are dropped long before.
const MAX_DEVICES: usize = 4096;
/// Addresses taken from one answer. One answer can carry thousands; more
/// would only push out the device's own other names.
const PER_ANSWER: usize = 32;
/// The longest name kept: the longest a website's name can be written. A
/// longer one (written with escapes) is no name a rule is about.
const MAX_NAME: usize = 253;
/// What one remembered address is counted as besides its name: its place in
/// a map, with the room maps keep spare, and the name's own header.
const ENTRY_BYTES: usize = 96;
/// What all devices' names may take together. One device's own share is far
/// below it (2 × 2048 addresses at most 349 bytes each, about 1.4 MiB), and a
/// busy phone learns a few hundred addresses in half an hour (about 50 KiB),
/// so a thousand busy devices fit. Past it, the older names of the devices
/// active least recently go first, then those devices.
///
/// The most the service holds for names is this, plus a few hundred bytes of
/// bookkeeping for each of [`MAX_DEVICES`] (about 1 MiB): some 65 MiB.
const MAX_BYTES: usize = 64 * 1024 * 1024;
/// Once past [`MAX_BYTES`], names are dropped until they take this much, so
/// it is not done again at the very next answer.
const SHED_TO: usize = MAX_BYTES / 8 * 7;
/// How often names that expired are dropped, so devices gone quiet free
/// their memory too.
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// What one address was looked up by, and when.
#[derive(Debug)]
struct Learned {
    name: Arc<str>,
    /// [`LearnedNames::clock`] when it was learned.
    at: u64,
}

/// One device's names, in two generations.
///
/// A generation turns over when it is full or [`GENERATION`] old, so the
/// current one's names were all learned (or used) less than that after it
/// began. Its names count until two [`GENERATION`]s after it began; the
/// previous one's until one [`GENERATION`] after its last name was learned
/// or used. So each name counts for at least one [`GENERATION`] after it was
/// last learned or used, and none for more than two.
#[derive(Debug)]
struct DeviceNames {
    current: HashMap<IpAddr, Learned>,
    previous: HashMap<IpAddr, Learned>,
    /// What each generation is counted as (see [`ENTRY_BYTES`]).
    current_bytes: usize,
    previous_bytes: usize,
    /// When the current generation began.
    current_since: Instant,
    /// When a name of each generation was last learned or used.
    current_last: Instant,
    previous_last: Instant,
    /// [`LearnedNames::clock`] when it last learned or used a name.
    last: u64,
}

impl DeviceNames {
    fn new(now: Instant) -> Self {
        Self {
            current: HashMap::new(),
            previous: HashMap::new(),
            current_bytes: 0,
            previous_bytes: 0,
            current_since: now,
            current_last: now,
            previous_last: now,
            last: 0,
        }
    }

    fn current_counts(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.current_since) < 2 * GENERATION
    }

    fn previous_counts(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.previous_last) < GENERATION
    }

    fn get(&self, ip: &IpAddr, now: Instant) -> Option<&Learned> {
        let current = self.current.get(ip).filter(|_| self.current_counts(now));
        current.or_else(|| self.previous.get(ip).filter(|_| self.previous_counts(now)))
    }

    fn bytes(&self) -> usize {
        self.current_bytes + self.previous_bytes
    }

    /// Starts a new generation when the current one is due, by age or
    /// (`adding`) by count. Returns the bytes freed.
    fn turn_over_if_due(&mut self, now: Instant, adding: bool) -> usize {
        let old = now.saturating_duration_since(self.current_since) >= GENERATION;
        let full = adding && self.current.len() >= PER_DEVICE;
        if !(old || full) {
            return 0;
        }
        let freed = self.previous_bytes;
        self.previous = std::mem::take(&mut self.current);
        self.previous_bytes = std::mem::take(&mut self.current_bytes);
        self.previous_last = self.current_last;
        self.current_since = now;
        freed
    }

    /// Drops the generations whose names no longer count. Returns the bytes
    /// freed.
    fn expire(&mut self, now: Instant) -> usize {
        let mut freed = 0;
        if !self.previous_counts(now) && !self.previous.is_empty() {
            self.previous = HashMap::new();
            freed += std::mem::take(&mut self.previous_bytes);
        }
        if !self.current_counts(now) && !self.current.is_empty() {
            self.current = HashMap::new();
            freed += std::mem::take(&mut self.current_bytes);
        }
        freed
    }

    fn is_empty(&self) -> bool {
        self.current.is_empty() && self.previous.is_empty()
    }

    /// Takes `ip`'s entry out of the previous generation, unless the current
    /// one has it.
    fn take_previous(&mut self, ip: &IpAddr) -> Option<Learned> {
        if self.current.contains_key(ip) {
            return None;
        }
        let learned = self.previous.remove(ip)?;
        self.previous_bytes = self.previous_bytes.saturating_sub(cost(&learned.name));
        Some(learned)
    }
}

#[derive(Debug)]
pub(crate) struct LearnedNames {
    devices: HashMap<MacAddr, DeviceNames>,
    /// Counts the answers learned from and the names used, to tell which
    /// came last.
    clock: u64,
    /// What all devices' names are counted as.
    bytes: usize,
    /// When names that expired were last dropped.
    swept: Instant,
}

impl Default for LearnedNames {
    fn default() -> Self {
        Self { devices: HashMap::new(), clock: 0, bytes: 0, swept: Instant::now() }
    }
}

/// What one address learned by `name` is counted as.
fn cost(name: &str) -> usize {
    ENTRY_BYTES + name.len()
}

impl LearnedNames {
    /// Remembers that `device` was given `addrs` when it looked up `name`.
    pub(crate) fn learn(&mut self, device: MacAddr, name: &Arc<str>, addrs: &[IpAddr]) {
        self.learn_at(device, name, addrs, Instant::now());
    }

    fn learn_at(&mut self, device: MacAddr, name: &Arc<str>, addrs: &[IpAddr], now: Instant) {
        if name.len() > MAX_NAME {
            return;
        }
        // 0.0.0.0 answers a blocked name; loopback answers local ones.
        let mut addrs = addrs
            .iter()
            .map(IpAddr::to_canonical)
            .filter(|a| !a.is_unspecified() && !a.is_loopback())
            .take(PER_ANSWER)
            .peekable();
        if addrs.peek().is_none() {
            return;
        }
        self.sweep(now);
        if !self.devices.contains_key(&device) && self.devices.len() >= MAX_DEVICES {
            self.forget_least_recent(device);
        }
        self.clock += 1;
        let (at, added) = (self.clock, cost(name));
        let names = self.devices.entry(device).or_insert_with(|| DeviceNames::new(now));
        names.last = at;
        self.bytes = self.bytes.saturating_sub(names.turn_over_if_due(now, false));
        names.current_last = now;
        for addr in addrs {
            // The same name again only says it is still in use.
            if let Some(known) = names.current.get_mut(&addr)
                && known.name == *name
            {
                known.at = at;
                continue;
            }
            self.bytes = self.bytes.saturating_sub(names.turn_over_if_due(now, true));
            if let Some(replaced) = names.current.insert(addr, Learned { name: name.clone(), at }) {
                let freed = cost(&replaced.name);
                names.current_bytes = names.current_bytes.saturating_sub(freed);
                self.bytes = self.bytes.saturating_sub(freed);
            }
            names.current_bytes += added;
            self.bytes += added;
        }
        if self.bytes > MAX_BYTES {
            self.shed(device);
        }
    }

    /// The name `device` last looked `ip` up by, if it did lately. Asking
    /// counts as using the name: a connection to the address keeps it known.
    pub(crate) fn name_for(&mut self, device: MacAddr, ip: IpAddr) -> Option<Arc<str>> {
        self.name_for_at(device, ip, Instant::now())
    }

    fn name_for_at(&mut self, device: MacAddr, ip: IpAddr, now: Instant) -> Option<Arc<str>> {
        let ip = ip.to_canonical();
        let names = self.devices.get_mut(&device)?;
        let name = names.get(&ip, now)?.name.clone();
        self.clock += 1;
        names.last = self.clock;
        // A name in use is kept in the current generation, where it counts
        // for a while yet: taken out of the older one before a turnover could
        // drop it, or after one moved it there with the rest.
        let mut older = names.take_previous(&ip);
        self.bytes = self.bytes.saturating_sub(names.turn_over_if_due(now, older.is_some()));
        if older.is_none() {
            older = names.take_previous(&ip);
        }
        names.current_last = now;
        if let Some(learned) = older {
            names.current_bytes += cost(&learned.name);
            names.current.insert(ip, learned);
        }
        Some(name)
    }

    /// The name a device last looked `ip` up by, whichever device that was.
    /// Only for the rules tester's "any device": a connection goes by its own
    /// device's names alone.
    pub(crate) fn any_name_for(&self, ip: IpAddr) -> Option<Arc<str>> {
        let (ip, now) = (ip.to_canonical(), Instant::now());
        self.devices
            .values()
            .filter_map(|names| names.get(&ip, now))
            .max_by_key(|learned| learned.at)
            .map(|learned| learned.name.clone())
    }

    /// Forgets every name `device` looked up.
    pub(crate) fn forget(&mut self, device: MacAddr) {
        if let Some(names) = self.devices.remove(&device) {
            self.bytes = self.bytes.saturating_sub(names.bytes());
        }
    }

    /// Drops the names that no longer count, and the devices left with none,
    /// once every [`SWEEP_EVERY`].
    fn sweep(&mut self, now: Instant) {
        if now.saturating_duration_since(self.swept) < SWEEP_EVERY {
            return;
        }
        self.swept = now;
        let mut freed = 0;
        self.devices.retain(|_, names| {
            freed += names.expire(now);
            !names.is_empty()
        });
        self.bytes = self.bytes.saturating_sub(freed);
    }

    /// Brings what all names take down to [`SHED_TO`]: first the older
    /// generation of the devices active least recently, then those devices,
    /// never `keep`'s.
    fn shed(&mut self, keep: MacAddr) {
        let mut stalest: Vec<(u64, MacAddr)> =
            self.devices.iter().filter(|(mac, _)| **mac != keep).map(|(mac, names)| (names.last, *mac)).collect();
        stalest.sort_unstable();
        for (_, mac) in &stalest {
            if self.bytes <= SHED_TO {
                return;
            }
            if let Some(names) = self.devices.get_mut(mac) {
                names.previous = HashMap::new();
                self.bytes = self.bytes.saturating_sub(std::mem::take(&mut names.previous_bytes));
            }
        }
        for (_, mac) in &stalest {
            if self.bytes <= SHED_TO {
                return;
            }
            self.forget(*mac);
        }
    }

    /// Forgets the device active least recently, other than `keep`.
    fn forget_least_recent(&mut self, keep: MacAddr) {
        let oldest = self.devices.iter().filter(|(mac, _)| **mac != keep).min_by_key(|(_, names)| names.last).map(|(mac, _)| *mac);
        if let Some(mac) = oldest {
            self.forget(mac);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    const fn device(n: u16) -> MacAddr {
        let [high, low] = n.to_be_bytes();
        MacAddr::new([0x02, 0, 0, 0, high, low])
    }

    fn name(text: &str) -> Arc<str> {
        Arc::from(text)
    }

    /// `count` addresses from `base` on, one answer each, all by `text`.
    fn fill(names: &mut LearnedNames, mac: MacAddr, text: &str, base: u32, count: usize) {
        let text = name(text);
        for n in 0..count as u32 {
            names.learn(mac, &text, &[IpAddr::from(Ipv4Addr::from(base + n))]);
        }
    }

    /// What every device's names are counted as, added up afresh.
    fn counted(names: &LearnedNames) -> usize {
        names
            .devices
            .values()
            .flat_map(|device| device.current.values().chain(device.previous.values()))
            .map(|learned| cost(&learned.name))
            .sum()
    }

    #[test]
    fn the_latest_name_for_an_address_is_kept_for_a_while() {
        let mut names = LearnedNames::default();
        let me = device(1);
        names.learn(me, &name("g.whatsapp.net"), &[ip("157.240.1.53"), ip("2a03:2880::1"), ip("0.0.0.0"), ip("::1")]);
        assert_eq!(names.name_for(me, ip("157.240.1.53")).as_deref(), Some("g.whatsapp.net"));
        assert_eq!(names.name_for(me, ip("::ffff:157.240.1.53")).as_deref(), Some("g.whatsapp.net"));
        assert_eq!(names.name_for(me, ip("0.0.0.0")), None);
        assert_eq!(names.name_for(me, ip("::1")), None);

        names.learn(me, &name("other.example"), &[ip("157.240.1.53")]);
        assert_eq!(names.name_for(me, ip("157.240.1.53")).as_deref(), Some("other.example"));

        // Older addresses outlive one generation, then go (looked at here
        // without it counting as a use, which would keep it).
        fill(&mut names, me, "filler.example", 0x0B00_0000, PER_DEVICE);
        let older = names.devices[&me].get(&ip("2a03:2880::1"), Instant::now()).map(|learned| learned.name.clone());
        assert_eq!(older.as_deref(), Some("g.whatsapp.net"));
        fill(&mut names, me, "filler.example", 0x0C00_0000, PER_DEVICE);
        assert_eq!(names.name_for(me, ip("2a03:2880::1")), None);
        assert_eq!(names.bytes, counted(&names));
    }

    #[test]
    fn one_devices_lookups_never_change_anothers() {
        let mut names = LearnedNames::default();
        let (victim, guest) = (device(1), device(2));
        names.learn(victim, &name("g.whatsapp.net"), &[ip("157.240.1.53")]);

        // The guest's answer names the same address otherwise: only its own
        // connections go by that.
        names.learn(guest, &name("sites.ir"), &[ip("157.240.1.53")]);
        assert_eq!(names.name_for(victim, ip("157.240.1.53")).as_deref(), Some("g.whatsapp.net"));
        assert_eq!(names.name_for(guest, ip("157.240.1.53")).as_deref(), Some("sites.ir"));
        assert_eq!(names.name_for(device(3), ip("157.240.1.53")), None, "a device that looked nothing up");

        // However many addresses the guest is given, it pushes out only its own.
        fill(&mut names, guest, "flood.example", 0x0B00_0000, 3 * PER_DEVICE);
        assert_eq!(names.name_for(victim, ip("157.240.1.53")).as_deref(), Some("g.whatsapp.net"));
        assert_eq!(names.name_for(guest, ip("157.240.1.53")), None);
        let held = &names.devices[&guest];
        assert!(held.current.len() + held.previous.len() <= 2 * PER_DEVICE);
        assert_eq!(names.bytes, counted(&names));
    }

    #[test]
    fn one_answer_gives_at_most_32_addresses() {
        let mut names = LearnedNames::default();
        let many: Vec<IpAddr> = (1..=100u8).map(|n| IpAddr::from(Ipv4Addr::new(10, 0, 0, n))).collect();
        names.learn(device(1), &name("many.example"), &many);
        let known = many.iter().filter(|addr| names.name_for(device(1), **addr).is_some()).count();
        assert_eq!(known, PER_ANSWER);
        assert!(names.name_for(device(1), many[0]).is_some(), "the first ones");
    }

    #[test]
    fn a_name_too_long_to_be_a_websites_is_not_kept() {
        let mut names = LearnedNames::default();
        let long = format!("{}.example", "a".repeat(MAX_NAME));
        names.learn(device(1), &name(&long), &[ip("192.0.2.1")]);
        assert_eq!(names.name_for(device(1), ip("192.0.2.1")), None);
        assert!(names.devices.is_empty(), "nothing kept for it");
        // Nor does an answer with no address worth keeping make room for one.
        names.learn(device(1), &name("blocked.example"), &[ip("0.0.0.0")]);
        assert!(names.devices.is_empty());
    }

    #[test]
    fn the_device_that_learned_least_recently_is_forgotten_first() {
        let mut names = LearnedNames::default();
        let addr = ip("192.0.2.1");
        for n in 0..MAX_DEVICES as u16 {
            names.learn(device(n), &name("seen.example"), &[addr]);
        }
        // The first device learns again; the second is now the one that
        // learned least recently.
        names.learn(device(0), &name("again.example"), &[ip("192.0.2.2")]);
        names.learn(device(9999), &name("new.example"), &[addr]);
        assert_eq!(names.devices.len(), MAX_DEVICES);
        assert_eq!(names.name_for(device(1), addr), None, "forgotten");
        assert_eq!(names.name_for(device(0), addr).as_deref(), Some("seen.example"));
        assert_eq!(names.name_for(device(9999), addr).as_deref(), Some("new.example"));
        assert_eq!(names.bytes, counted(&names));
    }

    #[test]
    fn many_devices_together_stay_within_the_bytes_allowed_older_names_going_first() {
        let mut names = LearnedNames::default();
        let longest = "a".repeat(MAX_NAME);
        let per_device = 2 * PER_DEVICE * cost(&longest);
        let devices = MAX_BYTES / per_device + 2;
        for n in 0..devices {
            let base = 0x0B00_0000 + u32::try_from(n * 2 * PER_DEVICE).unwrap();
            fill(&mut names, device(u16::try_from(n).unwrap()), &longest, base, 2 * PER_DEVICE);
            assert!(names.bytes <= MAX_BYTES, "{} bytes after device {n}", names.bytes);
        }
        assert_eq!(names.bytes, counted(&names));
        assert_eq!(names.devices.len(), devices, "no device forgotten while older names could go");
        let stalest = &names.devices[&device(0)];
        assert!(stalest.previous.is_empty(), "the device that learned least recently lost its older names first");
        assert!(!stalest.current.is_empty(), "but keeps its newest");
        assert!(!names.devices[&device(u16::try_from(devices - 1).unwrap())].previous.is_empty(), "the one learning now keeps all");
    }

    #[test]
    fn any_device_gives_the_name_looked_up_last() {
        let mut names = LearnedNames::default();
        let addr = ip("2001:db8::7");
        assert_eq!(names.any_name_for(addr), None);
        names.learn(device(1), &name("first.example"), &[addr]);
        names.learn(device(2), &name("second.example"), &[addr]);
        // Another address since, which says nothing about this one.
        names.learn(device(1), &name("elsewhere.example"), &[IpAddr::V6(Ipv6Addr::LOCALHOST), ip("2001:db8::8")]);
        assert_eq!(names.any_name_for(addr).as_deref(), Some("second.example"));
        // The first device looks the same name up again.
        names.learn(device(1), &name("first.example"), &[addr]);
        assert_eq!(names.any_name_for(addr).as_deref(), Some("first.example"));
    }

    #[test]
    fn a_forgotten_device_keeps_nothing() {
        let mut names = LearnedNames::default();
        names.learn(device(1), &name("one.example"), &[ip("192.0.2.1")]);
        names.learn(device(2), &name("two.example"), &[ip("192.0.2.2")]);
        names.forget(device(1));
        names.forget(device(7));
        assert_eq!(names.name_for(device(1), ip("192.0.2.1")), None);
        assert_eq!(names.any_name_for(ip("192.0.2.1")), None);
        assert_eq!(names.name_for(device(2), ip("192.0.2.2")).as_deref(), Some("two.example"));
        assert_eq!(names.bytes, cost("two.example"));
    }

    const MINUTE: Duration = Duration::from_secs(60);

    /// Whether `device` has a name for `addr` that counts at `now`, without
    /// that counting as a use.
    fn known(names: &LearnedNames, device: MacAddr, addr: &str, now: Instant) -> bool {
        names.devices.get(&device).and_then(|d| d.get(&ip(addr), now)).is_some()
    }

    #[test]
    fn a_name_neither_looked_up_again_nor_used_is_forgotten_after_15_to_30_minutes() {
        let mut names = LearnedNames::default();
        let (me, t0) = (device(1), Instant::now());
        let at = |minutes: u32| t0 + MINUTE * minutes;
        names.learn_at(me, &name("early.example"), &[ip("192.0.2.1")], at(0));
        names.learn_at(me, &name("late.example"), &[ip("192.0.2.2")], at(14));
        assert!(known(&names, me, "192.0.2.1", at(29)));
        assert!(!known(&names, me, "192.0.2.1", at(30)), "half an hour after it was learned");
        assert!(known(&names, me, "192.0.2.2", at(29)));
        assert!(!known(&names, me, "192.0.2.2", at(30)), "16 minutes on: its generation ended");
        // Learned again, it counts again.
        names.learn_at(me, &name("early.example"), &[ip("192.0.2.1")], at(40));
        assert!(known(&names, me, "192.0.2.1", at(69)));
        assert!(!known(&names, me, "192.0.2.2", at(40)));
        assert_eq!(names.bytes, counted(&names));
    }

    #[test]
    fn a_name_in_use_stays_known() {
        let mut names = LearnedNames::default();
        let (me, t0) = (device(1), Instant::now());
        let at = |minutes: u32| t0 + MINUTE * minutes;
        names.learn_at(me, &name("chat.example"), &[ip("192.0.2.1")], at(0));
        // A connection to it every 20 minutes for two hours, and no lookup.
        for minutes in (20..=120).step_by(20) {
            assert_eq!(names.name_for_at(me, ip("192.0.2.1"), at(minutes)).as_deref(), Some("chat.example"), "{minutes}");
        }
        // Then none for half an hour.
        assert_eq!(names.name_for_at(me, ip("192.0.2.1"), at(150)), None);
        assert_eq!(names.bytes, counted(&names));
    }

    #[test]
    fn a_name_used_from_the_older_generation_moves_to_the_newer() {
        let mut names = LearnedNames::default();
        let (me, t0) = (device(1), Instant::now());
        let at = |minutes: u32| t0 + MINUTE * minutes;
        names.learn_at(me, &name("a.example"), &[ip("192.0.2.1")], at(0));
        names.learn_at(me, &name("b.example"), &[ip("192.0.2.2")], at(10));
        // A new generation begins; a and b are the older one now.
        names.learn_at(me, &name("c.example"), &[ip("192.0.2.3")], at(16));
        assert_eq!(names.name_for_at(me, ip("192.0.2.1"), at(20)).as_deref(), Some("a.example"));
        assert!(names.devices[&me].current.contains_key(&ip("192.0.2.1")));
        assert_eq!(names.name_for_at(me, ip("192.0.2.2"), at(26)), None, "unused since minute 10");
        assert_eq!(names.name_for_at(me, ip("192.0.2.1"), at(40)).as_deref(), Some("a.example"));
        assert_eq!(names.bytes, counted(&names));
    }

    #[test]
    fn devices_gone_quiet_take_no_memory() {
        let mut names = LearnedNames::default();
        let t0 = Instant::now();
        for n in 0..100 {
            names.learn_at(device(n), &name("seen.example"), &[ip("192.0.2.1")], t0);
        }
        // Half an hour on, another device learns: the others' names expired.
        names.learn_at(device(500), &name("new.example"), &[ip("192.0.2.1")], t0 + 30 * MINUTE);
        assert_eq!(names.devices.len(), 1);
        assert_eq!(names.bytes, cost("new.example"));
        assert_eq!(names.bytes, counted(&names));
    }

    #[test]
    fn past_the_bytes_allowed_whole_devices_go_once_no_older_names_are_left() {
        let mut names = LearnedNames::default();
        let longest = "a".repeat(MAX_NAME);
        // One generation each, so there are no older names to drop.
        let per_device = PER_DEVICE * cost(&longest);
        let devices = MAX_BYTES / per_device + 2;
        for n in 0..devices {
            let base = 0x0B00_0000 + u32::try_from(n * PER_DEVICE).unwrap();
            fill(&mut names, device(u16::try_from(n).unwrap()), &longest, base, PER_DEVICE);
            assert!(names.bytes <= MAX_BYTES, "{} bytes after device {n}", names.bytes);
        }
        assert_eq!(names.bytes, counted(&names));
        assert!(!names.devices.contains_key(&device(0)), "the device active least recently went first");
        assert!(names.devices.contains_key(&device(u16::try_from(devices - 1).unwrap())), "the one learning now stays");
    }
}
