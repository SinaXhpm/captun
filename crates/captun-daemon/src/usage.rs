//! Each device's data use: counted from the routing engine's counters every
//! few seconds, kept per hour on disk for the Usage page, and per period for
//! the data allowances (`Quota`).
//!
//! Hours and periods are local time: a day starts at local midnight, and an
//! hour where the local clock's hour starts (half past, in some time zones).
//! Each local day's hours are kept in a file of their own, named by the date;
//! the use counted toward allowances is kept in one more file beside them.

use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use captun_core::{
    Config, MacAddr,
    config::{Quota, QuotaPeriod, Weekday},
};
use captun_engine::CounterSnapshot;
use captun_ipc::{DeviceSeries, DeviceUsage, ErrorCode, IpcError, QuotaUse, UsageBytes, UsageReport};
use chrono::{DateTime, Datelike, Days, Local, Months, NaiveDate, TimeZone, Timelike};
use serde::{Deserialize, Serialize};
use tokio::time::{MissedTickBehavior, interval};
use tracing::{info, warn};

use crate::hub::{Hub, lock};

/// How often the counters are read: how late an allowance can be noticed
/// as used up, at most.
const EVERY: Duration = Duration::from_secs(5);
/// How many readings go by between two saves to disk: what a crash can lose.
const SAVE_EVERY: u32 = 12;
/// How many readings go by between two device lists sent to the app while
/// devices with an allowance use data, so it shows how much is left.
const SHOW_EVERY: u32 = 6;
/// How long a device that used nothing is remembered toward allowances that
/// start over (those that never do are kept): past any month.
const FORGET_AFTER_MS: i64 = 62 * 86_400_000;
/// How long the hours are kept: a little over a year, so a year ago can be
/// compared with now.
pub(crate) const KEEP_DAYS: u64 = 400;
/// Most bounds one question about use may have.
pub(crate) const MAX_BOUNDS: usize = 2_000;

/// Reads the counters every few seconds for as long as the service runs,
/// and saves what it counted now and then.
pub(crate) async fn run(hub: Arc<Hub>) {
    tell_time_zone();
    let mut ticker = interval(EVERY);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut readings = 0u32;
    loop {
        ticker.tick().await;
        if let Some(day) = hub.record_usage() {
            let _ = tokio::task::spawn_blocking(move || day.save()).await;
        }
        readings = readings.wrapping_add(1);
        if readings.is_multiple_of(SAVE_EVERY) {
            hub.save_usage().await;
        }
        if readings.is_multiple_of(SHOW_EVERY) {
            hub.show_allowances();
        }
        // A pause that ended lets its device back in within moments.
        hub.check_pauses();
    }
}

/// Says which local time the days, internet hours, rule times and
/// allowances follow, and warns where the system cannot say: they then
/// follow UTC (a container without time zone data, say).
fn tell_time_zone() {
    let offset = Local::now().offset().to_string();
    if let Some(why) = missing_time_zone() {
        warn!("{why}: internet hours, rule times and when allowances start over follow UTC. Set this system's time zone (timedatectl, or TZ with the tzdata package in a container).");
    }
    info!(utc_offset = %offset, "local time");
}

/// Why the system's local time zone cannot be known, if it cannot.
#[cfg(unix)]
fn missing_time_zone() -> Option<String> {
    let tz = std::env::var("TZ").ok().filter(|tz| !tz.is_empty());
    match tz.as_deref() {
        // A name that needs the zone files: they must be there.
        Some(name) if name.contains('/') && !name.starts_with(':') && !name.starts_with('/') => {
            let file = Path::new("/usr/share/zoneinfo").join(name);
            (!file.exists()).then(|| format!("the time zone TZ={name} names is not on this system ({} is missing)", file.display()))
        }
        Some(_) => None,
        None => (!Path::new("/etc/localtime").exists()).then(|| "this system has no time zone set (no TZ, no /etc/localtime)".to_owned()),
    }
}

#[cfg(not(unix))]
fn missing_time_zone() -> Option<String> {
    None
}

/// The devices `config` has paused at `now_ms`: their pause has not ended.
pub(crate) fn paused_at(config: &Config, now_ms: i64) -> std::collections::HashSet<MacAddr> {
    config
        .clients
        .iter()
        .filter(|p| p.paused_until_ms.is_some_and(|until| i64::try_from(until).is_ok_and(|until| until > now_ms)))
        .map(|p| p.mac)
        .collect()
}

/// Now, in ms since the epoch.
pub(crate) fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Download and upload, in bytes, as kept on disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Bytes(u64, u64);

impl Bytes {
    fn add(&mut self, other: Bytes) {
        self.0 = self.0.saturating_add(other.0);
        self.1 = self.1.saturating_add(other.1);
    }

    fn total(self) -> u64 {
        self.0.saturating_add(self.1)
    }
}

/// One local day's hours: each hour's start (ms since the epoch) to what
/// each device used in it.
type Hours = BTreeMap<i64, BTreeMap<MacAddr, Bytes>>;

/// A day's file.
#[derive(Debug, Default, Serialize, Deserialize)]
struct DayFile {
    hours: Hours,
}

/// What a device used in one period of each kind, toward its allowance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Counted {
    /// Where the period started (ms since the epoch), as worked out in the
    /// time zone of the day. Kept for older versions; [`Self::from_day`] says
    /// which period it is.
    since: i64,
    /// Bytes used in it, download and upload together.
    used: u64,
    /// Bytes given on top of the allowance for it.
    extra: u64,
    /// The local date the period started on (days from the common era), so
    /// a change of time zone keeps the period it is in: told apart by the
    /// moment it started, every period would start over. `None` for the
    /// allowance that never starts over, and in files from before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    from_day: Option<i32>,
}

/// What a device used in the current day, week and month, and since its
/// allowance was last reset by hand.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Periods {
    day: Counted,
    week: Counted,
    month: Counted,
    total: Counted,
    /// When the device last used anything (ms since the epoch).
    #[serde(default)]
    last_ms: i64,
}

impl Periods {
    fn get_mut(&mut self, every: QuotaPeriod) -> &mut Counted {
        match every {
            QuotaPeriod::Day => &mut self.day,
            QuotaPeriod::Week => &mut self.week,
            QuotaPeriod::Month => &mut self.month,
            QuotaPeriod::Total => &mut self.total,
        }
    }
}

/// When each kind of period that holds `now_ms` started, and the next one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Starts {
    day: i64,
    week: i64,
    month: i64,
    next_day: i64,
    next_week: i64,
    next_month: i64,
    /// The local dates they started on (days from the common era).
    day_date: i32,
    week_date: i32,
    month_date: i32,
}

/// Which period of a kind a count is for: where it started, the local date
/// that tells it apart, and when the next starts (none never does).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Period {
    since: i64,
    from_day: Option<i32>,
    next: Option<i64>,
}

impl Period {
    fn holds(self, counted: &Counted) -> bool {
        counted.from_day == self.from_day
    }

    fn fresh(self) -> Counted {
        Counted { since: self.since, used: 0, extra: 0, from_day: self.from_day }
    }
}

impl Starts {
    fn of(every: QuotaPeriod, starts: &Starts) -> Period {
        let period = |since, from_day, next| Period { since, from_day: Some(from_day), next: Some(next) };
        match every {
            QuotaPeriod::Day => period(starts.day, starts.day_date, starts.next_day),
            QuotaPeriod::Week => period(starts.week, starts.week_date, starts.next_week),
            QuotaPeriod::Month => period(starts.month, starts.month_date, starts.next_month),
            QuotaPeriod::Total => Period { since: 0, from_day: None, next: None },
        }
    }
}

/// Where the local hour holding `now_ms` started: the minutes and seconds
/// the local clock shows taken off, so a half-hour time zone and a change
/// of clocks both come out right.
fn hour_start<Tz: TimeZone>(tz: &Tz, now_ms: i64) -> i64 {
    match tz.timestamp_millis_opt(now_ms).single() {
        Some(local) => now_ms - i64::from(local.minute() * 60 + local.second()) * 1000 - i64::from(local.timestamp_subsec_millis()),
        None => now_ms - now_ms.rem_euclid(3_600_000),
    }
}

fn local<Tz: TimeZone>(tz: &Tz, ms: i64) -> Option<DateTime<Tz>> {
    tz.timestamp_millis_opt(ms).single()
}

/// Where local `date` started: at midnight, or, where the clocks jump over
/// midnight that day, at the first hour that exists.
fn day_start<Tz: TimeZone>(tz: &Tz, date: NaiveDate) -> i64 {
    for hour in 0..4 {
        if let Some(start) = date.and_hms_opt(hour, 0, 0).and_then(|t| tz.from_local_datetime(&t).earliest()) {
            return start.timestamp_millis();
        }
    }
    // No such time zone; UTC midnight rather than nothing.
    date.and_hms_opt(0, 0, 0).map_or(0, |t| t.and_utc().timestamp_millis())
}

fn starts<Tz: TimeZone>(tz: &Tz, now_ms: i64, week_starts: Weekday) -> Starts {
    let today = local(tz, now_ms).map_or_else(|| DateTime::from_timestamp_millis(now_ms).unwrap_or_default().date_naive(), |t| t.date_naive());
    let back = (today.weekday().num_days_from_monday() + 7 - week_index(week_starts)) % 7;
    let week = today - Days::new(u64::from(back));
    let month = today.with_day(1).unwrap_or(today);
    Starts {
        day: day_start(tz, today),
        week: day_start(tz, week),
        month: day_start(tz, month),
        next_day: day_start(tz, today + Days::new(1)),
        next_week: day_start(tz, week + Days::new(7)),
        next_month: day_start(tz, month + Months::new(1)),
        day_date: today.num_days_from_ce(),
        week_date: week.num_days_from_ce(),
        month_date: month.num_days_from_ce(),
    }
}

fn week_index(day: Weekday) -> u32 {
    match day {
        Weekday::Mon => 0,
        Weekday::Tue => 1,
        Weekday::Wed => 2,
        Weekday::Thu => 3,
        Weekday::Fri => 4,
        Weekday::Sat => 5,
        Weekday::Sun => 6,
    }
}

/// The book of everyone's data use: today's hours and the periods in
/// memory, the days before on disk.
#[derive(Debug)]
pub(crate) struct Usage {
    /// Where the files are; none keeps everything in memory (tests).
    dir: Option<PathBuf>,
    /// The counters at the last reading: what moved since is new use.
    last: HashMap<MacAddr, (u64, u64)>,
    /// The local day being counted, and its hours.
    day: NaiveDate,
    hours: Hours,
    periods: HashMap<MacAddr, Periods>,
    /// Counted since the last save.
    unsaved: bool,
    /// Counted since the app was last shown the allowances.
    unshown: bool,
}

impl Usage {
    /// Picks up today's hours and the periods where the last run left them.
    /// A file that cannot be read is set aside, never in the way.
    pub(crate) fn open<Tz: TimeZone>(dir: Option<PathBuf>, tz: &Tz, now_ms: i64) -> Self {
        let day = local(tz, now_ms).map_or_else(NaiveDate::default, |t| t.date_naive());
        let hours = dir.as_deref().map(|dir| read_day(dir, day)).unwrap_or_default();
        let mut periods: HashMap<MacAddr, Periods> = dir.as_deref().map(read_periods).unwrap_or_default();
        // Files from before periods carried their local date: it is where
        // they started, in the time zone of now.
        for periods in periods.values_mut() {
            for counted in [&mut periods.day, &mut periods.week, &mut periods.month] {
                if counted.from_day.is_none() && counted.since != 0 {
                    counted.from_day = local(tz, counted.since).map(|t| t.date_naive().num_days_from_ce());
                }
            }
        }
        Self { dir, last: HashMap::new(), day, hours, periods, unsaved: false, unshown: false }
    }

    /// Counts what each device used since the last reading of `readings`,
    /// in the local hour holding `now_ms` and toward its allowances. A
    /// counter that went back (its device was forgotten and came again)
    /// counts from zero. Devices not in `readings` are let go of.
    /// Returns the day just finished, to be saved, when this reading starts
    /// a new one.
    pub(crate) fn record<Tz: TimeZone>(
        &mut self,
        readings: &[(MacAddr, CounterSnapshot)],
        tz: &Tz,
        now_ms: i64,
        week_starts: Weekday,
    ) -> Option<FinishedDay> {
        let hour = hour_start(tz, now_ms);
        let today = local(tz, hour).map_or(self.day, |t| t.date_naive());
        let finished = if today == self.day {
            None
        } else {
            let hours = std::mem::take(&mut self.hours);
            let finished = self.dir.clone().map(|dir| FinishedDay { dir, day: self.day, next: today, hours });
            self.day = today;
            // The clock may have gone back to a day already kept.
            self.hours = self.dir.as_deref().map(|dir| read_day(dir, today)).unwrap_or_default();
            finished
        };
        let starts = starts(tz, now_ms, week_starts);
        let mut last = HashMap::with_capacity(readings.len());
        for &(mac, counters) in readings {
            let now = (counters.down_bytes, counters.up_bytes);
            let before = self.last.get(&mac).copied().unwrap_or((0, 0));
            let moved = |now: u64, before: u64| now.checked_sub(before).unwrap_or(now);
            let used = Bytes(moved(now.0, before.0), moved(now.1, before.1));
            last.insert(mac, now);
            if used == Bytes::default() {
                continue;
            }
            self.hours.entry(hour).or_default().entry(mac).or_default().add(used);
            let periods = self.periods.entry(mac).or_default();
            for every in [QuotaPeriod::Day, QuotaPeriod::Week, QuotaPeriod::Month, QuotaPeriod::Total] {
                let period = Starts::of(every, &starts);
                let counted = periods.get_mut(every);
                if !period.holds(counted) {
                    *counted = period.fresh();
                }
                counted.used = counted.used.saturating_add(used.total());
            }
            periods.last_ms = now_ms;
            self.unsaved = true;
            self.unshown = true;
        }
        self.last = last;
        finished
    }

    /// The counted use of `mac` in the period `every` holding `now_ms`:
    /// nothing for a period that has not been counted in yet.
    fn counted(&self, mac: &MacAddr, every: QuotaPeriod, starts: &Starts) -> (Counted, Period) {
        let period = Starts::of(every, starts);
        let counted = self.periods.get(mac).map(|p| match every {
            QuotaPeriod::Day => p.day,
            QuotaPeriod::Week => p.week,
            QuotaPeriod::Month => p.month,
            QuotaPeriod::Total => p.total,
        });
        match counted {
            Some(counted) if period.holds(&counted) => (counted, period),
            _ => (period.fresh(), period),
        }
    }

    /// How `mac`'s allowance `quota` stands in the periods of `starts`.
    fn standing(&self, quota: Quota, mac: &MacAddr, starts: &Starts) -> QuotaUse {
        let (counted, period) = self.counted(mac, quota.every, starts);
        let allowed = quota.bytes().saturating_add(counted.extra);
        QuotaUse {
            quota,
            used: counted.used,
            allowed,
            over: counted.used >= allowed,
            resets_at_ms: period.next.and_then(|ms| u64::try_from(ms).ok()),
        }
    }

    /// How `mac`'s allowance stands, if `config` gives it one.
    #[cfg(test)]
    pub(crate) fn quota_use<Tz: TimeZone>(&self, config: &Config, mac: &MacAddr, tz: &Tz, now_ms: i64) -> Option<QuotaUse> {
        let quota = config.quota_for(mac)?;
        Some(self.standing(quota, mac, &starts(tz, now_ms, config.network.week_starts)))
    }

    /// [`Self::quota_use`] for many devices at once, each looked up once.
    pub(crate) fn quota_uses<Tz: TimeZone>(&self, config: &Config, macs: &[MacAddr], tz: &Tz, now_ms: i64) -> HashMap<MacAddr, QuotaUse> {
        if !config.has_quotas() {
            return HashMap::new();
        }
        let profiles = config.profiles();
        let starts = starts(tz, now_ms, config.network.week_starts);
        macs.iter()
            .filter_map(|mac| Some((*mac, self.standing(config.quota_of(profiles.get(mac).copied())?, mac, &starts))))
            .collect()
    }

    /// Every device that used up its allowance, with the speed it is slowed
    /// to (none: cut off). Only devices that used anything can be in it.
    pub(crate) fn over_quota<Tz: TimeZone>(&self, config: &Config, tz: &Tz, now_ms: i64) -> HashMap<MacAddr, Option<u64>> {
        // Read every few seconds over every device remembered: each one's
        // allowance is looked up once, and not at all when nobody has one.
        if !config.has_quotas() {
            return HashMap::new();
        }
        let profiles = config.profiles();
        let starts = starts(tz, now_ms, config.network.week_starts);
        self.periods
            .keys()
            .filter_map(|mac| {
                let used = self.standing(config.quota_of(profiles.get(mac).copied())?, mac, &starts);
                used.over.then_some((*mac, used.quota.then_kbps))
            })
            .collect()
    }

    /// Starts `mac`'s allowance over: nothing used, nothing extra, in the
    /// period of the allowance it has now (for one that never starts over,
    /// from now on).
    pub(crate) fn reset<Tz: TimeZone>(&mut self, config: &Config, mac: MacAddr, tz: &Tz, now_ms: i64) {
        let Some(quota) = config.quota_for(&mac) else { return };
        let period = Starts::of(quota.every, &starts(tz, now_ms, config.network.week_starts));
        *self.periods.entry(mac).or_default().get_mut(quota.every) = period.fresh();
        self.unsaved = true;
    }

    /// Gives `mac` `bytes` more in the current period of its allowance.
    pub(crate) fn add<Tz: TimeZone>(&mut self, config: &Config, mac: MacAddr, bytes: u64, tz: &Tz, now_ms: i64) {
        let Some(quota) = config.quota_for(&mac) else { return };
        let (counted, _) = self.counted(&mac, quota.every, &starts(tz, now_ms, config.network.week_starts));
        let extra = counted.extra.saturating_add(bytes);
        *self.periods.entry(mac).or_default().get_mut(quota.every) = Counted { extra, ..counted };
        self.unsaved = true;
    }

    /// Forgets the devices that used nothing for [`FORGET_AFTER_MS`],
    /// unless `config` gives them an allowance that never starts over: so
    /// phones that make up a new address on every visit do not pile up.
    pub(crate) fn forget_idle(&mut self, config: &Config, now_ms: i64) {
        let before = self.periods.len();
        let profiles = config.profiles();
        self.periods.retain(|mac, periods| {
            periods.last_ms > now_ms - FORGET_AFTER_MS
                || config.quota_of(profiles.get(mac).copied()).is_some_and(|q| q.every == QuotaPeriod::Total)
        });
        if self.periods.len() != before {
            self.unsaved = true;
        }
    }

    /// Whether anything was counted since the last time this was asked.
    pub(crate) fn take_unshown(&mut self) -> bool {
        std::mem::take(&mut self.unshown)
    }

    /// What there is to save, if anything was counted since the last save.
    pub(crate) fn take_saving(&mut self) -> Option<Saving> {
        let dir = self.dir.clone()?;
        if !std::mem::take(&mut self.unsaved) {
            return None;
        }
        Some(Saving { dir, day: self.day, hours: self.hours.clone(), periods: self.periods.clone() })
    }

    /// The hours this book has in memory (today's), and where the rest are,
    /// for a question about use.
    pub(crate) fn sources(&self) -> Sources {
        Sources { dir: self.dir.clone(), today: Some((self.day, self.hours.clone())) }
    }
}

/// A day the book just finished counting, to be saved.
#[derive(Debug)]
pub(crate) struct FinishedDay {
    dir: PathBuf,
    day: NaiveDate,
    /// The day counted from now on: the next, unless the clock jumped.
    next: NaiveDate,
    hours: Hours,
}

impl FinishedDay {
    /// Whether the day ended as days do, at midnight into the next, and not
    /// by the clock jumping: only then has time really passed for devices
    /// to be forgotten as idle.
    pub(crate) fn ended_at_midnight(&self) -> bool {
        self.day.succ_opt() == Some(self.next)
    }

    /// Writes the day's file, and deletes files past [`KEEP_DAYS`]: counted
    /// from the earlier of the two days, so a clock that ran far ahead and
    /// came back never takes the kept history with it.
    pub(crate) fn save(self) {
        let file = day_file(&self.dir, self.day);
        match write_json(&file, &DayFile { hours: self.hours }) {
            // Its day is over: no copy from before is needed beside it.
            Ok(()) => drop(fs::remove_file(previous(&file))),
            Err(e) => warn!("cannot save the data use of {}: {e}", self.day),
        }
        prune(&self.dir, self.day.min(self.next));
    }
}

/// A copy of what the book counted, written out off the book's lock.
#[derive(Debug)]
pub(crate) struct Saving {
    dir: PathBuf,
    day: NaiveDate,
    hours: Hours,
    periods: HashMap<MacAddr, Periods>,
}

impl Saving {
    pub(crate) fn write(self) {
        if let Err(e) = write_json(&day_file(&self.dir, self.day), &DayFile { hours: self.hours }) {
            warn!("cannot save today's data use: {e}");
        }
        if let Err(e) = write_json(&periods_file(&self.dir), &self.periods) {
            warn!("cannot save the data use counted toward allowances: {e}");
        }
    }
}

/// Where the hours of a question about use come from.
#[derive(Debug)]
pub(crate) struct Sources {
    dir: Option<PathBuf>,
    today: Option<(NaiveDate, Hours)>,
}

impl Sources {
    /// What was used between each two neighbouring `bounds` (ms since the
    /// epoch, rising), by `device` or by all, and by each device over the
    /// whole span (and, with `by_device`, in each stretch): an hour counts
    /// where it starts. Reads the days' files.
    pub(crate) fn report<Tz: TimeZone>(self, tz: &Tz, bounds: &[i64], device: Option<MacAddr>, by_device: bool) -> UsageReport {
        let (Some(&first), Some(&end)) = (bounds.first(), bounds.last()) else { return UsageReport::default() };
        if bounds.len() < 2 || bounds.windows(2).any(|w| w[0] >= w[1]) {
            return UsageReport::default();
        }
        let mut buckets = vec![Bytes::default(); bounds.len() - 1];
        let mut devices: HashMap<MacAddr, Bytes> = HashMap::new();
        let mut series: HashMap<MacAddr, Vec<Bytes>> = HashMap::new();
        let (Some(first_day), Some(last_day)) = (local(tz, first).map(|t| t.date_naive()), local(tz, end - 1).map(|t| t.date_naive())) else {
            return UsageReport::default();
        };
        // An hour that starts before the first day can still end in it.
        let mut day = first_day.pred_opt().unwrap_or(first_day);
        let bucket = |ms: i64| bounds.partition_point(|&b| b <= ms) - 1;
        while day <= last_day {
            let today = self.today.as_ref().is_some_and(|(today, _)| *today == day);
            // A past day inside one stretch needs only each device's total:
            // kept from the last question, so a long span is not read again.
            let (start, next) = (day_start(tz, day), day.succ_opt().map(|d| day_start(tz, d)));
            if let (false, Some(dir), Some(next)) = (today, self.dir.as_deref(), next)
                && start >= first
                && next <= end
                && bucket(start) == bucket(next - 1)
            {
                let index = bucket(start);
                for (mac, &bytes) in day_totals(dir, day).iter() {
                    if device.is_some_and(|d| d != *mac) {
                        continue;
                    }
                    buckets[index].add(bytes);
                    devices.entry(*mac).or_default().add(bytes);
                    if by_device {
                        series.entry(*mac).or_insert_with(|| vec![Bytes::default(); bounds.len() - 1])[index].add(bytes);
                    }
                }
                let Some(following) = day.succ_opt() else { break };
                day = following;
                continue;
            }
            let hours = match &self.today {
                Some((today, hours)) if *today == day => hours.clone(),
                _ => self.dir.as_deref().map(|dir| read_day(dir, day)).unwrap_or_default(),
            };
            for (&hour, used) in hours.range(first..end) {
                let index = bounds.partition_point(|&b| b <= hour) - 1;
                for (mac, &bytes) in used {
                    if device.is_some_and(|d| d != *mac) {
                        continue;
                    }
                    buckets[index].add(bytes);
                    devices.entry(*mac).or_default().add(bytes);
                    if by_device {
                        series.entry(*mac).or_insert_with(|| vec![Bytes::default(); bounds.len() - 1])[index].add(bytes);
                    }
                }
            }
            let Some(next) = day.succ_opt() else { break };
            day = next;
        }
        let mut devices: Vec<DeviceUsage> = devices.into_iter().map(|(mac, b)| DeviceUsage { mac, down: b.0, up: b.1 }).collect();
        devices.sort_unstable_by(|a, b| (b.down + b.up).cmp(&(a.down + a.up)).then(a.mac.cmp(&b.mac)));
        let kept_since_ms = self
            .dir
            .as_deref()
            .and_then(oldest_day)
            .or(self.today.as_ref().map(|(day, _)| *day))
            .map(|day| day_start(tz, day))
            .and_then(|ms| u64::try_from(ms).ok());
        let to_bytes = |b: Bytes| UsageBytes { down: b.0, up: b.1 };
        let mut series: Vec<DeviceSeries> =
            series.into_iter().map(|(mac, buckets)| DeviceSeries { mac, buckets: buckets.into_iter().map(to_bytes).collect() }).collect();
        series.sort_unstable_by_key(|s| s.mac);
        UsageReport { buckets: buckets.into_iter().map(to_bytes).collect(), devices, kept_since_ms, series }
    }
}

impl Hub {
    /// Counts what every device used since the last reading, and puts the
    /// allowances in force: a device that just used its up is cut off or
    /// slowed, one whose allowance started over gets back to normal. Returns
    /// the day just finished, to be saved.
    pub(crate) fn record_usage(&self) -> Option<FinishedDay> {
        let readings = self.meter.snapshot_all();
        let config = self.config();
        let now = now_ms();
        let (finished, over) = {
            let mut usage = lock(&self.usage);
            let finished = usage.record(&readings, &Local, now, config.network.week_starts);
            if finished.as_ref().is_some_and(FinishedDay::ended_at_midnight) {
                usage.forget_idle(&config, now);
            }
            (finished, usage.over_quota(&config, &Local, now))
        };
        self.set_over_quota(over);
        finished
    }

    /// Puts in force which devices are over their allowance. Their open
    /// connections end, so they reconnect cut off, slowed or back to normal.
    fn set_over_quota(&self, over: HashMap<MacAddr, Option<u64>>) {
        let changed: Vec<MacAddr> = {
            let mut current = lock(&self.over_quota);
            if *current == over {
                return;
            }
            let mut changed: Vec<MacAddr> =
                current.keys().chain(over.keys()).filter(|mac| current.get(mac) != over.get(mac)).copied().collect();
            changed.sort_unstable();
            changed.dedup();
            *current = over;
            changed
        };
        info!(devices = changed.len(), "data allowances used up or started over");
        // Under the capacity lock, then this one (see `install_policy`).
        self.refresh_policy();
        self.flows.reset_devices(&changed);
        self.broadcast_clients();
    }

    /// Saves what was counted since the last save, off the async threads.
    pub(crate) async fn save_usage(&self) {
        let saving = lock(&self.usage).take_saving();
        if let Some(saving) = saving {
            let _ = tokio::task::spawn_blocking(move || saving.write()).await;
        }
    }

    /// Sends the app the device list again when devices with an allowance
    /// used data since it last got one, so it shows how much is left.
    pub(crate) fn show_allowances(&self) {
        if !self.has_listeners() {
            return;
        }
        let any = self.config().has_quotas();
        if lock(&self.usage).take_unshown() && any {
            self.broadcast_clients();
        }
    }

    /// Lets the devices whose pause ended back in: the rules are put in
    /// again without them, and the app is told.
    pub(crate) fn check_pauses(&self) {
        let now = paused_at(&self.config(), now_ms());
        if *lock(&self.paused_now) == now {
            return;
        }
        info!("a device's pause ended");
        self.refresh_policy();
        self.broadcast_clients();
    }

    /// What was used between each two neighbouring `bounds`, by `device` or
    /// by all, and by each device over the whole span.
    pub(crate) async fn usage_report(&self, bounds: Vec<u64>, device: Option<MacAddr>, by_device: bool) -> Result<UsageReport, IpcError> {
        let bad = |why: &str| IpcError::new(ErrorCode::BadRequest, why.to_string());
        if bounds.len() < 2 || bounds.len() > MAX_BOUNDS {
            return Err(bad("ask about between 1 and 1,999 stretches of time"));
        }
        let bounds: Vec<i64> =
            bounds.into_iter().map(i64::try_from).collect::<Result<_, _>>().map_err(|_| bad("a time is out of range"))?;
        if bounds.windows(2).any(|w| w[0] >= w[1]) {
            return Err(bad("the times must rise"));
        }
        let span_days = (bounds[bounds.len() - 1] - bounds[0]) / 86_400_000;
        if span_days > i64::try_from(KEEP_DAYS).unwrap_or(i64::MAX) + 2 {
            return Err(bad("ask about at most 400 days at a time"));
        }
        let sources = lock(&self.usage).sources();
        tokio::task::spawn_blocking(move || sources.report(&Local, &bounds, device, by_device))
            .await
            .map_err(|e| IpcError::new(ErrorCode::Internal, format!("reading the data use failed: {e}")))
    }

    /// Starts `mac`'s allowance over now.
    pub(crate) fn reset_quota(&self, mac: MacAddr) -> Result<(), IpcError> {
        self.change_quota(mac, |usage, config, now| usage.reset(config, mac, &Local, now))
    }

    /// Gives `mac` `mb` more megabytes in this period of its allowance.
    pub(crate) fn add_quota(&self, mac: MacAddr, mb: u64) -> Result<(), IpcError> {
        if mb == 0 || mb > captun_core::config::MAX_QUOTA_MB {
            return Err(IpcError::new(ErrorCode::BadRequest, "give between 1 MB and a petabyte".to_string()));
        }
        self.change_quota(mac, |usage, config, now| usage.add(config, mac, mb.saturating_mul(captun_core::config::MB), &Local, now))
    }

    fn change_quota(&self, mac: MacAddr, change: impl FnOnce(&mut Usage, &Config, i64)) -> Result<(), IpcError> {
        let config = self.config();
        if config.quota_for(&mac).is_none() {
            return Err(IpcError::new(ErrorCode::BadRequest, format!("device {mac} has no data allowance")));
        }
        let now = now_ms();
        let over = {
            let mut usage = lock(&self.usage);
            change(&mut usage, &config, now);
            usage.over_quota(&config, &Local, now)
        };
        self.set_over_quota(over);
        // Its allowance changed even if it was not over: show it.
        self.broadcast_clients();
        Ok(())
    }
}

fn day_file(dir: &Path, day: NaiveDate) -> PathBuf {
    dir.join(format!("{}.json", day.format("%Y-%m-%d")))
}

fn periods_file(dir: &Path) -> PathBuf {
    dir.join("allowances.json")
}

fn read_day(dir: &Path, day: NaiveDate) -> Hours {
    read_json::<DayFile>(&day_file(dir, day)).map(|file| file.hours).unwrap_or_default()
}

/// Each device's total on a past `day`, from its file: kept for the next
/// question while the file stays as it was (a day saved again, after the
/// clock went back, is read again). A few KiB a day, even for a busy network.
fn day_totals(dir: &Path, day: NaiveDate) -> Arc<HashMap<MacAddr, Bytes>> {
    type Kept = HashMap<(PathBuf, NaiveDate), (Option<SystemTime>, Arc<HashMap<MacAddr, Bytes>>)>;
    static KEPT: std::sync::LazyLock<std::sync::Mutex<Kept>> = std::sync::LazyLock::new(Default::default);
    /// More than a year of days, kept at most.
    const KEPT_DAYS: usize = 1_024;
    let file = day_file(dir, day);
    let modified = fs::metadata(&file).and_then(|m| m.modified()).ok();
    let key = (dir.to_path_buf(), day);
    if let Some((when, totals)) = lock(&KEPT).get(&key)
        && *when == modified
    {
        return totals.clone();
    }
    let mut totals: HashMap<MacAddr, Bytes> = HashMap::new();
    for used in read_day(dir, day).values() {
        for (mac, &bytes) in used {
            totals.entry(*mac).or_default().add(bytes);
        }
    }
    let totals = Arc::new(totals);
    let mut kept = lock(&KEPT);
    if kept.len() >= KEPT_DAYS {
        kept.clear();
    }
    kept.insert(key, (modified, totals.clone()));
    totals
}

fn read_periods(dir: &Path) -> HashMap<MacAddr, Periods> {
    read_json(&periods_file(dir)).unwrap_or_default()
}

/// A file's contents, or nothing when it is not there. One that cannot be
/// read is renamed aside (`.bad`), so the next save does not lose it too,
/// and the copy kept from the save before ([`write_json`]) is read instead.
fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    match read_one(path) {
        Ok(value) => value,
        Err(why) => {
            let earlier = read_one(&previous(path)).ok().flatten();
            let what = if earlier.is_some() { "the copy from the save before is used" } else { "counting starts afresh" };
            warn!("{} {why}; it is set aside and {what}", path.display());
            let _ = fs::rename(path, path.with_extension("json.bad"));
            earlier
        }
    }
}

/// One file's contents: none when it is not there, an error saying what is
/// wrong with it otherwise.
fn read_one<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    let text = match fs::read(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot be read ({e})")),
    };
    serde_json::from_slice(&text).map(Some).map_err(|e| format!("is damaged ({e})"))
}

/// Where the copy of `path` from the save before is kept.
fn previous(path: &Path) -> PathBuf {
    path.with_extension("json.prev")
}

/// Writes atomically and durably: the new contents reach the disk before
/// they take the old file's place, so a crash or a power cut leaves either
/// the old file or the new one, never an empty one. The old one stays
/// beside it as the copy from the save before.
fn write_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    use std::io::Write;
    let dir = path.parent();
    if let Some(dir) = dir {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(&serde_json::to_vec(value).map_err(io::Error::other)?)?;
        file.sync_all()?;
    }
    match fs::rename(path, previous(path)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    fs::rename(&tmp, path)?;
    // The renames themselves reach the disk with the folder.
    #[cfg(unix)]
    if let Some(dir) = dir {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// The days kept, by their files' names.
fn days(dir: &Path) -> Vec<NaiveDate> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name();
            let name = name.to_str()?.strip_suffix(".json")?;
            NaiveDate::parse_from_str(name, "%Y-%m-%d").ok()
        })
        .collect()
}

fn oldest_day(dir: &Path) -> Option<NaiveDate> {
    days(dir).into_iter().min()
}

/// Deletes the days more than [`KEEP_DAYS`] before `today`.
fn prune(dir: &Path, today: NaiveDate) {
    let Some(oldest) = today.checked_sub_days(Days::new(KEEP_DAYS)) else { return };
    for day in days(dir).into_iter().filter(|day| *day < oldest) {
        let file = day_file(dir, day);
        let _ = fs::remove_file(previous(&file));
        let _ = fs::remove_file(file);
    }
}

#[cfg(test)]
mod tests {
    use captun_core::config::{MB, Quota, QuotaPeriod};
    use chrono::{FixedOffset, Utc};

    use super::*;

    fn mac(n: u8) -> MacAddr {
        MacAddr::new([2, 0, 0, 0, 0, n])
    }

    fn reading(n: u8, down: u64, up: u64) -> (MacAddr, CounterSnapshot) {
        (mac(n), CounterSnapshot { down_bytes: down, up_bytes: up, active_flows: 0 })
    }

    /// Tehran: half an hour off whole hours, as some time zones are.
    fn tehran() -> FixedOffset {
        FixedOffset::east_opt(3 * 3600 + 1800).unwrap()
    }

    /// `hh:mm` local on 2026-11-13 (a Friday) in `tz`, in ms.
    fn at<Tz: TimeZone>(tz: &Tz, day: u32, hh: u32, mm: u32) -> i64 {
        tz.from_local_datetime(&NaiveDate::from_ymd_opt(2026, 11, day).unwrap().and_hms_opt(hh, mm, 0).unwrap())
            .unwrap()
            .timestamp_millis()
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("captun-usage-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn with_quota(mb: u64, every: QuotaPeriod, then_kbps: Option<u64>) -> Config {
        let mut config = Config::default();
        config.network.device_quota = Some(Quota { mb, every, then_kbps });
        config
    }

    #[test]
    fn hours_start_on_the_local_hour_even_half_an_hour_off() {
        let tz = tehran();
        assert_eq!(hour_start(&tz, at(&tz, 13, 10, 42)), at(&tz, 13, 10, 0));
        assert_eq!(hour_start(&Utc, 7_200_000 + 59_999), 7_200_000);
    }

    #[test]
    fn periods_start_at_local_midnight_on_the_chosen_weekday_and_the_first() {
        let tz = tehran();
        // 2026-11-13 is a Friday.
        let s = starts(&tz, at(&tz, 13, 10, 0), Weekday::Sat);
        assert_eq!(s.day, at(&tz, 13, 0, 0));
        assert_eq!(s.next_day, at(&tz, 14, 0, 0));
        assert_eq!(s.week, at(&tz, 7, 0, 0), "the Saturday before");
        assert_eq!(s.next_week, at(&tz, 14, 0, 0));
        assert_eq!(s.month, at(&tz, 1, 0, 0));
        assert_eq!(starts(&tz, at(&tz, 13, 10, 0), Weekday::Fri).week, at(&tz, 13, 0, 0), "a Friday week starts today");
        assert_eq!(starts(&tz, at(&tz, 13, 10, 0), Weekday::Mon).week, at(&tz, 9, 0, 0));
    }

    #[test]
    fn what_moved_since_the_last_reading_is_counted_once() {
        let tz = tehran();
        let mut usage = Usage::open(None, &tz, at(&tz, 13, 10, 0));
        usage.record(&[reading(1, 1000, 100)], &tz, at(&tz, 13, 10, 0), Weekday::Mon);
        usage.record(&[reading(1, 1500, 100), reading(2, 10, 0)], &tz, at(&tz, 13, 10, 30), Weekday::Mon);
        // Device 1 was forgotten and came again: its counter starts over.
        usage.record(&[reading(1, 200, 0)], &tz, at(&tz, 13, 11, 5), Weekday::Mon);
        let hours = &usage.hours;
        assert_eq!(hours[&at(&tz, 13, 10, 0)][&mac(1)], Bytes(1500, 100));
        assert_eq!(hours[&at(&tz, 13, 10, 0)][&mac(2)], Bytes(10, 0));
        assert_eq!(hours[&at(&tz, 13, 11, 0)][&mac(1)], Bytes(200, 0));
        assert_eq!(usage.periods[&mac(1)].day.used, 1800);
        assert_eq!(usage.periods[&mac(1)].total.used, 1800);
    }

    #[test]
    fn an_allowance_used_up_cuts_off_or_slows_and_starts_over_with_its_period() {
        let tz = tehran();
        let config = with_quota(1, QuotaPeriod::Day, Some(128));
        let mut usage = Usage::open(None, &tz, at(&tz, 13, 22, 0));
        usage.record(&[reading(1, 600_000, 0), reading(2, 100, 0)], &tz, at(&tz, 13, 22, 0), Weekday::Mon);
        assert!(usage.over_quota(&config, &tz, at(&tz, 13, 22, 0)).is_empty());
        usage.record(&[reading(1, MB, 0), reading(2, 100, 0)], &tz, at(&tz, 13, 22, 1), Weekday::Mon);
        let over = usage.over_quota(&config, &tz, at(&tz, 13, 22, 1));
        assert_eq!(over, [(mac(1), Some(128))].into_iter().collect());
        let state = usage.quota_use(&config, &mac(1), &tz, at(&tz, 13, 22, 1)).unwrap();
        assert_eq!((state.used, state.allowed, state.over), (MB, MB, true));
        assert_eq!(state.resets_at_ms, Some(at(&tz, 14, 0, 0) as u64));
        // Midnight: a new day, nothing used in it yet.
        assert!(usage.over_quota(&config, &tz, at(&tz, 14, 0, 0)).is_empty());
        // Cut off when no speed is given.
        let config = with_quota(1, QuotaPeriod::Day, None);
        assert_eq!(usage.over_quota(&config, &tz, at(&tz, 13, 23, 0)), [(mac(1), None)].into_iter().collect());
    }

    #[test]
    fn extra_and_a_reset_count_for_the_current_period_only() {
        let tz = tehran();
        let config = with_quota(1, QuotaPeriod::Week, None);
        let now = at(&tz, 13, 12, 0);
        let mut usage = Usage::open(None, &tz, now);
        usage.record(&[reading(1, 3 * MB / 2, 0)], &tz, now, Weekday::Mon);
        assert!(usage.quota_use(&config, &mac(1), &tz, now).unwrap().over);
        usage.add(&config, mac(1), MB, &tz, now);
        let state = usage.quota_use(&config, &mac(1), &tz, now).unwrap();
        assert_eq!((state.used, state.allowed, state.over), (3 * MB / 2, 2 * MB, false));
        usage.reset(&config, mac(1), &tz, now);
        let state = usage.quota_use(&config, &mac(1), &tz, now).unwrap();
        assert_eq!((state.used, state.allowed), (0, MB), "the extra goes with a reset");
        // The day and month still count what was used: only the week started over.
        assert_eq!(usage.periods[&mac(1)].day.used, 3 * MB / 2);
        // A device with no allowance is neither reset nor topped up.
        let mut none = Usage::open(None, &tz, now);
        none.add(&Config::default(), mac(1), 5, &tz, now);
        assert!(none.periods.is_empty());
    }

    #[test]
    fn a_question_about_use_adds_up_hours_where_they_start() {
        let tz = tehran();
        let dir = temp_dir("report");
        let mut usage = Usage::open(Some(dir.clone()), &tz, at(&tz, 12, 23, 0));
        usage.record(&[reading(1, 100, 10), reading(2, 1, 1)], &tz, at(&tz, 12, 23, 10), Weekday::Mon);
        // The next day: yesterday is saved to its own file.
        let finished = usage.record(&[reading(1, 300, 10), reading(2, 1, 1)], &tz, at(&tz, 13, 0, 20), Weekday::Mon).unwrap();
        finished.save();
        usage.record(&[reading(1, 300, 10), reading(2, 51, 1)], &tz, at(&tz, 13, 9, 0), Weekday::Mon);
        assert!(day_file(&dir, NaiveDate::from_ymd_opt(2026, 11, 12).unwrap()).exists());

        let bounds = [at(&tz, 12, 0, 0), at(&tz, 13, 0, 0), at(&tz, 14, 0, 0)];
        let report = usage.sources().report(&tz, &bounds, None, true);
        assert_eq!(report.buckets, [UsageBytes { down: 101, up: 11 }, UsageBytes { down: 250, up: 0 }]);
        assert_eq!(report.devices[0], DeviceUsage { mac: mac(1), down: 300, up: 10 });
        assert_eq!(report.devices[1], DeviceUsage { mac: mac(2), down: 51, up: 1 });
        assert_eq!(report.kept_since_ms, Some(bounds[0] as u64));
        assert_eq!(report.series.len(), 2, "each device in each stretch");
        assert_eq!(report.series[0].mac, mac(1));
        assert_eq!(report.series[0].buckets, [UsageBytes { down: 100, up: 10 }, UsageBytes { down: 200, up: 0 }]);
        assert_eq!(report.series[1].buckets, [UsageBytes { down: 1, up: 1 }, UsageBytes { down: 50, up: 0 }]);

        let one = usage.sources().report(&tz, &bounds[..2], Some(mac(2)), false);
        assert_eq!(one.buckets, [UsageBytes { down: 1, up: 1 }]);
        assert_eq!(one.devices.len(), 1);
        assert!(one.series.is_empty(), "not asked for");
        // Bounds that do not rise ask nothing.
        assert_eq!(usage.sources().report(&tz, &[bounds[1], bounds[0]], None, false), UsageReport::default());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn what_was_counted_comes_back_after_a_restart_and_a_damaged_file_is_set_aside() {
        let tz = tehran();
        let dir = temp_dir("restart");
        let now = at(&tz, 13, 9, 0);
        let config = with_quota(1, QuotaPeriod::Month, None);
        let mut usage = Usage::open(Some(dir.clone()), &tz, now);
        usage.record(&[reading(1, 700_000, 0)], &tz, now, Weekday::Mon);
        usage.take_saving().unwrap().write();
        assert!(usage.take_saving().is_none(), "nothing new to save");

        let again = Usage::open(Some(dir.clone()), &tz, now);
        assert_eq!(again.hours, usage.hours);
        assert_eq!(again.quota_use(&config, &mac(1), &tz, now).unwrap().used, 700_000);

        fs::write(periods_file(&dir), b"{ not json").unwrap();
        let fresh = Usage::open(Some(dir.clone()), &tz, now);
        assert!(fresh.periods.is_empty());
        assert!(periods_file(&dir).with_extension("json.bad").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_device_over_its_allowance_is_held_by_the_rules_until_given_more() {
        use captun_policy::Admission;
        let mut config = Config::default();
        config.client_mut(mac(1)).quota = Some(Quota { mb: 1, every: QuotaPeriod::Day, then_kbps: None });
        let (events, _rx) = tokio::sync::broadcast::channel(16);
        let hub = Hub::new(None, config, captun_platform::default_backend(), events, None);
        lock(&hub.usage).record(&[reading(1, 3 * MB / 2, MB / 2)], &Local, now_ms(), Weekday::Mon);
        hub.record_usage();
        assert_eq!(hub.policy().admission(&mac(1)), Admission::OverQuota);
        let shown = hub.client_views().into_iter().find(|c| c.mac == mac(1)).unwrap().quota.unwrap();
        assert_eq!((shown.used, shown.allowed, shown.over), (2 * MB, MB, true));

        hub.add_quota(mac(1), 5).unwrap();
        assert_ne!(hub.policy().admission(&mac(1)), Admission::OverQuota, "6 MB allowed now");
        hub.reset_quota(mac(1)).unwrap();
        let shown = hub.client_views().into_iter().find(|c| c.mac == mac(1)).unwrap().quota.unwrap();
        assert_eq!((shown.used, shown.allowed, shown.over), (0, MB, false));
        // A device with no allowance has none to give more of.
        assert!(hub.add_quota(mac(2), 5).is_err());
        assert!(hub.add_quota(mac(1), 0).is_err());
    }

    #[tokio::test]
    async fn a_paused_device_is_held_until_its_pause_ends_then_let_back_in() {
        use captun_policy::Admission;
        let mut config = Config::default();
        config.client_mut(mac(1)).state = captun_core::ClientState::Approved;
        let until = now_ms() + 1_500;
        config.client_mut(mac(1)).paused_until_ms = Some(until as u64);
        let (events, _rx) = tokio::sync::broadcast::channel(16);
        let hub = Hub::new(None, config, captun_platform::default_backend(), events, None);
        // The rules a hub starts with come before it counts pauses: put them in.
        hub.refresh_policy();
        assert_eq!(hub.policy().admission(&mac(1)), Admission::Paused);
        let shown = hub.client_views().into_iter().find(|c| c.mac == mac(1)).unwrap();
        assert_eq!(shown.paused_until_ms, Some(until as u64));
        hub.check_pauses();
        assert_eq!(hub.policy().admission(&mac(1)), Admission::Paused, "not over yet");
        tokio::time::sleep(std::time::Duration::from_millis(1_700)).await;
        hub.check_pauses();
        assert_eq!(hub.policy().admission(&mac(1)), Admission::Allowed, "let back in once it ended");
        assert_eq!(hub.client_views().into_iter().find(|c| c.mac == mac(1)).unwrap().paused_until_ms, None);
    }

    #[test]
    fn days_past_keeping_are_deleted() {
        let dir = temp_dir("prune");
        fs::create_dir_all(&dir).unwrap();
        let today = NaiveDate::from_ymd_opt(2026, 11, 13).unwrap();
        let old = today - Days::new(KEEP_DAYS + 1);
        let kept = today - Days::new(KEEP_DAYS);
        for day in [old, kept] {
            write_json(&day_file(&dir, day), &DayFile::default()).unwrap();
        }
        fs::write(dir.join("allowances.json"), b"{}").unwrap();
        prune(&dir, today);
        assert!(!day_file(&dir, old).exists());
        assert!(day_file(&dir, kept).exists());
        assert!(dir.join("allowances.json").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_damaged_allowances_file_gives_way_to_the_copy_from_the_save_before() {
        let tz = tehran();
        let dir = temp_dir("previous");
        let now = at(&tz, 13, 9, 0);
        let config = with_quota(1, QuotaPeriod::Total, None);
        let mut usage = Usage::open(Some(dir.clone()), &tz, now);
        usage.record(&[reading(1, 500_000, 0)], &tz, now, Weekday::Mon);
        usage.take_saving().unwrap().write();
        usage.record(&[reading(1, 600_000, 0)], &tz, now + 5_000, Weekday::Mon);
        usage.take_saving().unwrap().write();
        assert!(previous(&periods_file(&dir)).exists());

        // What a power cut can leave of the newest file.
        fs::write(periods_file(&dir), [0u8; 64]).unwrap();
        let again = Usage::open(Some(dir.clone()), &tz, now);
        assert_eq!(again.quota_use(&config, &mac(1), &tz, now).unwrap().used, 500_000, "the save before, not nothing");
        assert!(periods_file(&dir).with_extension("json.bad").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_change_of_time_zone_keeps_the_period_and_its_use() {
        let tehran = tehran();
        let utc = FixedOffset::east_opt(0).unwrap();
        // 09:00 in Tehran is 05:30 UTC: the same date in both.
        let now = at(&tehran, 13, 9, 0);
        let mut config = with_quota(1, QuotaPeriod::Day, None);
        let mut usage = Usage::open(None, &tehran, now);
        usage.record(&[reading(1, 700_000, 0)], &tehran, now, Weekday::Mon);
        usage.add(&config, mac(1), 100, &tehran, now);
        let later = now + 60_000;
        let standing = usage.quota_use(&config, &mac(1), &utc, later).unwrap();
        assert_eq!((standing.used, standing.allowed), (700_000, MB + 100), "still today's use and extra");
        usage.record(&[reading(1, 800_000, 0)], &utc, later, Weekday::Mon);
        assert_eq!(usage.quota_use(&config, &mac(1), &utc, later).unwrap().used, 800_000);
        // The next local day still starts it over.
        config.network.week_starts = Weekday::Mon;
        let tomorrow = at(&utc, 14, 1, 0);
        assert_eq!(usage.quota_use(&config, &mac(1), &utc, tomorrow).unwrap().used, 0);
    }

    #[test]
    fn allowances_saved_before_periods_carried_their_date_still_count() {
        let tz = tehran();
        let dir = temp_dir("older");
        fs::create_dir_all(&dir).unwrap();
        let now = at(&tz, 13, 9, 0);
        let day = starts(&tz, now, Weekday::Mon).day;
        let older = format!(
            r#"{{"{}":{{"day":{{"since":{day},"used":4000,"extra":0}},"week":{{"since":0,"used":0,"extra":0}},"month":{{"since":0,"used":0,"extra":0}},"total":{{"since":0,"used":4000,"extra":0}},"last_ms":{now}}}}}"#,
            mac(1)
        );
        fs::write(periods_file(&dir), older).unwrap();
        let usage = Usage::open(Some(dir.clone()), &tz, now);
        let config = with_quota(1, QuotaPeriod::Day, None);
        assert_eq!(usage.quota_use(&config, &mac(1), &tz, now).unwrap().used, 4000);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_clock_that_ran_far_ahead_and_came_back_keeps_the_history_and_the_devices() {
        let tz = tehran();
        let dir = temp_dir("jump");
        let now = at(&tz, 13, 9, 0);
        let mut usage = Usage::open(Some(dir.clone()), &tz, now);
        usage.record(&[reading(1, 1_000, 0)], &tz, now, Weekday::Mon);
        usage.take_saving().unwrap().write();
        // Two years ahead, then back.
        let ahead = now + 2 * 365 * 86_400_000;
        let away = usage.record(&[reading(1, 2_000, 0)], &tz, ahead, Weekday::Mon).unwrap();
        assert!(!away.ended_at_midnight());
        away.save();
        let back = usage.record(&[reading(1, 3_000, 0)], &tz, now + 60_000, Weekday::Mon).unwrap();
        assert!(!back.ended_at_midnight());
        back.save();
        assert!(day_file(&dir, NaiveDate::from_ymd_opt(2026, 11, 13).unwrap()).exists(), "today's hours are kept");
        // A real midnight does count as one.
        let _ = fs::remove_dir_all(&dir);
        let mut usage = Usage::open(Some(dir.clone()), &tz, now);
        usage.record(&[reading(1, 1_000, 0)], &tz, now, Weekday::Mon);
        assert!(usage.record(&[reading(1, 1_500, 0)], &tz, at(&tz, 14, 0, 5), Weekday::Mon).unwrap().ended_at_midnight());
        let _ = fs::remove_dir_all(dir);
    }
}
