//! The Capture page's record of connections. For each device whose
//! connections are recorded (the admin asked for it, or its HTTPS is
//! inspected): where each connection went, how it was decided, what it
//! carried and how it ended. Kept in the service's memory only, the newest
//! few thousand, whether a GUI is connected or not, so the page also shows
//! what came while it was closed; what changes goes to the GUI in batches a
//! few times a second, as the lookup log does. The opening bytes of each TCP
//! connection are kept too, for a file Wireshark opens ([`crate::pcap`]):
//! only what was recognised, an HTTPS opening as it came, or a web
//! request's head alone, the values of headers that carry passwords or
//! sign-ins turned into stars.

use std::{
    collections::{BTreeSet, VecDeque},
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::Engine as _;
use captun_core::{TargetAddr, time::now_millis};
use captun_engine::{Detected, FlowBytes, FlowRecord};
use captun_ipc::{CaptureBatch, CapturedFlow, Event, FlowState, HttpHead, PcapFile, TlsHello};
use tokio::time::{MissedTickBehavior, interval};

use crate::{
    hub::{Hub, lock},
    pcap::{self, Pcap},
};

/// How often what changed goes to the GUI, together.
const SEND_EVERY: Duration = Duration::from_millis(250);
/// Every how many of those open connections' byte counts are read again.
const COUNT_EVERY_TICKS: u32 = 4;
/// The most connections kept; past it the oldest are forgotten.
const KEPT: usize = 5_000;
/// The most they may take, openings included.
const KEPT_BYTES: usize = 24 << 20;
/// The most of one connection's opening kept: a ClientHello with
/// post-quantum keys, or a request head, fits.
const OPENING_KEPT: usize = 4 << 10;
/// The most one batch may take written out, so that it stays far below what
/// one message to the GUI may carry (`captun_ipc::MAX_FRAME_BYTES`); the
/// rest goes with the next.
const BATCH_BYTES: usize = 1 << 20;
/// The most the whole record may take in one answer, written out.
const ANSWER_BYTES: usize = 7 << 19;
/// The most a Wireshark file may take: in base64, still below what one
/// message carries.
const PCAP_BYTES: usize = 2 << 20;

/// One kept connection.
struct Kept {
    flow: CapturedFlow,
    /// The bytes it opened with, secrets starred.
    opening: Box<[u8]>,
    /// Where the engine counts what it carries, while it is relayed.
    bytes: Option<Arc<FlowBytes>>,
    /// What it takes: written out for the GUI, and its opening.
    size: usize,
}

impl Kept {
    fn new(flow: CapturedFlow, opening: Box<[u8]>) -> Self {
        let size = written_size(&flow) + opening.len();
        Self { flow, opening, bytes: None, size }
    }
}

#[derive(Default)]
struct Store {
    /// Which record this is: another one each time it starts over.
    run: u64,
    /// The record started over since the last batch: the next one says so,
    /// even with nothing in it.
    announce: bool,
    /// Oldest first; their ids rise.
    kept: VecDeque<Kept>,
    size: usize,
    /// Kept connections that changed since the last batch.
    changed: BTreeSet<u64>,
    /// Changed ones forgotten before they were sent, since the last batch.
    dropped: u32,
    next_id: u64,
}

impl Store {
    fn find(&mut self, id: u64) -> Option<&mut Kept> {
        let at = self.kept.binary_search_by_key(&id, |kept| kept.flow.id).ok()?;
        self.kept.get_mut(at)
    }

    /// Forgets the oldest while there are too many, or they take too much.
    fn trim(&mut self) {
        while self.kept.len() > KEPT || self.size > KEPT_BYTES {
            let Some(old) = self.kept.pop_front() else { break };
            self.size = self.size.saturating_sub(old.size);
            if self.changed.remove(&old.flow.id) {
                self.dropped = self.dropped.saturating_add(1);
            }
        }
    }
}

/// The record. The service has one; a recorded connection's own part
/// ([`Recorded`]) tells it how the connection goes.
pub(crate) struct Capture {
    store: Mutex<Store>,
}

impl Capture {
    /// An empty record, told apart from those of the service's earlier runs
    /// by the time it starts.
    pub(crate) fn new() -> Self {
        Self { store: Mutex::new(Store { run: now_millis(), ..Store::default() }) }
    }

    /// Keeps a new connection, with what it opened with when that was
    /// recognised: an HTTPS opening as it came, a web request's head alone
    /// (a body may hold a form's password) with its secrets starred, at most
    /// [`OPENING_KEPT`] bytes. Anything else might carry what should not be
    /// kept, so none of it is. Gives its id.
    pub(crate) fn add(&self, mut flow: CapturedFlow, opening: &[u8]) -> u64 {
        let recognised = if flow.http.is_some() {
            captun_sniff::head_without_secrets(opening).unwrap_or_default()
        } else if flow.tls.is_some() {
            opening.to_vec()
        } else {
            Vec::new()
        };
        let opening: Box<[u8]> = recognised[..recognised.len().min(OPENING_KEPT)].into();
        flow.opening = opening.len() as u32;
        let mut store = lock(&self.store);
        let id = store.next_id;
        store.next_id += 1;
        flow.id = id;
        let kept = Kept::new(flow, opening);
        store.size += kept.size;
        store.kept.push_back(kept);
        store.changed.insert(id);
        store.trim();
        id
    }

    /// Changes a kept connection; nothing when it is no longer kept.
    fn update(&self, id: u64, change: impl FnOnce(&mut Kept)) {
        let mut store = lock(&self.store);
        let Some(kept) = store.find(id) else { return };
        change(kept);
        let before = kept.size;
        kept.size = written_size(&kept.flow) + kept.opening.len();
        let after = kept.size;
        store.size = store.size - before + after;
        store.changed.insert(id);
        store.trim();
    }

    /// Reads open connections' byte counts again; those that carried
    /// anything since go with the next batch.
    fn count(&self) {
        let mut store = lock(&self.store);
        let Store { kept, changed, .. } = &mut *store;
        for kept in kept.iter_mut() {
            let Some(bytes) = &kept.bytes else { continue };
            let (sent, received) = (bytes.sent(), bytes.received());
            if (sent, received) != (kept.flow.sent, kept.flow.received) {
                (kept.flow.sent, kept.flow.received) = (sent, received);
                changed.insert(kept.flow.id);
            }
        }
    }

    /// What changed since the last batch, oldest first: as much as fits in
    /// [`BATCH_BYTES`], the rest left for the next. `None` when nothing did.
    fn take_batch(&self) -> Option<CaptureBatch> {
        let mut store = lock(&self.store);
        if store.changed.is_empty() && store.dropped == 0 && !store.announce {
            return None;
        }
        store.announce = false;
        let mut flows = Vec::new();
        let mut size = 0;
        let mut taken = Vec::new();
        for &id in &store.changed {
            let Ok(at) = store.kept.binary_search_by_key(&id, |kept| kept.flow.id) else {
                taken.push(id);
                continue;
            };
            let kept = &store.kept[at];
            let written = written_size(&kept.flow);
            if !flows.is_empty() && size + written > BATCH_BYTES {
                break;
            }
            size += written;
            flows.push(kept.flow.clone());
            taken.push(id);
        }
        for id in taken {
            store.changed.remove(&id);
        }
        Some(CaptureBatch { run: store.run, flows, dropped: std::mem::take(&mut store.dropped) })
    }

    /// Forgets what changed while no GUI listens: a GUI that connects asks
    /// for the whole record first.
    fn forget_changes(&self) {
        let mut store = lock(&self.store);
        store.changed.clear();
        store.dropped = 0;
        store.announce = false;
    }

    /// The record, oldest first: the newest that fit in one answer, and
    /// how many older ones were left out.
    pub(crate) fn all(&self) -> CaptureBatch {
        let store = lock(&self.store);
        let mut size = 0;
        let mut flows: Vec<CapturedFlow> = store
            .kept
            .iter()
            .rev()
            .take_while(|kept| {
                size += written_size(&kept.flow);
                size <= ANSWER_BYTES
            })
            .map(|kept| kept.flow.clone())
            .collect();
        flows.reverse();
        let dropped = u32::try_from(store.kept.len() - flows.len()).unwrap_or(u32::MAX);
        CaptureBatch { run: store.run, flows, dropped }
    }

    /// Forgets every connection: the record starts over as another one,
    /// which the next batch tells every GUI.
    pub(crate) fn clear(&self) {
        let mut store = lock(&self.store);
        let (next_id, run) = (store.next_id, now_millis().max(store.run + 1));
        *store = Store { run, announce: true, next_id, ..Store::default() };
    }

    /// A file for Wireshark of the openings of the connections `ids` (every
    /// one kept, when empty), in the order they came, as many as fit in
    /// [`PCAP_BYTES`].
    pub(crate) fn pcap(&self, ids: &[u64]) -> PcapFile {
        let store = lock(&self.store);
        let mut wanted: Vec<u64> = ids.to_vec();
        wanted.sort_unstable();
        wanted.dedup();
        let every = wanted.is_empty();
        let chosen: Vec<&Kept> = if every {
            store.kept.iter().filter(|kept| !kept.opening.is_empty()).collect()
        } else {
            wanted
                .iter()
                .filter_map(|id| store.kept.binary_search_by_key(id, |kept| kept.flow.id).ok())
                .map(|at| &store.kept[at])
                .filter(|kept| !kept.opening.is_empty())
                .collect()
        };
        let asked = if every { chosen.len() } else { wanted.len() };
        let mut file = Pcap::new();
        let mut flows = 0u32;
        for kept in chosen {
            let flow = &kept.flow;
            let opening = pcap::Opening {
                id: flow.id,
                at_ms: flow.at_ms,
                dial_ms: flow.dial_ms,
                device: flow.client_ip,
                destination: flow.host.parse::<IpAddr>().ok(),
                port: flow.port,
                bytes: &kept.opening,
                reset: flow.state == FlowState::Refused && flow.verdict == captun_ipc::RuleVerdict::Reject,
            };
            if file.len() + Pcap::cost(&opening) > PCAP_BYTES {
                break;
            }
            file.add(&opening);
            flows += 1;
        }
        let data = base64::engine::general_purpose::STANDARD.encode(file.finish());
        PcapFile { data, flows, left_out: u32::try_from(asked).unwrap_or(u32::MAX).saturating_sub(flows) }
    }
}

/// What the engine tells about one recorded connection, passed on to the
/// record.
pub(crate) struct Recorded {
    pub(crate) capture: Arc<Capture>,
    pub(crate) id: u64,
}

impl FlowRecord for Recorded {
    fn relaying(&self, dialed: Duration, bytes: Arc<FlowBytes>) {
        self.capture.update(self.id, |kept| {
            kept.flow.dial_ms = Some(u32::try_from(dialed.as_millis()).unwrap_or(u32::MAX));
            kept.bytes = Some(bytes);
        });
    }

    fn ended(&self, error: Option<&io::Error>) {
        let now = now_millis();
        self.capture.update(self.id, |kept| {
            let relayed = kept.bytes.is_some();
            if let Some(bytes) = kept.bytes.take() {
                (kept.flow.sent, kept.flow.received) = (bytes.sent(), bytes.received());
            }
            kept.flow.ended_ms = Some(now);
            let (state, how) = match error {
                None => (FlowState::Ended, None),
                Some(e) => {
                    let how = how_it_ended(e);
                    // Never relayed: the destination or the outbound could
                    // not be reached. Ended by the rules or settings since,
                    // or broken off: it worked until then.
                    let failed = !relayed && e.kind() != io::ErrorKind::ConnectionAborted && e.kind() != io::ErrorKind::Interrupted;
                    (if failed { FlowState::Failed } else { FlowState::Ended }, Some(how))
                }
            };
            kept.flow.state = state;
            kept.flow.error = how;
        });
    }
}

/// How a connection ended, in a few plain words.
fn how_it_ended(error: &io::Error) -> String {
    use io::ErrorKind::*;
    if captun_engine::is_dial_error(error) {
        return error.to_string();
    }
    match error.kind() {
        ConnectionReset => "broken off by one side (reset)".to_owned(),
        BrokenPipe | UnexpectedEof | NotConnected => "one side went away".to_owned(),
        TimedOut => "no answer in time".to_owned(),
        Interrupted => "stopped with the service".to_owned(),
        // The engine's own words: ended so new settings apply, and so on.
        _ => error.to_string(),
    }
}

/// Sends what changed among the recorded connections a few times a second
/// while a GUI is connected, and reads open connections' byte counts again
/// once a second.
pub(crate) async fn run(hub: Arc<Hub>) {
    let mut tick = interval(SEND_EVERY);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ticks = 0u32;
    loop {
        tick.tick().await;
        ticks = ticks.wrapping_add(1);
        let capture = &hub.capture;
        if ticks.is_multiple_of(COUNT_EVERY_TICKS) {
            capture.count();
        }
        if !hub.has_listeners() {
            capture.forget_changes();
        } else if let Some(batch) = capture.take_batch() {
            hub.emit(Event::Capture(batch));
        }
    }
}

/// What a connection's opening was recognised as, for the GUI: the HTTPS
/// opening's names, or the HTTP request's head, its secrets left out.
pub(crate) fn opening_parts(detected: Option<&Detected>, bytes: &[u8]) -> (Option<TlsHello>, Option<HttpHead>) {
    match detected {
        Some(Detected::Tls(hello)) => {
            (Some(TlsHello { sni: hello.sni.clone(), alpn: hello.alpn.clone(), ech: hello.ech }), None)
        }
        Some(Detected::Http(head)) => (
            None,
            Some(HttpHead {
                method: head.method.clone(),
                path: head.path.clone(),
                host: head.host.clone(),
                headers: captun_sniff::request_headers(bytes).unwrap_or_default(),
            }),
        ),
        None => (None, None),
    }
}

/// Where a flow went, as the GUI shows it: an address (IPv4 as such), or
/// the name given a proxy; and the port.
pub(crate) fn host_and_port(destination: &TargetAddr) -> (String, u16) {
    match destination {
        TargetAddr::Ip(addr) => (addr.ip().to_canonical().to_string(), addr.port()),
        TargetAddr::Domain(name, port) => (name.clone(), *port),
    }
}

/// What `flow` takes written out for the GUI, or a little more, never less:
/// its texts as JSON writes them (a control character takes six bytes),
/// and room for the rest.
fn written_size(flow: &CapturedFlow) -> usize {
    /// Field names, numbers, addresses and the other short values.
    const REST: usize = 640;
    let text = |text: &str| {
        8 + text
            .bytes()
            .map(|b| match b {
                b'"' | b'\\' => 2,
                0..=0x1f => 6,
                _ => 1,
            })
            .sum::<usize>()
    };
    let optional = |value: &Option<String>| value.as_deref().map_or(0, text);
    let tls = flow.tls.as_ref().map_or(0, |tls| optional(&tls.sni) + tls.alpn.iter().map(|p| text(p)).sum::<usize>());
    let http = flow.http.as_ref().map_or(0, |http| {
        text(&http.method)
            + text(&http.path)
            + optional(&http.host)
            + http.headers.iter().map(|(name, value)| text(name) + text(value)).sum::<usize>()
    });
    REST + text(&flow.host)
        + optional(&flow.name)
        + optional(&flow.reason)
        + optional(&flow.rule)
        + flow.outbound.as_ref().map_or(0, |o| text(o.as_str()))
        + optional(&flow.error)
        + tls
        + http
}

#[cfg(test)]
mod tests {
    use captun_core::config::Protocol;
    use captun_engine::Direction;
    use captun_ipc::{NameSource, RuleVerdict};

    use super::*;

    fn flow(host: &str) -> CapturedFlow {
        CapturedFlow {
            id: 0,
            at_ms: 1_000,
            client: Some("02:00:00:00:00:01".parse().unwrap()),
            client_ip: "192.168.137.20".parse().unwrap(),
            protocol: Protocol::Tcp,
            host: host.to_owned(),
            port: 443,
            name: Some("example.org".to_owned()),
            name_from: Some(NameSource::Tls),
            tls: None,
            http: None,
            verdict: RuleVerdict::Allow,
            reason: None,
            rule: None,
            outbound: None,
            state: FlowState::Open,
            dial_ms: None,
            ended_ms: None,
            sent: 0,
            received: 0,
            error: None,
            opening: 0,
        }
    }

    fn hello(host: &str) -> CapturedFlow {
        CapturedFlow { tls: Some(TlsHello { sni: Some("example.org".into()), alpn: vec![], ech: false }), ..flow(host) }
    }

    fn web(host: &str) -> CapturedFlow {
        CapturedFlow { http: Some(HttpHead { method: "GET".into(), path: "/".into(), host: None, headers: vec![] }), ..flow(host) }
    }

    #[test]
    fn only_a_recognised_opening_is_kept() {
        let capture = Capture::new();
        let kept = |id: u64| lock(&capture.store).find(id).map(|k| k.opening.to_vec()).unwrap();
        let tls = capture.add(hello("10.0.0.1"), b"\x16\x03\x01hello");
        let form = capture.add(web("10.0.0.2"), b"POST /in HTTP/1.1\r\nHost: a\r\n\r\npassword=hunter2");
        let other = capture.add(flow("10.0.0.3"), b"SECRET-TOKEN 42\r\n");
        assert_eq!(kept(tls), b"\x16\x03\x01hello");
        assert_eq!(kept(form), b"POST /in HTTP/1.1\r\nHost: a\r\n\r\n");
        assert!(kept(other).is_empty());
        let big = capture.add(hello("10.0.0.4"), &[0x16; 9000]);
        assert_eq!(kept(big).len(), OPENING_KEPT);
        let all = capture.all();
        assert_eq!(all.flows.iter().map(|f| f.opening).collect::<Vec<_>>(), [8, 30, 0, OPENING_KEPT as u32]);
    }

    #[test]
    fn a_connection_is_sent_as_it_goes_and_ends() {
        let capture = Arc::new(Capture::new());
        let id = capture.add(hello("93.184.215.14"), b"\x16\x03\x01hello");
        let batch = capture.take_batch().unwrap();
        assert_eq!(batch.flows.len(), 1);
        assert_eq!((batch.flows[0].id, batch.flows[0].state, batch.flows[0].opening), (id, FlowState::Open, 8));
        assert!(capture.take_batch().is_none(), "nothing changed since");

        let recorded = Recorded { capture: capture.clone(), id };
        let bytes = Arc::new(FlowBytes::default());
        recorded.relaying(Duration::from_millis(42), bytes.clone());
        assert_eq!(capture.take_batch().unwrap().flows[0].dial_ms, Some(42));

        // Byte counts are read again now and then, and sent when they moved.
        bytes.add(Direction::Up, 1_000);
        bytes.add(Direction::Down, 50_000);
        capture.count();
        let counted = capture.take_batch().unwrap();
        assert_eq!((counted.flows[0].sent, counted.flows[0].received), (1_000, 50_000));
        capture.count();
        assert!(capture.take_batch().is_none());

        recorded.ended(None);
        let ended = &capture.take_batch().unwrap().flows[0];
        assert_eq!(ended.state, FlowState::Ended);
        assert!(ended.ended_ms.is_some() && ended.error.is_none());
        // Ended, it no longer counts.
        bytes.add(Direction::Up, 5);
        capture.count();
        assert!(capture.take_batch().is_none());
        assert_eq!(capture.all().flows.len(), 1);
    }

    #[test]
    fn how_a_connection_ends_is_told_plainly() {
        let capture = Arc::new(Capture::new());
        let ended = |relayed: bool, error: io::Error| {
            let id = capture.add(flow("10.0.0.9"), b"");
            let recorded = Recorded { capture: capture.clone(), id };
            if relayed {
                recorded.relaying(Duration::ZERO, Arc::new(FlowBytes::default()));
            }
            recorded.ended(Some(&error));
            let all = capture.all();
            let last = all.flows.last().unwrap();
            (last.state, last.error.clone().unwrap())
        };
        assert_eq!(
            ended(false, io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused")),
            (FlowState::Failed, "connection refused".to_owned())
        );
        assert_eq!(
            ended(true, io::Error::new(io::ErrorKind::ConnectionReset, "os error 10054")),
            (FlowState::Ended, "broken off by one side (reset)".to_owned())
        );
        assert_eq!(
            ended(false, io::Error::new(io::ErrorKind::ConnectionAborted, "ended so new settings apply")),
            (FlowState::Ended, "ended so new settings apply".to_owned())
        );
        assert_eq!(
            ended(true, io::Error::new(io::ErrorKind::Interrupted, "stopped")),
            (FlowState::Ended, "stopped with the service".to_owned())
        );
    }

    #[test]
    fn the_record_keeps_the_newest_and_counts_what_was_never_sent() {
        let capture = Capture::new();
        for i in 0..KEPT + 10 {
            capture.add(flow(&format!("10.0.{}.{}", i / 256, i % 256)), b"");
        }
        let kept: Vec<u64> = lock(&capture.store).kept.iter().map(|kept| kept.flow.id).collect();
        assert_eq!(kept.len(), KEPT);
        assert_eq!(kept[0], 10, "the oldest went first");
        // A full record of ordinary connections fits in one answer.
        let all = capture.all();
        assert_eq!((all.flows.len(), all.dropped), (KEPT, 0));
        assert_eq!(all.flows.last().unwrap().id, (KEPT + 9) as u64);
        // The ten forgotten before any batch went are counted in the next.
        let mut sent = 0;
        let mut dropped = 0;
        while let Some(batch) = capture.take_batch() {
            sent += batch.flows.len();
            dropped += batch.dropped;
        }
        assert_eq!((sent, dropped), (KEPT, 10));
        // Cleared, it starts over as another record, which the next batch
        // says even with nothing in it; ids never come back.
        let run = capture.all().run;
        capture.clear();
        let cleared = capture.all();
        assert!(cleared.flows.is_empty() && cleared.run > run);
        let told = capture.take_batch().expect("the start over is told");
        assert_eq!((told.run, told.flows.len()), (cleared.run, 0));
        assert!(capture.take_batch().is_none());
        assert_eq!(capture.add(flow("10.9.9.9"), b""), (KEPT + 10) as u64);
    }

    #[test]
    fn one_answer_holds_the_newest_that_fit() {
        let capture = Capture::new();
        let mut big = flow("10.0.0.1");
        big.error = Some("x".repeat(100 << 10));
        for _ in 0..40 {
            capture.add(big.clone(), b"");
        }
        let all = capture.all();
        let written: usize = all.flows.iter().map(written_size).sum();
        assert!(written <= ANSWER_BYTES && written + written_size(&big) > ANSWER_BYTES);
        assert_eq!(all.flows.len() + all.dropped as usize, 40);
        assert_eq!(all.flows.last().unwrap().id, 39, "the newest are the ones kept");
    }

    #[test]
    fn a_batch_stays_small_and_the_rest_follows() {
        let capture = Capture::new();
        let mut big = flow("10.0.0.1");
        big.error = Some("x".repeat(300 << 10));
        for _ in 0..8 {
            capture.add(big.clone(), b"");
        }
        let mut batches = Vec::new();
        while let Some(batch) = capture.take_batch() {
            assert!(batch.flows.iter().map(written_size).sum::<usize>() <= BATCH_BYTES);
            batches.push(batch.flows.len());
        }
        assert_eq!(batches.iter().sum::<usize>(), 8);
        assert!(batches.len() >= 3, "{batches:?}");
        let line = serde_json::to_string(&Event::Capture(CaptureBatch { run: u64::MAX, flows: vec![big.clone()], dropped: 0 })).unwrap();
        assert!(line.len() <= written_size(&big) + 64, "{} > {}", line.len(), written_size(&big));
    }

    #[test]
    fn secrets_never_reach_the_record() {
        let capture = Capture::new();
        let head = b"GET /inbox HTTP/1.1\r\nHost: mail.example\r\nCookie: session=abc123\r\n\r\n";
        let captun_sniff::Sniff::Found(detected) = captun_sniff::sniff(head) else { panic!("not HTTP") };
        let (tls, http) = opening_parts(Some(&detected), head);
        assert!(tls.is_none());
        let http = http.unwrap();
        assert_eq!((http.method.as_str(), http.path.as_str()), ("GET", "/inbox"));
        assert!(http.headers.contains(&("Cookie".to_owned(), captun_sniff::LEFT_OUT.to_owned())));
        let mut entry = flow("10.0.0.5");
        entry.http = Some(http);
        capture.add(entry, &[&head[..], b"{\"password\":\"hunter2\"}"].concat());
        let file = capture.pcap(&[]);
        assert_eq!((file.flows, file.left_out), (1, 0));
        let bytes = base64::engine::general_purpose::STANDARD.decode(file.data).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        let starred = format!("Cookie: {}\r\n", "*".repeat("session=abc123".len()));
        assert!(text.contains(&starred), "{text}");
        assert!(!text.contains("abc123") && !text.contains("hunter2"));
    }

    #[test]
    fn a_wireshark_file_takes_the_connections_asked_for() {
        let capture = Capture::new();
        let with = capture.add(web("10.0.0.1"), b"GET / HTTP/1.1\r\n\r\n");
        let udp = capture.add(CapturedFlow { protocol: Protocol::Udp, ..flow("10.0.0.2") }, b"");
        let file = capture.pcap(&[with, udp, 999]);
        assert_eq!((file.flows, file.left_out), (1, 2), "UDP has no opening; 999 is not kept");
        assert_eq!(capture.pcap(&[]).flows, 1);
    }

    #[tokio::test]
    async fn the_service_sends_batches_while_listened_to_and_answers_for_the_record() {
        use captun_ipc::{Request, Response};
        use tokio::sync::broadcast;

        let (events, _) = broadcast::channel(64);
        let hub = Hub::new(None, captun_core::Config::default(), captun_platform::default_backend(), events, None);
        let task = tokio::spawn(run(hub.clone()));
        // Nobody listening: what changes is forgotten, and kept all the same.
        hub.capture.add(web("10.0.0.1"), b"GET / HTTP/1.1\r\n\r\n");
        tokio::time::sleep(3 * SEND_EVERY).await;
        let mut heard = hub.subscribe();
        let id = hub.capture.add(flow("10.0.0.2"), b"");
        let batch = loop {
            match tokio::time::timeout(Duration::from_secs(5), heard.recv()).await.expect("a batch in time") {
                Ok(Event::Capture(batch)) => break batch,
                _ => continue,
            }
        };
        assert_eq!(batch.flows.iter().map(|f| f.id).collect::<Vec<_>>(), [id], "only what changed while heard");

        // The whole record, a Wireshark file of it, and a clear that says so.
        let Ok(Response::Capture(all)) = hub.handle(Request::GetCapture).await else { panic!("no record") };
        assert_eq!((all.flows.len(), all.run), (2, batch.run));
        let Ok(Response::Pcap(file)) = hub.handle(Request::CapturePcap { ids: vec![] }).await else { panic!("no file") };
        assert_eq!((file.flows, file.left_out), (1, 0), "the one with an opening");
        assert!(matches!(hub.handle(Request::ClearCapture).await, Ok(Response::Ok)));
        let told = loop {
            match tokio::time::timeout(Duration::from_secs(5), heard.recv()).await.expect("told in time") {
                Ok(Event::Capture(batch)) => break batch,
                _ => continue,
            }
        };
        assert!(told.flows.is_empty() && told.run > batch.run, "{told:?}");
        task.abort();
    }

    #[test]
    fn where_a_flow_went() {
        let v4: TargetAddr = TargetAddr::Ip("[::ffff:10.0.0.1]:443".parse().unwrap());
        assert_eq!(host_and_port(&v4), ("10.0.0.1".to_owned(), 443));
        assert_eq!(host_and_port(&TargetAddr::Domain("example.org".into(), 80)), ("example.org".to_owned(), 80));
    }
}
