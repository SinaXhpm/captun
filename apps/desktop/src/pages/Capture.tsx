import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { ArrowDown, ChevronDown, ChevronUp, Download, Pause, Play, Plus, Radar, Search, Trash2, X } from "lucide-react";
import { api, errorMessage, isWeb } from "../api";
import { deviceAddress, deviceName, egressLabel, profileFor } from "../configUtils";
import { csvText } from "../csv";
import { EmptyState, Pill } from "../components/Form";
import { MenuButton, type MenuItem } from "../components/Menu";
import { ConfirmDialog, Modal } from "../components/Modal";
import { useToast } from "../components/Toast";
import { formatBytes, formatDuration, formatTime } from "../format";
import { useInterval } from "../hooks";
import { useCapture, useClients, useServiceCore } from "../service";
import type { CapturedFlow, ClientView, Config, NameSource } from "../types";

/** One row's height in pixels: the list draws only the rows in view. */
const ROW = 30;
/** Rows drawn past each edge of the view, so a quick scroll shows no gap. */
const OVERSCAN = 10;

type Kind = "secure" | "web" | "tcp" | "udp";
type KindFilter = "all" | Kind;
type ResultFilter = "all" | "through" | "stopped" | "failed" | "open";

const KIND_CHOICES: { id: KindFilter; label: string }[] = [
  { id: "all", label: "Any kind" },
  { id: "secure", label: "HTTPS (secure)" },
  { id: "web", label: "HTTP (not secure)" },
  { id: "tcp", label: "Other TCP" },
  { id: "udp", label: "UDP (games, calls)" },
];

const RESULT_CHOICES: { id: ResultFilter; label: string }[] = [
  { id: "all", label: "Any result" },
  { id: "through", label: "Let through" },
  { id: "stopped", label: "Stopped" },
  { id: "failed", label: "Failed" },
  { id: "open", label: "Still open" },
];

const NAME_FROM: Record<NameSource, string> = {
  tls: "from its HTTPS opening",
  http: "from its web request",
  proxy: "asked for by name (phone on USB)",
  lookup: "looked up by the device just before",
};

function kindOf(f: CapturedFlow): Kind {
  if (f.protocol === "udp") return "udp";
  if (f.tls) return "secure";
  if (f.http) return "web";
  return "tcp";
}

function kindLabel(f: CapturedFlow): string {
  switch (kindOf(f)) {
    case "secure":
      return f.port === 443 ? "HTTPS" : "TLS";
    case "web":
      return "HTTP";
    case "tcp":
      return "TCP";
    case "udp":
      return f.port === 443 ? "QUIC" : "UDP";
  }
}

type Tone = "ok" | "warn" | "danger" | "muted" | "accent";

/** What became of a connection, in a word, with its colour and the reason as a hint. */
function resultOf(f: CapturedFlow): { label: string; tone: Tone; hint?: string } {
  switch (f.state) {
    case "refused":
      return { label: f.verdict === "reject" ? "Refused" : "Blocked", tone: "danger", hint: f.reason ?? undefined };
    case "failed":
      return { label: "Failed", tone: "warn", hint: f.error ?? undefined };
    case "open":
      return { label: "Open", tone: "ok" };
    case "ended":
      return { label: "Closed", tone: "muted", hint: f.error ?? undefined };
  }
}

/** The website if known, else the address it went to. */
function siteOf(f: CapturedFlow): string {
  return f.name ?? f.host;
}

/** The port, when it is not the usual one for the kind of connection. */
function unusualPort(f: CapturedFlow): string {
  const usual = kindOf(f) === "web" ? 80 : 443;
  return f.port === usual ? "" : `:${f.port}`;
}

const ALPN: Record<string, string> = { h2: "HTTP/2", h3: "HTTP/3", "http/1.1": "HTTP/1.1", "http/1.0": "HTTP/1.0" };

/** A protocol offered in an HTTPS opening, in the words people know it by. */
function alpnLabel(p: string): string {
  return ALPN[p] ?? p;
}

/** Local date and time to the millisecond, for files. */
function stamp(ms: number): string {
  const d = new Date(ms);
  const two = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}.${String(d.getMilliseconds()).padStart(3, "0")}`;
}

/** How many of `rows` (ids rising) come before `id`. */
function countBefore(rows: CapturedFlow[], id: number): number {
  let lo = 0;
  let hi = rows.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (rows[mid]!.id < id) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** Whether a device's connections are recorded: asked for, or its HTTPS is inspected. */
function isRecorded(c: ClientView, config: Config): boolean {
  return !!c.capture || (config.tls_inspection.enabled && c.inspect_tls && c.tls_consented);
}

/** What a filter's words are looked for in. Flows never change in place, so it is kept per flow. */
const HAYSTACK = new WeakMap<CapturedFlow, string>();
function haystack(f: CapturedFlow): string {
  let text = HAYSTACK.get(f);
  if (text === undefined) {
    text = [
      f.name,
      f.host,
      `${f.host}:${f.port}`,
      String(f.port),
      f.client,
      f.client_ip,
      f.protocol,
      kindLabel(f),
      f.tls?.sni,
      f.http?.method,
      f.http?.path,
      f.outbound,
      f.rule,
      f.reason,
      f.error,
      resultOf(f).label,
    ]
      .filter(Boolean)
      .join("\n")
      .toLowerCase();
    HAYSTACK.set(f, text);
  }
  return text;
}

export function Capture() {
  const { config, saveClient } = useServiceCore();
  const clients = useClients();
  const { flows, dropped, clear } = useCapture();
  const toast = useToast();
  const [query, setQuery] = useState("");
  const [device, setDevice] = useState("");
  const [kind, setKind] = useState<KindFilter>("all");
  const [result, setResult] = useState<ResultFilter>("all");
  const [frozen, setFrozen] = useState<CapturedFlow[] | null>(null);
  const [openId, setOpenId] = useState<number | null>(null);
  const [clearing, setClearing] = useState(false);

  const names = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of config?.client ?? []) if (p.alias) map.set(p.mac, p.alias);
    for (const c of clients) map.set(c.mac, deviceName(c));
    return map;
  }, [clients, config?.client]);
  const nameOf = useCallback((f: CapturedFlow) => (f.client ? (names.get(f.client) ?? f.client) : f.client_ip), [names]);
  const outboundOf = useCallback((id: string) => egressLabel(config, id), [config]);

  const source = frozen ?? flows;
  const rows = useMemo(() => {
    const words = query.trim().toLowerCase();
    if (!words && !device && kind === "all" && result === "all") return source;
    return source.filter((f) => {
      if (device && f.client !== device) return false;
      if (kind !== "all" && kindOf(f) !== kind) return false;
      if (result === "through" && f.verdict !== "allow") return false;
      if (result === "stopped" && f.state !== "refused") return false;
      if (result === "failed" && f.state !== "failed") return false;
      if (result === "open" && f.state !== "open") return false;
      return !words || haystack(f).includes(words) || nameOf(f).toLowerCase().includes(words);
    });
  }, [source, query, device, kind, result, nameOf]);

  if (!config) return <EmptyState icon={Radar} title="Loading…" />;

  const recorded = clients.filter((c) => isRecorded(c, config));
  const seenDevices = [...new Set(source.map((f) => f.client).filter((m): m is string => !!m))];
  const deviceChoices = [...new Set([...recorded.map((c) => c.mac), ...seenDevices])].sort((a, b) =>
    (names.get(a) ?? a).localeCompare(names.get(b) ?? b),
  );
  const newSincePause = frozen ? flows.length - countBefore(flows, (frozen[frozen.length - 1]?.id ?? -1) + 1) : 0;
  const filtered = rows.length !== source.length;

  const record = (c: ClientView, on: boolean) =>
    void saveClient(
      { ...profileFor(config, c), capture: on },
      on ? `Recording the connections of ${deviceName(c)}` : `No longer recording ${deviceName(c)}`,
    );

  const save = async (what: string, text: string, kind: "csv" | "json" | "pcap", detail?: string) => {
    const path = await api.saveExport(`Captun capture ${stamp(Date.now()).slice(0, 16).replace(":", "-")}${what}`, text, kind);
    const file = path.split(/[\\/]/).pop() ?? path;
    const message = detail ? `${file} · ${detail}` : file;
    if (isWeb) toast.success("Downloaded", message);
    else toast.success("Saved in Downloads", message, { label: "Show in folder", run: () => void api.showExport().catch(() => undefined) });
  };
  const exportAs = async (format: "csv" | "json" | "pcap") => {
    try {
      if (format === "csv") await save("", captureCsv(rows, nameOf, config), "csv");
      else if (format === "json") await save("", captureJson(rows, nameOf), "json");
      else {
        const ids = rows.filter((f) => f.opening > 0).map((f) => f.id);
        if (ids.length === 0) {
          toast.error(
            "Nothing to save for Wireshark",
            "Only TCP connections whose device spoke first (HTTPS, web pages) have an opening to save.",
          );
          return;
        }
        const file = await api.capturePcap(ids);
        const left = file.left_out > 0 ? `${file.left_out.toLocaleString()} left out: no longer kept, or past what one file holds.` : undefined;
        await save(" for Wireshark", file.data, "pcap", left);
      }
    } catch (e) {
      toast.error("Could not export the connections", errorMessage(e));
    }
  };
  const saveOne = async (f: CapturedFlow) => {
    try {
      const file = await api.capturePcap([f.id]);
      if (file.flows === 0) {
        toast.error("Nothing to save for Wireshark", "The service no longer keeps this connection's opening.");
        return;
      }
      await save(` ${siteOf(f).replace(/[^\w.-]+/g, "-")}`, file.data, "pcap");
    } catch (e) {
      toast.error("Could not save the connection", errorMessage(e));
    }
  };
  const exportItems: MenuItem[] = [
    { label: "Spreadsheet (CSV)", onPick: () => void exportAs("csv") },
    { label: "JSON", onPick: () => void exportAs("json") },
    { label: "Wireshark file (.pcap)", onPick: () => void exportAs("pcap") },
  ];

  if (recorded.length === 0 && flows.length === 0) {
    return (
      <div className="page">
        <EmptyState icon={Radar} title="See what a device connects to" action={<RecordMenu clients={clients} config={config} onPick={(c) => record(c, true)} />}>
          Pick a device to record. Each website and app connection it opens shows here as it happens: where it went, whether it was
          let through, and how much it carried. Kept in this computer's memory only.
        </EmptyState>
      </div>
    );
  }

  return (
    <div className="page capture-page">
      <div className="capture-bar">
        <div className="capture-recording" role="group" aria-label="Devices being recorded">
          <span className="capture-recording-label">
            <Radar size={14} aria-hidden="true" /> Recording
          </span>
          {recorded.length === 0 && <span className="muted">no device</span>}
          {recorded.map((c) => (
            <span key={c.mac} className="capture-chip" title={deviceAddress(c) ?? c.mac}>
              {deviceName(c)}
              {c.capture ? (
                <button className="capture-chip-remove" aria-label={`Stop recording ${deviceName(c)}`} title="Stop recording" onClick={() => record(c, false)}>
                  <X size={12} aria-hidden="true" />
                </button>
              ) : (
                <span className="capture-chip-note" title="Its HTTPS is inspected, which records its connections too.">
                  HTTPS inspected
                </span>
              )}
            </span>
          ))}
          <RecordMenu clients={clients} config={config} onPick={(c) => record(c, true)} compact />
        </div>
        <div className="capture-actions">
          <button className="button" onClick={() => setFrozen(frozen ? null : flows)} aria-pressed={!!frozen}>
            {frozen ? <Play size={14} aria-hidden="true" /> : <Pause size={14} aria-hidden="true" />}
            {frozen ? (newSincePause > 0 ? `Resume (${newSincePause.toLocaleString()} new)` : "Resume") : "Pause"}
          </button>
          <MenuButton icon={Download} label="Export the connections shown" title="Export the connections shown" items={exportItems} />
          <button className="icon-button" aria-label="Clear the list" title="Clear the list" onClick={() => setClearing(true)} disabled={flows.length === 0}>
            <Trash2 size={14} aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className="capture-filters">
        <label className="search">
          <Search size={14} aria-hidden="true" />
          <input placeholder="Website or address" aria-label="Filter connections" value={query} onChange={(e) => setQuery(e.target.value)} />
          {query && (
            <button className="icon-button search-clear" aria-label="Clear the filter" onClick={() => setQuery("")}>
              <X size={12} aria-hidden="true" />
            </button>
          )}
        </label>
        <select aria-label="Device" value={device} onChange={(e) => setDevice(e.target.value)}>
          <option value="">Every device</option>
          {deviceChoices.map((mac) => (
            <option key={mac} value={mac}>
              {names.get(mac) ?? mac}
            </option>
          ))}
        </select>
        <select aria-label="Kind of connection" value={kind} onChange={(e) => setKind(e.target.value as KindFilter)}>
          {KIND_CHOICES.map((c) => (
            <option key={c.id} value={c.id}>
              {c.label}
            </option>
          ))}
        </select>
        <select aria-label="Result" value={result} onChange={(e) => setResult(e.target.value as ResultFilter)}>
          {RESULT_CHOICES.map((c) => (
            <option key={c.id} value={c.id}>
              {c.label}
            </option>
          ))}
        </select>
      </div>

      {dropped > 0 && (
        <div className="inline-alert">
          {dropped === 1 ? "1 connection was" : `${dropped.toLocaleString()} connections were`} not shown because too many came at once.
        </div>
      )}

      <FlowTable rows={rows} nameOf={nameOf} outboundOf={outboundOf} onOpen={setOpenId} live={!frozen} empty={source.length === 0 ? "No connections yet. They show here as the device opens them." : "No connection fits the filter."} />

      <div className="capture-status" aria-live="off">
        <span>
          {filtered ? `${rows.length.toLocaleString()} of ${source.length.toLocaleString()} connections` : `${source.length.toLocaleString()} connections`}
        </span>
        <span className={frozen ? "capture-live capture-live-paused" : "capture-live"}>
          <span className={frozen ? "dot dot-off" : "dot dot-ok"} aria-hidden="true" />
          {frozen ? "Paused" : "Live"}
        </span>
      </div>

      {openId !== null && (
        <FlowDetails
          id={openId}
          rows={rows}
          all={flows}
          nameOf={nameOf}
          config={config}
          onMove={setOpenId}
          onClose={() => setOpenId(null)}
          onSave={(f) => void saveOne(f)}
        />
      )}
      {clearing && (
        <ConfirmDialog
          title="Clear the list?"
          confirmLabel="Clear"
          danger
          onCancel={() => setClearing(false)}
          onConfirm={() => {
            setClearing(false);
            setFrozen(null);
            clear().catch((e: unknown) => toast.error("Could not clear the list", errorMessage(e)));
          }}
        >
          Every recorded connection is forgotten, in every window and browser showing them. Devices stay recorded: new connections show
          as they come.
        </ConfirmDialog>
      )}
    </div>
  );
}

/** A button that starts recording one more device, picked from a short list. */
function RecordMenu({ clients, config, onPick, compact }: { clients: ClientView[]; config: Config; onPick: (c: ClientView) => void; compact?: boolean }) {
  const others = clients.filter((c) => !isRecorded(c, config)).sort((a, b) => deviceName(a).localeCompare(deviceName(b)));
  if (others.length === 0) {
    return compact ? null : <p className="muted">No devices yet: start sharing and connect one.</p>;
  }
  const repeated = new Set(others.map(deviceName).filter((n, i, all) => all.indexOf(n) !== i));
  const items = others.map((c) => ({
    label: repeated.has(deviceName(c)) ? `${deviceName(c)} (${deviceAddress(c) ?? c.mac})` : deviceName(c),
    onPick: () => onPick(c),
  }));
  return compact ? (
    <MenuButton icon={Plus} label="Record another device" title="Record another device" items={items} align="start" />
  ) : (
    <MenuButton icon={Plus} label="Record a device" text="Record a device" items={items} align="start" />
  );
}

interface FlowTableProps {
  rows: CapturedFlow[];
  nameOf: (f: CapturedFlow) => string;
  outboundOf: (id: string) => string;
  onOpen: (id: number) => void;
  /** New rows still come: the list keeps to the newest while it is at the bottom. */
  live: boolean;
  empty: string;
}

/**
 * The connections, oldest at the top. Only the rows in view are drawn. While
 * the list is scrolled to the bottom it stays there as new rows come; scrolled
 * up, it holds still (rows dropped off the top do not move it) and a button
 * says how many came since.
 */
function FlowTable({ rows, nameOf, outboundOf, onOpen, live, empty }: FlowTableProps) {
  const box = useRef<HTMLDivElement>(null);
  const [view, setView] = useState({ top: 0, height: 360 });
  const stick = useRef(true);
  // Empty at first, so the list opens at its newest rows.
  const before = useRef<CapturedFlow[]>([]);
  const [unseen, setUnseen] = useState(0);
  const [focusAt, setFocusAt] = useState<number | null>(null);
  /** The keyboard moved to a row: focus it once it is drawn. */
  const wantFocus = useRef(false);

  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const measure = () => setView({ top: el.scrollTop, height: el.clientHeight });
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // Keeps to the bottom, or keeps the rows in view where they are.
  useLayoutEffect(() => {
    const el = box.current;
    const old = before.current;
    before.current = rows;
    if (!el || old === rows) return;
    if (stick.current) {
      el.scrollTop = el.scrollHeight;
      // Drawn before the screen is: no blank frame before the scroll event.
      setView({ top: el.scrollTop, height: el.clientHeight });
      return;
    }
    const first = rows[0];
    const lastOld = old[old.length - 1];
    if (first && old.length > 0) {
      const goneOffTop = countBefore(old, first.id);
      if (goneOffTop > 0) el.scrollTop = Math.max(0, el.scrollTop - goneOffTop * ROW);
    }
    const added = lastOld ? rows.length - countBefore(rows, lastOld.id + 1) : rows.length;
    if (added > 0) setUnseen((n) => n + added);
  }, [rows]);

  const toBottom = () => {
    const el = box.current;
    if (!el) return;
    stick.current = true;
    setUnseen(0);
    el.scrollTop = el.scrollHeight;
    setView({ top: el.scrollTop, height: el.clientHeight });
  };

  const onScroll = () => {
    const el = box.current;
    if (!el) return;
    stick.current = el.scrollTop + el.clientHeight >= el.scrollHeight - ROW / 2;
    if (stick.current) setUnseen(0);
    setView({ top: el.scrollTop, height: el.clientHeight });
  };

  // The keyboard moves between rows; the one moved to is brought into view.
  useEffect(() => {
    if (focusAt === null || !wantFocus.current) return;
    const row = box.current?.querySelector<HTMLElement>(`[data-row="${focusAt}"]`);
    if (!row) return;
    wantFocus.current = false;
    row.focus({ preventScroll: true });
  }, [focusAt, view]);
  const move = (at: number) => {
    const el = box.current;
    if (!el || rows.length === 0) return;
    const to = Math.min(rows.length - 1, Math.max(0, at));
    const top = to * ROW;
    const head = el.querySelector<HTMLElement>(".capture-head")?.offsetHeight ?? 0;
    if (top < el.scrollTop) el.scrollTop = top;
    else if (top + ROW + head > el.scrollTop + el.clientHeight) el.scrollTop = top + ROW + head - el.clientHeight;
    wantFocus.current = true;
    setFocusAt(to);
    setView({ top: el.scrollTop, height: el.clientHeight });
  };
  const keys = (e: KeyboardEvent<HTMLDivElement>, at: number, id: number) => {
    const page = Math.max(1, Math.floor(view.height / ROW) - 1);
    const steps: Record<string, number> = { ArrowDown: at + 1, ArrowUp: at - 1, PageDown: at + page, PageUp: at - page, Home: 0, End: rows.length - 1 };
    const to = steps[e.key];
    if (to !== undefined) {
      e.preventDefault();
      move(to);
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      onOpen(id);
    }
  };
  // The same handler on every redraw, so rows already drawn need not redraw.
  const latestKeys = useRef(keys);
  latestKeys.current = keys;
  const onKey = useCallback((e: KeyboardEvent<HTMLDivElement>, at: number, id: number) => latestKeys.current(e, at, id), []);

  const first = Math.max(0, Math.floor(view.top / ROW) - OVERSCAN);
  const last = Math.min(rows.length, Math.ceil((view.top + view.height) / ROW) + OVERSCAN);
  // One row takes Tab: the one last moved to while it is drawn, else the last one in view.
  const tabbable = focusAt !== null && focusAt >= first && focusAt < last ? focusAt : Math.max(first, Math.min(rows.length, Math.ceil((view.top + view.height) / ROW)) - 1);

  return (
    <div className="capture-table">
      <div className="capture-list" ref={box} onScroll={onScroll} role="table" aria-label="Recorded connections" aria-rowcount={rows.length + 1}>
        <div className="capture-head capture-cols" role="row" aria-rowindex={1}>
          <span role="columnheader">Time</span>
          <span role="columnheader" className="capture-col-device">
            Device
          </span>
          <span role="columnheader">Website</span>
          <span role="columnheader" className="capture-col-wide">
            Kind
          </span>
          <span role="columnheader" className="capture-col-wide">
            Outbound
          </span>
          <span role="columnheader">Result</span>
          <span role="columnheader" className="capture-col-size num" title="Downloaded">
            ↓
          </span>
          <span role="columnheader" className="capture-col-wide num" title="Uploaded">
            ↑
          </span>
          <span role="columnheader" className="capture-col-wide num">
            Lasted
          </span>
        </div>
        {rows.length === 0 ? (
          <p className="muted capture-empty">{empty}</p>
        ) : (
          <div className="capture-body" role="rowgroup" style={{ height: rows.length * ROW }}>
            {rows.slice(first, last).map((f, i) => (
              <FlowRow
                key={f.id}
                flow={f}
                at={first + i}
                device={nameOf(f)}
                outbound={f.outbound ? outboundOf(f.outbound) : "—"}
                tabbable={first + i === tabbable}
                onOpen={onOpen}
                onKey={onKey}
                onFocusRow={setFocusAt}
              />
            ))}
          </div>
        )}
      </div>
      {unseen > 0 && live && (
        <button className="button capture-new" onClick={toBottom}>
          <ArrowDown size={14} aria-hidden="true" /> {unseen.toLocaleString()} new
        </button>
      )}
    </div>
  );
}

interface FlowRowProps {
  flow: CapturedFlow;
  at: number;
  device: string;
  outbound: string;
  tabbable: boolean;
  onOpen: (id: number) => void;
  onKey: (e: KeyboardEvent<HTMLDivElement>, at: number, id: number) => void;
  onFocusRow: (at: number) => void;
}

/** One connection. Rows already drawn keep still as others come and change. */
const FlowRow = memo(function FlowRow({ flow: f, at, device, outbound, tabbable, onOpen, onKey, onFocusRow }: FlowRowProps) {
  const result = resultOf(f);
  const lasted = f.ended_ms != null ? f.ended_ms - f.at_ms : null;
  const path = f.http ? f.http.path : "";
  return (
    <div
      className={`capture-row capture-cols${f.state === "refused" ? " capture-row-stopped" : ""}`}
      role="row"
      aria-rowindex={at + 2}
      data-row={at}
      tabIndex={tabbable ? 0 : -1}
      style={{ top: at * ROW }}
      onClick={() => onOpen(f.id)}
      onKeyDown={(e) => onKey(e, at, f.id)}
      onFocus={() => onFocusRow(at)}
    >
      <span role="cell" className="mono capture-time">
        {formatTime(f.at_ms)}
      </span>
      <span role="cell" className="capture-col-device cell-truncate" title={device}>
        {device}
      </span>
      <span role="cell" className="capture-site" title={`${siteOf(f)}${unusualPort(f)}${path}`}>
        <span className="capture-site-name">{siteOf(f)}</span>
        {unusualPort(f) && <span className="capture-site-more">{unusualPort(f)}</span>}
        {path && <span className="capture-site-more">{path}</span>}
      </span>
      <span role="cell" className="capture-col-wide">
        {kindLabel(f)}
      </span>
      <span role="cell" className="capture-col-wide cell-truncate" title={outbound}>
        {outbound}
      </span>
      <span role="cell">
        <Pill tone={result.tone} title={result.hint} plain>
          {result.label}
        </Pill>
      </span>
      <span role="cell" className="capture-col-size num mono">
        {f.state === "refused" ? "—" : formatBytes(f.received)}
      </span>
      <span role="cell" className="capture-col-wide num mono">
        {f.state === "refused" ? "—" : formatBytes(f.sent)}
      </span>
      <span role="cell" className="capture-col-wide num mono">
        {lasted === null ? (f.state === "open" ? "open" : "—") : lasted < 1000 ? `${lasted} ms` : formatDuration(lasted / 1000)}
      </span>
    </div>
  );
});

interface FlowDetailsProps {
  id: number;
  /** The list shown, to step through. */
  rows: CapturedFlow[];
  /** Every connection, so the one open keeps its newest state while the list is paused. */
  all: CapturedFlow[];
  nameOf: (f: CapturedFlow) => string;
  config: Config;
  onMove: (id: number) => void;
  onClose: () => void;
  onSave: (f: CapturedFlow) => void;
}

/** Everything known about one connection, kept current while it is open. */
function FlowDetails({ id, rows, all, nameOf, config, onMove, onClose, onSave }: FlowDetailsProps) {
  const [, tick] = useState(0);
  const at = countBefore(rows, id);
  const listed = rows[at]?.id === id ? rows[at] : undefined;
  const fresh = all[countBefore(all, id)];
  const f = fresh?.id === id ? fresh : listed;
  useInterval(() => tick((n) => n + 1), 1000, f?.state === "open");
  const prev = listed ? rows[at - 1] : undefined;
  const next = listed ? rows[at + 1] : undefined;

  useEffect(() => {
    const keys = (e: globalThis.KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLSelectElement) return;
      if (e.key === "ArrowUp" && prev) onMove(prev.id);
      else if (e.key === "ArrowDown" && next) onMove(next.id);
      else return;
      e.preventDefault();
    };
    window.addEventListener("keydown", keys);
    return () => window.removeEventListener("keydown", keys);
  }, [prev, next, onMove]);

  if (!f) {
    return (
      <Modal title="Connection" onClose={onClose}>
        <p className="muted">This connection is no longer kept.</p>
      </Modal>
    );
  }

  const result = resultOf(f);
  const lasted = (f.ended_ms ?? Date.now()) - f.at_ms;
  const address = f.host.includes(":") ? `[${f.host}]:${f.port}` : `${f.host}:${f.port}`;
  return (
    <Modal
      title={siteOf(f)}
      wide
      onClose={onClose}
      footer={
        <>
          <button className="button" disabled={!prev} onClick={() => prev && onMove(prev.id)} title="The one before (↑)">
            <ChevronUp size={14} aria-hidden="true" /> Previous
          </button>
          <button className="button" disabled={!next} onClick={() => next && onMove(next.id)} title="The one after (↓)">
            <ChevronDown size={14} aria-hidden="true" /> Next
          </button>
          <span className="modal-footer-fill" />
          {f.opening > 0 && (
            <button className="button" onClick={() => onSave(f)} title="Its opening, as packets Wireshark can open">
              <Download size={14} aria-hidden="true" /> Save for Wireshark
            </button>
          )}
        </>
      }
    >
      <div className="capture-details">
        <section>
          <h3>Where it went</h3>
          <dl className="facts">
            <dt>Website</dt>
            <dd>
              {f.name ? (
                <>
                  <span className="mono">{f.name}</span>
                  {f.name_from && <span className="muted"> · {NAME_FROM[f.name_from]}</span>}
                </>
              ) : (
                <span className="muted">not known: it did not say, and was not looked up</span>
              )}
            </dd>
            <dt>Address</dt>
            <dd className="mono">{address}</dd>
            <dt>Kind</dt>
            <dd>
              {kindLabel(f)} <span className="muted">over {f.protocol.toUpperCase()}</span>
            </dd>
          </dl>
        </section>

        <section>
          <h3>What happened</h3>
          <dl className="facts">
            <dt>Result</dt>
            <dd>
              <Pill tone={result.tone}>{result.label}</Pill>
              {f.reason && <span className="muted"> · {f.reason}</span>}
            </dd>
            {f.rule && (
              <>
                <dt>Rule</dt>
                <dd>{f.rule}</dd>
              </>
            )}
            {f.outbound && (
              <>
                <dt>Outbound</dt>
                <dd>{egressLabel(config, f.outbound)}</dd>
              </>
            )}
            <dt>Opened</dt>
            <dd>{new Date(f.at_ms).toLocaleString()}</dd>
            {f.dial_ms != null && (
              <>
                <dt>Time to connect</dt>
                <dd>{f.dial_ms.toLocaleString()} ms</dd>
              </>
            )}
            {f.state !== "refused" && (
              <>
                <dt>{f.ended_ms != null ? "Lasted" : "Open for"}</dt>
                <dd>{lasted < 1000 ? `${lasted} ms` : formatDuration(lasted / 1000)}</dd>
                <dt>Downloaded</dt>
                <dd>{formatBytes(f.received)}</dd>
                <dt>Uploaded</dt>
                <dd>{formatBytes(f.sent)}</dd>
              </>
            )}
            {f.error && (
              <>
                <dt>How it ended</dt>
                <dd>{f.error}</dd>
              </>
            )}
          </dl>
        </section>

        <section>
          <h3>Device</h3>
          <dl className="facts">
            <dt>Name</dt>
            <dd>{nameOf(f)}</dd>
            <dt>Address</dt>
            <dd className="mono">{f.client_ip}</dd>
            {f.client && (
              <>
                <dt>Hardware address</dt>
                <dd className="mono">{f.client}</dd>
              </>
            )}
          </dl>
        </section>

        {f.tls && (
          <section>
            <h3>HTTPS opening</h3>
            <dl className="facts">
              <dt>Name asked for</dt>
              <dd className="mono">{f.tls.sni ?? <span className="muted">none</span>}</dd>
              <dt>Protocols offered</dt>
              <dd>{f.tls.alpn.length ? f.tls.alpn.map(alpnLabel).join(", ") : <span className="muted">none said</span>}</dd>
              <dt>Encrypted hello</dt>
              <dd>{f.tls.ech ? "yes: the real name is hidden; the one above is only an outer name" : "no"}</dd>
            </dl>
          </section>
        )}

        {f.http && (
          <section>
            <h3>Web request (not secure)</h3>
            <p className="mono capture-request">
              {f.http.method} http://{f.http.host ?? f.host}
              {f.http.path}
            </p>
            {f.http.headers.length > 0 && (
              <div className="table-wrap">
                <table className="table table-compact">
                  <tbody>
                    {f.http.headers.map(([name, value], i) => (
                      <tr key={i}>
                        <td className="mono capture-header-name">{name}</td>
                        <td className="mono capture-header-value">{value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <p className="field-hint">Cookies and sign-ins are left out, and what the request sends after its head is never kept.</p>
          </section>
        )}
      </div>
    </Modal>
  );
}

/** The connections as a spreadsheet, a row each. */
function captureCsv(rows: CapturedFlow[], nameOf: (f: CapturedFlow) => string, config: Config): string {
  const header = [
    "Opened",
    "Closed",
    "Device",
    "Device address",
    "Hardware address",
    "Kind",
    "Protocol",
    "Website",
    "Website learned",
    "Address",
    "Port",
    "Result",
    "Why",
    "Rule",
    "Outbound",
    "Time to connect (ms)",
    "Downloaded (bytes)",
    "Uploaded (bytes)",
    "How it ended",
    "Request",
    "Protocols offered",
    "Encrypted hello",
  ];
  const lines = rows.map((f) => [
    stamp(f.at_ms),
    f.ended_ms != null ? stamp(f.ended_ms) : "",
    nameOf(f),
    f.client_ip,
    f.client ?? "",
    kindLabel(f),
    f.protocol.toUpperCase(),
    f.name ?? "",
    f.name_from ? NAME_FROM[f.name_from] : "",
    f.host,
    f.port,
    resultOf(f).label,
    f.reason ?? "",
    f.rule ?? "",
    f.outbound ? egressLabel(config, f.outbound) : "",
    f.dial_ms ?? "",
    f.received,
    f.sent,
    f.error ?? "",
    f.http ? `${f.http.method} http://${f.http.host ?? f.host}${f.http.path}` : "",
    f.tls?.alpn.map(alpnLabel).join(" ") ?? "",
    f.tls ? (f.tls.ech ? "yes" : "no") : "",
  ]);
  return csvText([header, ...lines]);
}

/** The connections as JSON, as the service sends them, each with its device's name. */
function captureJson(rows: CapturedFlow[], nameOf: (f: CapturedFlow) => string): string {
  return `${JSON.stringify({ exported_at: new Date().toISOString(), connections: rows.map((f) => ({ ...f, device: nameOf(f) })) }, null, 2)}\n`;
}
