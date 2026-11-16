import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  AdbDeviceInfo,
  AppInfo,
  BootService,
  CaptureBatch,
  ClientProfile,
  ClientView,
  CommandError,
  Config,
  ConnectionStatus,
  EgressTestResult,
  HotspotSupport,
  LinkSummary,
  InterfaceInfo,
  IpcEvent,
  ListsProgress,
  MacAddr,
  PcapFile,
  Protocol,
  ReverseTetherMethod,
  RuleHits,
  RuleTestResult,
  ServiceStatus,
  TargetAddr,
  TetherOutcome,
  UpdateInfo,
  UsageReport,
  WebAccess,
} from "./types";

/** Error thrown by every API call; `message` is the service's text verbatim. */
export class ApiError extends Error {
  readonly code: CommandError["code"];

  constructor(err: CommandError) {
    super(err.message);
    this.name = "ApiError";
    this.code = err.code;
  }
}

function isCommandError(value: unknown): value is CommandError {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as { code?: unknown }).code === "string" &&
    typeof (value as { message?: unknown }).message === "string"
  );
}

/**
 * In a browser through Captun's web version (captun-web), not inside the
 * native app's window: the same pages, with commands sent over HTTP.
 */
export const isWeb = typeof window !== "undefined" && !("__TAURI_INTERNALS__" in window);

export type Unlisten = () => void;

/** Told when the web version answers that the session ended. */
export const SIGNED_OUT = "captun-signed-out";

/** A POST to the web version, with the header only Captun's own page sends. */
async function webPost<T>(path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json", "x-captun-request": "1" },
      body: JSON.stringify(body ?? {}),
      credentials: "same-origin",
    });
  } catch {
    throw new ApiError({ code: "transport", message: "Captun's web version cannot be reached." });
  }
  const answer: unknown = await response.json().catch(() => null);
  if (response.ok) return answer as T;
  if (response.status === 401) window.dispatchEvent(new Event(SIGNED_OUT));
  if (isCommandError(answer)) throw new ApiError(answer);
  throw new ApiError({ code: "internal", message: `Captun's web version answered ${response.status}.` });
}

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  if (isWeb) return webPost<T>(`/api/call/${command}`, args);
  try {
    return await invoke<T>(command, args);
  } catch (e) {
    if (isCommandError(e)) throw new ApiError(e);
    throw new ApiError({ code: "internal", message: e instanceof Error ? e.message : String(e) });
  }
}

/** The kinds of file an export is saved as. A pcap (for Wireshark) is given in base64. */
export type ExportKind = "csv" | "json" | "pcap";

const EXPORT_TYPES: Record<ExportKind, string> = {
  csv: "text/csv;charset=utf-8",
  json: "application/json",
  pcap: "application/vnd.tcpdump.pcap",
};

/** Saves `text` as `<name>.<kind>` through the browser's own download. */
function download(name: string, text: string, kind: ExportKind): string {
  const file = `${name.replace(/[^\w .-]+/g, "").trim() || "captun-export"}.${kind}`;
  const body = kind === "pcap" ? Uint8Array.from(atob(text), (c) => c.charCodeAt(0)) : text;
  const url = URL.createObjectURL(new Blob([body], { type: EXPORT_TYPES[kind] }));
  const link = document.createElement("a");
  link.href = url;
  link.download = file;
  link.rel = "noopener";
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
  return file;
}

/** Signing in to the web version (not used inside the native app). */
export interface WebSession {
  signed_in: boolean;
  /** No admin password yet. */
  setup_needed: boolean;
  /** This browser runs on the computer Captun runs on, which may set the first password. */
  can_set_up: boolean;
  min_password: number;
  version: string;
}

export const web = {
  session: async (): Promise<WebSession> => {
    const response = await fetch("/api/session", { credentials: "same-origin" }).catch(() => null);
    if (!response?.ok) throw new ApiError({ code: "transport", message: "Captun's web version cannot be reached." });
    return (await response.json()) as WebSession;
  },
  login: (password: string) => webPost<{ signed_in: boolean }>("/api/login", { password }),
  setUp: (password: string) => webPost<{ signed_in: boolean }>("/api/setup", { password }),
  logout: () => webPost<{ signed_in: boolean }>("/api/logout"),
  changePassword: (current: string, password: string) => webPost<{ signed_in: boolean }>("/api/password", { current, password }),
};

export function errorMessage(e: unknown): string {
  const message = e instanceof Error ? e.message : String(e);
  // Settings the service could not even read (a typo in a list, say).
  const unreadable = /^invalid args `\w+` for command `\w+`: (.*)$/s.exec(message);
  return unreadable ? `Some settings are not valid: ${unreadable[1]}` : message;
}

export const api = {
  connectionStatus: () => call<ConnectionStatus>("connection_status"),
  startService: () => call<void>("start_service"),
  getStatus: () => call<ServiceStatus>("get_status"),
  startHotspot: () => call<void>("start_hotspot"),
  stopHotspot: () => call<void>("stop_hotspot"),
  hotspotSupport: () => call<HotspotSupport>("hotspot_support"),
  describeLink: (link: string) => call<LinkSummary>("describe_link", { link }),
  appInfo: () => call<AppInfo>("app_info"),
  openLink: (url: string) =>
    isWeb ? Promise.resolve(void window.open(url, "_blank", "noopener,noreferrer")) : call<void>("open_link", { url }),
  checkUpdate: () => call<UpdateInfo>("check_update"),
  startAccessNetwork: () => call<void>("start_access_network"),
  stopAccessNetwork: () => call<void>("stop_access_network"),
  stopService: () => call<void>("stop_service"),
  listClients: () => call<ClientView[]>("list_clients"),
  setClientProfile: (profile: ClientProfile) => call<void>("set_client_profile", { profile }),
  forgetClient: (mac: MacAddr) => call<void>("forget_client", { mac }),
  getConfig: () => call<Config>("get_config"),
  setConfig: (config: Config) => call<void>("set_config", { config }),
  listInterfaces: () => call<InterfaceInfo[]>("list_interfaces"),
  testEgress: (id: string, target?: TargetAddr) =>
    call<EgressTestResult>("test_egress", { id, target: target ?? null }),
  listAdbDevices: () => call<AdbDeviceInfo[]>("list_adb_devices"),
  setReverseTether: (serial: string, enable: boolean, method: ReverseTetherMethod = "system_proxy") =>
    call<TetherOutcome>("set_reverse_tether", { serial, enable, method }),
  /** How each list the rules use stands, and whether an update is under way. */
  getLists: () => call<ListsProgress>("get_lists"),
  /**
   * Starts downloading every list the rules use, through `through` or the default outbound.
   * The service answers at once, as getLists does; "lists" events tell how the update goes.
   */
  updateLists: (through?: string) => call<ListsProgress>("update_lists", { through: through ?? null }),
  /** How often each rule decided since the rules last changed; empty while the service is not running. */
  getRuleHits: () => call<RuleHits[]>("get_rule_hits"),
  /**
   * What the rules do with a website or an address, for `device` or any device (null). With no
   * `port`, the one typed with the website is tested, else 443 (80 for an http:// link).
   */
  testRules: (target: string, device: MacAddr | null, port: number | null, protocol: Protocol) =>
    call<RuleTestResult>("test_rules", { target, device, port, protocol }),
  /** Data use between each two neighbouring `bounds` (ms), by `device` or all, and per device (in each stretch too with `byDevice`). */
  getUsage: (bounds: number[], device: MacAddr | null, byDevice = false) => call<UsageReport>("get_usage", { bounds, device, byDevice }),
  /** Saves an export (CSV or JSON text, or a pcap in base64) in the Downloads folder; returns where it went. */
  saveExport: (name: string, text: string, kind: ExportKind = "csv") =>
    isWeb ? Promise.resolve(download(name, text, kind)) : call<string>("save_export", { name, text, kind }),
  /** Shows the export saved last in the file manager (the browser shows its own downloads). */
  showExport: () => (isWeb ? Promise.resolve() : call<void>("show_export")),
  /** Starts a device's data allowance over now. */
  resetQuota: (mac: MacAddr) => call<void>("reset_quota", { mac }),
  /** Gives a device `mb` more megabytes in this period of its allowance. */
  addQuota: (mac: MacAddr, mb: number) => call<void>("add_quota", { mac, mb }),
  /** The recorded connections the service still has, oldest first; empty while it is not running. */
  getCapture: () => call<CaptureBatch>("get_capture"),
  /** Forgets every recorded connection the service has. */
  clearCapture: () => call<void>("clear_capture"),
  /** A file for Wireshark of these connections' openings (every one kept when empty). */
  capturePcap: (ids: number[]) => call<PcapFile>("capture_pcap", { ids }),
  /** How the web version beside the native app stands and where other devices open it (the native app only). */
  webAccess: () => call<WebAccess>("web_access"),
  /** Sets the web version's admin password from the native app; everyone signed in has to sign in again. */
  setWebPassword: (password: string) => call<void>("set_web_password", { password }),
  /** Whether Captun's service is set to start with the computer (the native app only). */
  bootService: () => call<BootService>("boot_service"),
  /** Sets that, or takes it away; the system asks for an administrator first. Answers how it stands afterwards. */
  setBootService: (enable: boolean) => call<BootService>("set_boot_service", { enable }),
};

// ---- Events: Tauri's in the native app, one event stream in a browser ----

const webHandlers = {
  connection: new Set<(status: ConnectionStatus) => void>(),
  ipc: new Set<(event: IpcEvent) => void>(),
  resumed: new Set<() => void>(),
};
let stream: EventSource | null = null;

function openStream() {
  if (stream || (webHandlers.connection.size === 0 && webHandlers.ipc.size === 0)) return;
  const source = new EventSource("/api/events");
  stream = source;
  let opened = false;
  source.addEventListener("open", () => {
    // Opened again by the browser after it dropped: the web version ends a
    // stream that falls behind, and a network can cut one. Whatever was
    // sent meanwhile never came. The first event on it is "connection".
    if (opened) webHandlers.resumed.forEach((h) => h());
    opened = true;
  });
  source.addEventListener("connection", (e) => {
    const status = JSON.parse((e as MessageEvent<string>).data) as ConnectionStatus;
    webHandlers.connection.forEach((h) => h(status));
  });
  source.addEventListener("ipc", (e) => {
    const event = JSON.parse((e as MessageEvent<string>).data) as IpcEvent;
    webHandlers.ipc.forEach((h) => h(event));
  });
  source.onerror = () => {
    // The browser tries again by itself while the web version is away; a
    // refusal (the session ended) closes the stream for good.
    if (source.readyState !== EventSource.CLOSED) return;
    stream = null;
    window.dispatchEvent(new Event(SIGNED_OUT));
  };
}

/** Opens the event stream again, after signing in. */
export function reopenEvents(): void {
  stream?.close();
  stream = null;
  openStream();
}

function webListen<T>(set: Set<(payload: T) => void>, handler: (payload: T) => void): Promise<Unlisten> {
  set.add(handler);
  openStream();
  return Promise.resolve(() => void set.delete(handler));
}

export function onConnection(handler: (status: ConnectionStatus) => void): Promise<Unlisten> {
  if (isWeb) return webListen(webHandlers.connection, handler);
  return listen<ConnectionStatus>("connection", (e) => handler(e.payload));
}

/** Told when what the native app shows of its web version changed (never in a browser). */
export function onWebAccess(handler: () => void): Promise<Unlisten> {
  if (isWeb) return Promise.resolve(() => {});
  return listen("web-access", () => handler());
}

export function onIpcEvent(handler: (event: IpcEvent) => void): Promise<Unlisten> {
  if (isWeb) return webListen(webHandlers.ipc, handler);
  return listen<IpcEvent>("ipc-event", (e) => handler(e.payload));
}

/**
 * Told when the web version's event stream opened again after it dropped,
 * just before its first event (a "connection" one): events sent meanwhile
 * were missed, so what they keep current has to be asked for again. Never
 * in the native app, whose events do not go through such a stream.
 */
export function onEventsResumed(handler: () => void): Unlisten {
  if (!isWeb) return () => {};
  webHandlers.resumed.add(handler);
  return () => void webHandlers.resumed.delete(handler);
}
