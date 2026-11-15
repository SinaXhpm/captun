import { useCallback, useEffect, useState, type ReactNode } from "react";
import { type AlertPrefs, loadAlertPrefs, saveAlertPrefs } from "../alerts";
import { Cable, CircleAlert, CircleCheck, Eye, EyeOff, Info, Pencil, Plus, QrCode as QrIcon, ShieldAlert, Trash2 } from "lucide-react";
import { adapterDetails, egressLabel, egressName, groupReferences, sameAdapter, sortAdapters, usableEgresses } from "../configUtils";
import { api, errorMessage, isWeb, onWebAccess, web } from "../api";
import { AddressChip } from "../components/AddressChip";
import { QuotaRows, SpeedRows, describeAmount, describeQuota, formToQuota, formToSpeed, quotaToForm, speedToForm } from "../components/Limits";
import { Row, Rows, Section } from "../components/Rows";
import { Card, Empty, Field, Pill, SubTabs, Toggle } from "../components/Form";
import { ConfirmDialog, Modal } from "../components/Modal";
import { useToast } from "../components/Toast";
import { QrCode } from "../components/WifiQr";
import { formatDuration, formatKbps } from "../format";
import { useServiceCore, useServiceStatus } from "../service";
import { ADMIN_PROMPT, PLATFORM, restartServiceAndWait, useAdapters } from "../system";
import type {
  AccessNetworkConfig,
  BootService,
  Config,
  GroupConfig,
  NetworkConfig,
  PortalConfig,
  ServiceStatus,
  TlsInspectionConfig,
  WebAccess,
  WebConfig,
  Weekday,
} from "../types";
import { lines, opt, optList, optNumber } from "../validation";

type Section = "general" | "access" | "cable" | "groups" | "https" | "signin" | "about";

const SECTIONS: { id: Section; label: string }[] = [
  { id: "general", label: "General" },
  { id: "access", label: "Local access" },
  { id: "cable", label: "Cable sharing" },
  { id: "groups", label: "Groups" },
  { id: "https", label: "HTTPS" },
  { id: "signin", label: "Sign-in page" },
  { id: "about", label: "About" },
];

// The last section opened, kept while the app runs.
let lastSection: Section = "general";

/** Makes Settings open at `section` next time, for links from other pages. */
export function openSettingsAt(section: Section) {
  lastSection = section;
}

export function Settings() {
  const { config } = useServiceCore();
  const [section, setSection] = useState<Section>(lastSection);
  if (!config) return <Empty>Loading…</Empty>;

  const open = (id: Section) => {
    lastSection = id;
    setSection(id);
  };

  return (
    <div className="page">
      <SubTabs label="Settings sections" tabs={SECTIONS} value={section} onChange={open} />
      {section === "general" && <NetworkSection key={JSON.stringify(config.network)} config={config} />}
      {section === "general" && <SpeedLimitSection key={JSON.stringify(config.network.limit ?? null)} config={config} />}
      {section === "general" && (
        <AllowanceSection key={JSON.stringify([config.network.device_quota ?? null, config.network.week_starts ?? "mon"])} config={config} />
      )}
      {section === "general" && <NotificationsSection />}
      {section === "general" &&
        (isWeb ? (
          <WebDevicesSection key={JSON.stringify(webSettings(config))} config={config} />
        ) : (
          <OtherDevicesSection key={JSON.stringify(webSettings(config))} config={config} />
        ))}
      {section === "general" && isWeb && <WebPasswordSection />}
      {section === "general" && !isWeb && <BootServiceSection config={config} />}
      {section === "access" && <LocalAccessSection key={JSON.stringify(config.network)} config={config} />}
      {section === "cable" && <AccessNetworkSection key={JSON.stringify(config.access_network)} config={config} />}
      {section === "groups" && <GroupsSection config={config} />}
      {section === "https" && <TlsSection key={JSON.stringify(config.tls_inspection)} current={config.tls_inspection} />}
      {section === "signin" && <PortalSection key={JSON.stringify(config.portal)} current={config.portal} />}
      {section === "about" && <AboutSection />}
    </div>
  );
}

/** Service facts and what this platform can do; needs the running service. */
/** Restarts the service so a newer copy of Captun takes over. */
function RestartButton() {
  const { refreshStatus } = useServiceCore();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  return (
    <button
      className="button"
      disabled={busy}
      title="Stops the service and starts it again"
      onClick={async () => {
        setBusy(true);
        try {
          await restartServiceAndWait();
          toast.success("The Captun service restarted");
        } catch (e) {
          toast.error("Could not restart the service", errorMessage(e));
        } finally {
          setBusy(false);
          await refreshStatus();
        }
      }}
    >
      {busy ? `Restarting… ${ADMIN_PROMPT.during}` : "Restart service"}
    </button>
  );
}

/** Where the settings live, said plainly: they are kept next to the app. */
function SettingsFile() {
  const { connection } = useServiceCore();
  if (!connection) return null;
  return (
    <>
      <dt>Settings</dt>
      {connection.settings_kept_by_service ? (
        <dd>
          Kept by the Captun service
          <span className="field-hint">It starts with this computer and keeps them itself; only administrators can open its file. This app keeps a copy.</span>
        </dd>
      ) : (
        <dd>
          <span className="facts-path">{connection.settings_path}</span>
          <span className="field-hint">Encrypted: only your account on this computer can open it.</span>
        </dd>
      )}
    </>
  );
}

function AboutSection() {
  const status = useServiceStatus();
  if (!status) {
    return (
      <Card title="About">
        <p className="muted">Captun shares this computer's internet over Wi-Fi or USB. Details about this system appear here once sharing has started.</p>
        <dl className="facts">
          <SettingsFile />
        </dl>
      </Card>
    );
  }
  const { capabilities } = status;
  return (
    <Card title="About" actions={<RestartButton />}>
      <dl className="facts">
        <dt>Service</dt>
        <dd>
          v{status.service_version} on {status.platform}
        </dd>
        <dt>Uptime</dt>
        <dd>{formatDuration(status.uptime_secs)}</dd>
        <SettingsFile />
      </dl>
      <div className="chips">
        <Pill tone={capabilities.hotspot ? "ok" : "muted"}>Hotspot</Pill>
        <Pill tone={capabilities.band_selection ? "ok" : "muted"}>Wi-Fi band choice</Pill>
        <Pill tone={capabilities.per_client_routing ? "ok" : "muted"}>Per-device routing</Pill>
        <Pill tone={capabilities.tls_inspection ? "ok" : "muted"}>HTTPS inspection</Pill>
      </div>
      {capabilities.notes.length > 0 && (
        <ul className="notes">
          {capabilities.notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function SaveButton({ dirty, disabled, onSave }: { dirty: boolean; disabled?: boolean; onSave: () => Promise<unknown> }) {
  const [saving, setSaving] = useState(false);
  return (
    <button
      className="button button-primary"
      disabled={!dirty || disabled || saving}
      onClick={async () => {
        setSaving(true);
        await onSave();
        setSaving(false);
      }}
    >
      Save
    </button>
  );
}

/** The switches this section owns; the default outbound is set on Home and
 *  what devices can reach under Local access. */
const NETWORK_SWITCHES = ["quarantine_new_clients", "kill_switch", "transparent_routing"] as const;

function NetworkSection({ config }: { config: Config }) {
  const { saveConfig } = useServiceCore();
  const [net, setNet] = useState<NetworkConfig>(config.network);
  const set = <K extends keyof NetworkConfig>(key: K, value: NetworkConfig[K]) => setNet((n) => ({ ...n, [key]: value }));
  const dirty = NETWORK_SWITCHES.some((key) => net[key] !== config.network[key]);
  // Only this section's switches are written, so a change made elsewhere
  // meanwhile (such as the default outbound on Home) is never undone.
  const save = () =>
    saveConfig((c) => {
      for (const key of NETWORK_SWITCHES) c.network[key] = net[key];
    }, "Settings saved");

  return (
    <Card title="Devices and safety" actions={<SaveButton dirty={dirty} onSave={save} />}>
      <div className="toggle-list">
        <Toggle
          label="Ask before new devices get internet"
          description="New devices wait on the Devices page until you allow them."
          checked={net.quarantine_new_clients}
          onChange={(v) => set("quarantine_new_clients", v)}
        />
        <Toggle
          label="Cut the internet if an outbound stops working"
          description="Rather than sending traffic out another way."
          checked={net.kill_switch}
          onChange={(v) => set("kill_switch", v)}
        />
        <Toggle
          label="Route devices through Captun (experimental)"
          description="Needed for per-device outbounds, speed limits and live stats."
          checked={net.transparent_routing}
          onChange={(v) => set("transparent_routing", v)}
        />
      </div>
    </Card>
  );
}

/**
 * The speed limit on all devices together, shared by all of them; a device's
 * own limit is set where the device is edited, on the Devices page.
 */
function SpeedLimitSection({ config }: { config: Config }) {
  const { saveConfig } = useServiceCore();
  const saved = config.network.limit ?? null;
  const [form, setForm] = useState(() => speedToForm(saved));
  const speed = formToSpeed(form);
  const dirty = JSON.stringify(speed.limit ?? null) !== JSON.stringify(saved ? { down_kbps: saved.down_kbps ?? undefined, up_kbps: saved.up_kbps ?? undefined } : null);
  // Only the limit is written, so other settings changed meanwhile stay.
  const save = () =>
    saveConfig((c) => {
      if (speed.limit) c.network.limit = speed.limit;
      else delete c.network.limit;
    }, speed.limit ? "Speed limit saved" : "Speed limit removed");

  return (
    <Card title="Speed limit for all devices" actions={<SaveButton dirty={dirty} disabled={!!speed.error} onSave={save} />}>
      <p className="muted card-intro">
        Shared by every device together. A device can also have a limit of its own: edit it on the Devices page.
      </p>
      <Rows>
        <SpeedRows form={form} onChange={setForm} />
      </Rows>
      {!config.network.transparent_routing && (
        <p className="muted small">Speed limits work while devices are routed through Captun (the switch above).</p>
      )}
    </Card>
  );
}

/**
 * Which desktop notifications to show while Captun is open. Kept on this
 * computer, for this user, and applied at once.
 */
function NotificationsSection() {
  const [prefs, setPrefs] = useState<AlertPrefs>(loadAlertPrefs);
  const set = (patch: Partial<AlertPrefs>) => {
    const next = { ...prefs, ...patch };
    setPrefs(next);
    saveAlertPrefs(next);
  };
  return (
    <Card title="Notifications">
      <p className="muted card-intro">Shown by your system while Captun is open, even when its window is minimized.</p>
      <div className="toggle-list">
        <Toggle
          label="A new device joins or waits to be allowed"
          checked={prefs.newDevice}
          onChange={(newDevice) => set({ newDevice })}
        />
        <Toggle
          label="A device has used 80% of its data allowance, or all of it"
          checked={prefs.allowance}
          onChange={(allowance) => set({ allowance })}
        />
        <Toggle label="Last week's use, once a week" checked={prefs.weekly} onChange={(weekly) => set({ weekly })} />
      </div>
    </Card>
  );
}

/**
 * "Start with the computer", in the native app: Captun's service set up as
 * a service of the system, so sharing comes up when the computer does, with
 * nobody signed in and this app closed. The system asks for an
 * administrator each time this is turned on or off.
 */
function BootServiceSection({ config }: { config: Config }) {
  const toast = useToast();
  const { refreshStatus } = useServiceCore();
  const [boot, setBoot] = useState<BootService | null>(null);
  const [busy, setBusy] = useState(false);
  const look = useCallback(() => {
    api
      .bootService()
      .then(setBoot)
      .catch(() => setBoot(null));
  }, []);
  useEffect(() => {
    look();
    // An administrator can remove it behind this app's back.
    const timer = window.setInterval(look, 5000);
    return () => window.clearInterval(timer);
  }, [look]);

  if (!boot) return null;
  if (!boot.supported) {
    return (
      <Card title="Start with the computer">
        <p className="muted card-intro">{boot.reason ?? "This system cannot start Captun with the computer yet."}</p>
      </Card>
    );
  }

  const change = async (on: boolean) => {
    setBusy(true);
    try {
      setBoot(await api.setBootService(on));
      if (on) toast.success("Captun now starts with this computer", "It takes this app's settings as its own in a moment.");
      else toast.success("Captun no longer starts with this computer", "Its settings are back in this app. Press Start on Home to share again.");
    } catch (e) {
      toast.error(on ? "Could not set Captun to start with this computer" : "Could not turn that off", errorMessage(e));
      look();
    } finally {
      setBusy(false);
      await refreshStatus();
    }
  };

  // What the service turns on by itself when it starts.
  const comesUp = [
    config.hotspot.autostart ? "the Wi-Fi hotspot" : null,
    config.access_network.enabled && config.access_network.autostart ? "cable sharing" : null,
  ].filter((name): name is string => name !== null);

  return (
    <Card title="Start with the computer">
      <div className="toggle-list">
        <Toggle
          label="Start Captun's service when this computer starts"
          checked={boot.installed}
          disabled={busy}
          onChange={(on) => void change(on)}
          description={
            busy
              ? `Working… ${ADMIN_PROMPT.during}.`
              : `Sharing then needs neither this app nor anyone signed in. The service keeps the settings itself, and only your account and administrators can manage it. ${ADMIN_PROMPT.before} Sharing stops while this changes.`
          }
        />
      </div>
      {boot.installed && !busy && (
        <>
          <p className={boot.running ? "reach-state reach-state-ok" : "reach-state reach-state-warn"} role={boot.running ? undefined : "alert"}>
            {boot.running ? <CircleCheck size={13} aria-hidden="true" /> : <CircleAlert size={13} aria-hidden="true" />}
            {boot.running ? " On. The service is running." : " On, but the service is not running now. Press Start on Home."}
          </p>
          <p className="reach-state">
            {comesUp.length > 0
              ? `When it starts, it turns on ${comesUp.join(" and ")}.`
              : "When it starts, it turns nothing on by itself yet: tick “Turn on whenever Captun starts” in the Wi-Fi settings, or “Start it with the service” under Cable sharing."}
          </p>
        </>
      )}
    </Card>
  );
}

const WEB_DEFAULTS: WebConfig = { enabled: false, port: 7373, devices: false };

/** What the settings say about the web version (those of an older service say nothing). */
function webSettings(config: Config): WebConfig {
  return config.web ?? WEB_DEFAULTS;
}

/** How the web version beside the native app stands, read again whenever the app says it changed. */
function useWebAccess(): [WebAccess | null, () => void] {
  const [access, setAccess] = useState<WebAccess | null>(null);
  const refresh = useCallback(() => {
    api
      .webAccess()
      .then(setAccess)
      .catch(() => setAccess(null));
  }, []);
  useEffect(() => {
    refresh();
    let stop: (() => void) | undefined;
    let gone = false;
    void onWebAccess(refresh).then((unlisten) => {
      if (gone) unlisten();
      else stop = unlisten;
    });
    // This computer's addresses come and go with its networks.
    const timer = window.setInterval(refresh, 5000);
    return () => {
      gone = true;
      stop?.();
      window.clearInterval(timer);
    };
  }, [refresh]);
  return [access, refresh];
}

/**
 * "Manage from other devices", in the native app: Captun's pages in a
 * browser on a phone or another computer on this computer's networks. The
 * app runs the web version itself while this is on; nobody signs in before
 * a password is set here.
 */
function OtherDevicesSection({ config }: { config: Config }) {
  const { saveConfig } = useServiceCore();
  const status = useServiceStatus();
  const toast = useToast();
  const saved = webSettings(config);
  const [enabled, setEnabled] = useState(saved.enabled);
  const [devices, setDevices] = useState(saved.devices);
  const [port, setPort] = useState(String(saved.port));
  const [password, setPassword] = useState("");
  const [reveal, setReveal] = useState(false);
  const [access, refresh] = useWebAccess();
  const [qr, setQr] = useState<string | null>(null);

  const typedPort = /^\d{1,5}$/.test(port.trim()) ? Number(port.trim()) : NaN;
  const portError = enabled && !(typedPort >= 1024 && typedPort <= 65535) ? "A port from 1024 to 65535." : null;
  const short = password !== "" && [...password].length < 8;
  // Nobody could sign in: a first password comes with turning it on.
  const needsPassword = enabled && access?.password_set === false && password === "";
  const next: WebConfig = { enabled, port: portError || !enabled ? saved.port : typedPort, devices: enabled && devices };
  // The port and who else gets in only count while it is on; turning it off closes both.
  const changed = enabled !== saved.enabled || (enabled && (next.port !== saved.port || devices !== saved.devices));
  const dirty = changed || (enabled && password !== "");

  const save = async () => {
    if (enabled && password !== "") {
      try {
        await api.setWebPassword(password);
        setPassword("");
        if (!changed) toast.success("Password set", "Everyone signed in from another device has to sign in again.");
      } catch (e) {
        toast.error("Could not set the password", errorMessage(e));
        return;
      }
    }
    if (changed) await saveConfig((c) => (c.web = next), next.enabled ? "Saved" : "Settings saved");
    refresh();
  };

  if (access && !access.available) {
    return (
      <Card title="Manage from other devices">
        <p className="muted card-intro">This copy of Captun came without its web version, so it cannot be opened from other devices.</p>
      </Card>
    );
  }

  return (
    <Card title="Manage from other devices" actions={<SaveButton dirty={dirty} disabled={!!portError || short || needsPassword} onSave={save} />}>
      <div className="toggle-list">
        <Toggle
          label="Open Captun in a browser on other devices"
          checked={enabled}
          onChange={setEnabled}
          description="On your phone or another computer on your network, signed in with a password. It works while this app is open. Anyone on the same network can reach its sign-in page, so turn it off on a network you do not trust."
        />
      </div>
      {enabled && (
        <>
          <Rows className="web-access-rows">
            <Row
              label="Password"
              error={short ? "Use at least 8 characters." : null}
              hint={
                access?.password_set
                  ? "Leave it empty to keep the one you set."
                  : "At least 8 characters. You sign in with it on the other device."
              }
            >
              <span className="input-with-button input-l">
                <input
                  type={reveal ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="new-password"
                  spellCheck={false}
                  aria-label="Password for signing in from other devices"
                />
                <button type="button" className="icon-button" aria-label={reveal ? "Hide password" : "Show password"} onClick={() => setReveal((r) => !r)}>
                  {reveal ? <EyeOff size={14} /> : <Eye size={14} />}
                </button>
              </span>
            </Row>
            <Row label="Port" error={portError} hint="Change it only if another program uses this one.">
              <input className="input-s" inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value)} aria-label="Port" />
            </Row>
          </Rows>
          <div className="toggle-list">
            <Toggle
              label="Also from devices on Captun's own network"
              checked={devices}
              onChange={setDevices}
              description="Phones on your hotspot or cable sharing can open it too. They stay kept off the rest of this computer."
            />
          </div>
        </>
      )}
      {dirty ? (
        <p className="reach-state">{needsPassword ? "Choose a password, then save." : "Save to apply your changes."}</p>
      ) : (
        saved.enabled && <WebAccessState access={access} saved={saved} config={config} status={status} onQr={setQr} />
      )}
      {qr && <OpenByQrDialog url={qr} onClose={() => setQr(null)} />}
    </Card>
  );
}

/** Where other devices open the web version, or why they cannot yet. */
function WebAccessState({
  access,
  saved,
  config,
  status,
  onQr,
}: {
  access: WebAccess | null;
  saved: WebConfig;
  config: Config;
  status: ServiceStatus | null;
  onQr: (url: string) => void;
}) {
  if (!access || access.state === "off") return null;
  if (access.state === "waiting") {
    return (
      <p className="reach-state">
        <Info size={13} aria-hidden="true" /> Not running yet. {access.message}
      </p>
    );
  }
  if (access.state === "failed") {
    return (
      <p className="reach-state reach-state-warn" role="alert">
        <CircleAlert size={13} aria-hidden="true" /> Not running: {access.message ?? "unknown error"} Captun tries again shortly.
      </p>
    );
  }
  // The networks Captun shares: their devices get in only when let through.
  const shared = [
    status?.hotspot.state === "running" ? status.hotspot.gateway : null,
    status?.access_network.running ? status.access_network.gateway : null,
  ];
  const devicesGetIn = saved.devices || !config.network.block_host;
  const places = access.addresses.flatMap((a) => {
    if (shared.includes(a.address)) return devicesGetIn ? [{ ...a, where: "Captun's own network" }] : [];
    // Other devices never see a virtual machine's adapter or a VPN's.
    if (a.kind === "virtual" || a.kind === "vpn" || a.kind === "loopback") return [];
    return [{ ...a, where: a.adapter }];
  });
  return (
    <div className="web-access">
      <p className={access.message ? "reach-state reach-state-warn" : "reach-state reach-state-ok"}>
        {access.message ? <CircleAlert size={13} aria-hidden="true" /> : <CircleCheck size={13} aria-hidden="true" />}
        {access.message ? ` Running, but: ${access.message}` : " Running. On the other device, open:"}
      </p>
      {places.length === 0 ? (
        <p className="reach-state">This computer is on no network other devices could reach it through right now.</p>
      ) : (
        <ul className="web-access-places">
          {places.map((place) => {
            const url = `https://${place.address}:${access.port}`;
            return (
              <li key={place.address}>
                <AddressChip address={url} />
                <button type="button" className="icon-button" aria-label={`Show ${url} as a QR code`} title="Show as a QR code" onClick={() => onQr(url)}>
                  <QrIcon size={14} />
                </button>
                <span className="web-access-where">{place.where}</span>
              </li>
            );
          })}
        </ul>
      )}
      <p className="reach-state">
        The first time, the browser says it does not know this computer's certificate. That is expected: choose to go on.
      </p>
      {access.fingerprint && (
        <details className="advanced">
          <summary>Check that it is this computer</summary>
          <p className="muted web-access-print">
            Before going on, the browser can show the certificate. Its SHA-256 fingerprint is:
            <span className="mono">{access.fingerprint}</span>
          </p>
        </details>
      )}
    </div>
  );
}

/** An address of the web version as a QR code a phone's camera opens. */
function OpenByQrDialog({ url, onClose }: { url: string; onClose: () => void }) {
  return (
    <Modal title="Open Captun on a phone" onClose={onClose}>
      <div className="qr-join">
        <QrCode text={url} size={208} label={`QR code for ${url}`} />
        <div className="qr-join-text">
          <p>Point the phone's camera at the code. The phone has to be on the same network as this computer.</p>
          <dl className="facts facts-compact">
            <dt>Address</dt>
            <dd className="mono">{url}</dd>
          </dl>
        </div>
      </div>
    </Modal>
  );
}

/**
 * In a browser: whether devices on the networks Captun shares may open this
 * page too. The port is this page's own, so the two never disagree.
 */
function WebDevicesSection({ config }: { config: Config }) {
  const { saveConfig } = useServiceCore();
  const saved = webSettings(config);
  const [devices, setDevices] = useState(saved.devices);
  const own = Number(window.location.port);
  const port = own >= 1024 ? own : saved.port;
  const save = () => saveConfig((c) => (c.web = { ...webSettings(c), devices, port: devices ? port : webSettings(c).port }));
  return (
    <Card title="Captun in a browser" actions={<SaveButton dirty={devices !== saved.devices} onSave={save} />}>
      <div className="toggle-list">
        <Toggle
          label="Devices on Captun's own network can open it"
          checked={devices}
          onChange={setDevices}
          description={`Phones on the hotspot or cable sharing reach this page at this computer's address there, port ${port}. They stay kept off the rest of this computer.`}
        />
      </div>
      {config.network.block_host === false && (
        <p className="reach-state">They can open it either way: “This computer” is on under Local access.</p>
      )}
    </Card>
  );
}

/**
 * The web version's admin password, changed from a browser signed in with
 * the current one. Everyone else signed in has to sign in again.
 */
function WebPasswordSection() {
  const toast = useToast();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const short = next.length > 0 && [...next].length < 8;
  const differ = again.length > 0 && again !== next;
  const ready = current !== "" && next !== "" && !short && again === next;
  const save = async () => {
    setBusy(true);
    try {
      await web.changePassword(current, next);
      toast.success("Admin password changed", "Everyone else signed in has to sign in again.");
      setCurrent("");
      setNext("");
      setAgain("");
    } catch (e) {
      toast.error("Could not change the admin password", errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card
      title="Admin password"
      actions={
        <button className="button button-primary" disabled={!ready || busy} onClick={() => void save()}>
          Change
        </button>
      }
    >
      <p className="muted card-intro">What you sign in to Captun's web version with, from any browser.</p>
      <Rows>
        <Row label="Current password">
          <input type="password" className="input-l" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" />
        </Row>
        <Row label="New password" error={short ? "Use at least 8 characters." : null}>
          <input type="password" className="input-l" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" />
        </Row>
        <Row label="The same again" error={differ ? "The two are not the same." : null}>
          <input type="password" className="input-l" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" />
        </Row>
      </Rows>
    </Card>
  );
}

const WEEKDAY_NAME: Record<Weekday, string> = {
  mon: "Monday",
  tue: "Tuesday",
  wed: "Wednesday",
  thu: "Thursday",
  fri: "Friday",
  sat: "Saturday",
  sun: "Sunday",
};

/**
 * The data allowance every device gets unless it has its own or its group's,
 * and the day weekly allowances start over on. Each device counts its own use.
 */
function AllowanceSection({ config }: { config: Config }) {
  const { saveConfig } = useServiceCore();
  const savedWeek = config.network.week_starts ?? "mon";
  const [form, setForm] = useState(() => quotaToForm(config.network.device_quota));
  const [week, setWeek] = useState<Weekday>(savedWeek);
  const quota = formToQuota(form);
  const dirty = JSON.stringify(quota.quota ?? null) !== JSON.stringify(config.network.device_quota ?? null) || week !== savedWeek;
  // Only these two are written, so other settings changed meanwhile stay.
  const save = () =>
    saveConfig((c) => {
      if (quota.quota) c.network.device_quota = quota.quota;
      else delete c.network.device_quota;
      c.network.week_starts = week;
    }, quota.quota ? `Each device now gets ${describeQuota(quota.quota)}` : "Devices have no data allowance now");

  return (
    <Card title="Data allowance for each device" actions={<SaveButton dirty={dirty} disabled={!!quota.error} onSave={save} />}>
      <p className="muted card-intro">
        How much each device may use, counted for each device on its own. A device or a group can have an allowance of its own: edit
        it on the Devices page or under Groups. Its use is on the Usage page.
      </p>
      <Rows>
        <QuotaRows form={form} onChange={setForm} error={quota.error} />
        <Row label="Weeks start on" hint="for allowances that start over every week">
          <select className="input-m" value={week} onChange={(e) => setWeek(e.target.value as Weekday)}>
            {(Object.keys(WEEKDAY_NAME) as Weekday[]).map((d) => (
              <option key={d} value={d}>
                {WEEKDAY_NAME[d]}
              </option>
            ))}
          </select>
        </Row>
      </Rows>
      {!config.network.transparent_routing && (
        <p className="muted small">Data allowances work while devices are routed through Captun (Devices and safety, above).</p>
      )}
    </Card>
  );
}

/** The switches Local access owns, stored the "keep out" way round. */
const REACH_SWITCHES = ["block_host", "isolate_clients", "block_host_lan"] as const;
type ReachSwitch = (typeof REACH_SWITCHES)[number];

/** This computer's address on the hotspot while it runs; Windows' hotspot always has the same one. */
function hotspotAddress(status: ServiceStatus | null): { address: string; live: boolean } | null {
  const gateway = status?.hotspot.state === "running" ? status.hotspot.gateway : null;
  if (gateway) return { address: gateway, live: true };
  return PLATFORM === "windows" ? { address: "192.168.137.1", live: false } : null;
}

/**
 * What devices can reach besides the internet: this computer, each other and
 * the home network, said the allowing way round ("can reach"), with a plain
 * guide to using the hotspot as a local network.
 */
function LocalAccessSection({ config }: { config: Config }) {
  const { saveConfig } = useServiceCore();
  const status = useServiceStatus();
  const [net, setNet] = useState<NetworkConfig>(config.network);
  const dirty = REACH_SWITCHES.some((key) => net[key] !== config.network[key]);
  const allow = (key: ReachSwitch, on: boolean) => setNet((n) => ({ ...n, [key]: !on }));
  const save = () =>
    saveConfig((c) => {
      for (const key of REACH_SWITCHES) c.network[key] = net[key];
    }, "Settings saved");
  // Whether Captun, rather than the Wi-Fi driver, decides if devices see each other.
  const wifiIsolation = status ? status.capabilities.wifi_isolation : PLATFORM === "linux";
  const here = hotspotAddress(status);
  const addr = here?.address ?? "this computer's address";

  return (
    <>
      <Card title="What devices can reach" actions={<SaveButton dirty={dirty} onSave={save} />}>
        <p className="muted card-intro">Devices always get the internet. Choose what else they can reach.</p>
        <div className="toggle-list">
          <Toggle
            label="This computer"
            checked={!net.block_host}
            onChange={(v) => allow("block_host", v)}
            description={
              <>
                Open what runs here from a device: shared folders, a local website, a game server.
                {PLATFORM === "windows" && " Windows Firewall lets devices on your hotspot in while this is on."}
              </>
            }
          />
          {wifiIsolation ? (
            <Toggle
              label="Each other"
              checked={!net.isolate_clients}
              onChange={(v) => allow("isolate_clients", v)}
              description="Devices talk to one another directly: local games, sending files, casting. The hotspot restarts to apply this."
            />
          ) : (
            <div className="toggle toggle-static">
              <Info size={15} className="toggle-icon" aria-hidden="true" />
              <span className="toggle-text">
                <span className="toggle-label">Each other</span>
                <span className="toggle-description">
                  {PLATFORM === "windows"
                    ? "On Windows your Wi-Fi adapter decides this, not Captun. To check, open one device's address from another."
                    : "This system's hotspot decides this, not Captun."}
                </span>
              </span>
            </div>
          )}
          <Toggle
            label="Your home network"
            checked={!net.block_host_lan}
            onChange={(v) => allow("block_host_lan", v)}
            description="Your router's page and the other devices at home: printers, TVs, storage."
          />
        </div>
        {dirty ? <p className="reach-state">Save to apply your changes.</p> : <ReachState status={status} />}
      </Card>

      <Card title="How to connect">
        <ol className="guide">
          <li>
            <strong>Addresses.</strong> This computer is {here ? <AddressChip address={here.address} /> : "shown here"} on your hotspot
            {here && !here.live && " (while it is on)"}. Each device's address is next to it on the Devices page.
          </li>
          <Step needs={net.block_host ? "This computer" : null}>
            <strong>A website or app running here:</strong> on the device, open <span className="mono">http://{addr}:port</span>, with the
            port the program uses.
          </Step>
          <Step needs={net.block_host ? "This computer" : null}>
            <strong>Shared folders here:</strong> from another computer, open <span className="mono">\\{addr}</span> (Windows) or{" "}
            <span className="mono">smb://{addr}</span> (Mac).
          </Step>
          <Step needs={net.isolate_clients && wifiIsolation ? "Each other" : null}>
            <strong>Between devices:</strong> apps made for a local network work as on home Wi-Fi, such as LocalSend for files, local
            games and casting. Use the address shown on the Devices page.
          </Step>
          <li>
            <strong>Still no luck?</strong>{" "}
            {PLATFORM === "windows" && "A program can carry its own block in Windows Firewall; allow it in Windows Security. "}A device that
            joins again usually gets its address back.
          </li>
        </ol>
      </Card>
    </>
  );
}

/** One step of the guide, greyed out until the switch it needs is on. */
function Step({ needs, children }: { needs: string | null; children: ReactNode }) {
  return (
    <li className={needs ? "guide-off" : undefined}>
      {children}
      {needs && <span className="guide-needs"> Turn on “{needs}” first.</span>}
    </li>
  );
}

/** Whether the settings above are in force right now, said plainly. */
function ReachState({ status }: { status: ServiceStatus | null }) {
  const local = status?.local_access;
  if (!local || local.state === "idle") {
    return <p className="reach-state">These apply while you share.</p>;
  }
  if (local.state === "unsupported") {
    return (
      <p className="reach-state reach-state-warn">
        <CircleAlert size={13} aria-hidden="true" /> This system cannot hold devices back yet; the choices are saved for later.
      </p>
    );
  }
  if (local.state === "failed") {
    return (
      <p className="reach-state reach-state-warn" role="alert">
        <CircleAlert size={13} aria-hidden="true" /> Not in force: {local.error ?? "unknown error"}
      </p>
    );
  }
  return (
    <p className={local.error ? "reach-state reach-state-warn" : "reach-state reach-state-ok"}>
      {local.error ? <CircleAlert size={13} aria-hidden="true" /> : <CircleCheck size={13} aria-hidden="true" />}
      {local.error ? ` In force, except: ${local.error}` : " In force now."}
    </p>
  );
}

function isIpv4(value: string): boolean {
  const parts = value.split(".");
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

function AccessNetworkSection({ config }: { config: Config }) {
  const { connected, saveConfig, refreshStatus } = useServiceCore();
  const status = useServiceStatus();
  const toast = useToast();
  const current = config.access_network;
  const [enabled, setEnabled] = useState(current.enabled);
  const [iface, setIface] = useState(current.interface ?? "");
  const [nat, setNat] = useState(current.nat);
  const [autostart, setAutostart] = useState(current.autostart);
  const [gateway, setGateway] = useState(current.gateway);
  const [prefix, setPrefix] = useState(String(current.prefix_len));
  const [dhcpStart, setDhcpStart] = useState(current.dhcp_start);
  const [dhcpEnd, setDhcpEnd] = useState(current.dhcp_end);
  const [lease, setLease] = useState(String(current.lease_secs));
  const { adapters } = useAdapters();
  const [busy, setBusy] = useState(false);

  // Never offer the adapter this computer's own internet comes in on.
  const candidates = sortAdapters(
    (adapters ?? []).filter((a) => !a.is_hotspot && !a.default_route && a.kind !== "loopback" && a.kind !== "virtual"),
  );
  const prefixNum = optNumber(prefix);
  const leaseNum = optNumber(lease);
  const error = !isIpv4(gateway)
    ? "This computer's address must be a valid IPv4 address."
    : !isIpv4(dhcpStart) || !isIpv4(dhcpEnd)
      ? "The addresses to give out must be valid IPv4 addresses."
      : prefixNum === undefined || !Number.isInteger(prefixNum) || prefixNum < 8 || prefixNum > 30
        ? "The subnet prefix must be a whole number between 8 and 30."
        : leaseNum === undefined || !Number.isInteger(leaseNum) || leaseNum < 60
          ? "The lease time must be at least 60 seconds."
          : null;

  const next: AccessNetworkConfig = {
    ...current,
    enabled,
    interface: iface === "" ? null : iface,
    nat,
    autostart,
    gateway,
    prefix_len: prefixNum ?? current.prefix_len,
    dhcp_start: dhcpStart,
    dhcp_end: dhcpEnd,
    lease_secs: leaseNum ?? current.lease_secs,
  };
  // Field by field: an unset adapter is missing from the stored config but null here.
  const keys = Object.keys({ ...current, ...next }) as (keyof AccessNetworkConfig)[];
  const dirty = keys.some((key) => (next[key] ?? null) !== (current[key] ?? null));
  const an = status?.access_network;

  const run = async (action: () => Promise<void>, failure: string) => {
    setBusy(true);
    try {
      await action();
      await refreshStatus();
    } catch (e) {
      toast.error(failure, errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card
      title={
        <span className="title-with-icon">
          <Cable size={16} aria-hidden="true" /> Cable sharing
        </span>
      }
      actions={
        <>
          {an?.running ? (
            <button className="button" disabled={busy} onClick={() => void run(api.stopAccessNetwork, "Could not stop cable sharing")}>
              Stop
            </button>
          ) : (
            <button
              className="button"
              disabled={busy || dirty || !connected || !current.enabled || !current.interface}
              title={dirty ? "Save your changes first" : connected ? undefined : "Start sharing from Home first"}
              onClick={() => void run(api.startAccessNetwork, "Could not start cable sharing")}
            >
              Start
            </button>
          )}
          <SaveButton dirty={dirty} disabled={!!error} onSave={() => saveConfig((c) => (c.access_network = next), "Cable sharing settings saved")} />
        </>
      }
    >
      <p className="muted">Share the internet with devices plugged into an Ethernet or USB adapter; they show up on the Devices page.</p>
      <div className="toggle-list">
        <Toggle label="Turn on cable sharing" checked={enabled} onChange={setEnabled} />
        <Toggle
          label="Share the internet directly (NAT)"
          description="Simple sharing. Turn off to send cable devices through Captun's routing instead (experimental)."
          checked={nat}
          onChange={setNat}
        />
        <Toggle label="Start it with the service" checked={autostart} onChange={setAutostart} />
      </div>
      {error && <div className="inline-alert inline-alert-danger">{error}</div>}
      <div className="form-grid">
        <Field label="Network adapter">
          <select value={iface} onChange={(e) => setIface(e.target.value)}>
            <option value="">Choose an adapter…</option>
            {iface !== "" && !candidates.some((a) => sameAdapter(a.name, iface)) && <option value={iface}>{iface} (not found)</option>}
            {candidates.map((a) => (
              <option key={a.index} value={a.name}>
                {a.name} — {adapterDetails(a)}
              </option>
            ))}
          </select>
        </Field>
      </div>
      {/* Addresses have working defaults; most people never open this. */}
      <details className="advanced">
        <summary>
          Addresses: devices get {current.dhcp_start}–{current.dhcp_end}, this computer is {current.gateway}
        </summary>
        <div className="form-grid">
          <Field label="This computer's address" hint="Must not be in your home network's range.">
            <input value={gateway} onChange={(e) => setGateway(e.target.value)} spellCheck={false} />
          </Field>
          <Field label="Subnet prefix">
            <input inputMode="numeric" value={prefix} onChange={(e) => setPrefix(e.target.value)} />
          </Field>
          <Field label="First address to give out">
            <input value={dhcpStart} onChange={(e) => setDhcpStart(e.target.value)} spellCheck={false} />
          </Field>
          <Field label="Last address to give out">
            <input value={dhcpEnd} onChange={(e) => setDhcpEnd(e.target.value)} spellCheck={false} />
          </Field>
          <Field label="Lease time (seconds)">
            <input inputMode="numeric" value={lease} onChange={(e) => setLease(e.target.value)} />
          </Field>
        </div>
      </details>
      {an?.running && (
        <p className="muted small">
          On · {an.interface ?? "?"} · {an.leases} device{an.leases === 1 ? "" : "s"}
          {an.nat ? " · shared directly" : ""}
        </p>
      )}
      {an?.error && <div className="inline-alert inline-alert-danger">{an.error}</div>}
    </Card>
  );
}

function TlsSection({ current }: { current: TlsInspectionConfig }) {
  const { saveConfig } = useServiceCore();
  const [confirming, setConfirming] = useState(false);
  const [termsVersion, setTermsVersion] = useState(String(current.terms_version));
  const [bypass, setBypass] = useState((current.bypass ?? []).join("\n"));
  const [autoBypass, setAutoBypass] = useState(current.auto_bypass_pinned);
  const [blockQuic, setBlockQuic] = useState(current.block_quic);
  const [maxBodyKb, setMaxBodyKb] = useState(String(Math.round(current.max_body_bytes / 1024)));
  const [retention, setRetention] = useState(String(current.retention_hours));

  const terms = optNumber(termsVersion);
  const body = optNumber(maxBodyKb);
  const hours = optNumber(retention);
  const error =
    terms === undefined || terms < 1 || !Number.isInteger(terms)
      ? "Terms version must be a whole number of at least 1."
      : body === undefined || body < 0 || !Number.isInteger(body)
        ? "Body limit must be a whole number of KiB."
        : hours === undefined || hours < 0 || !Number.isInteger(hours)
          ? "Retention must be a whole number of hours."
          : null;

  const next: TlsInspectionConfig = {
    ...current,
    terms_version: terms ?? current.terms_version,
    bypass: optList(lines(bypass)),
    auto_bypass_pinned: autoBypass,
    block_quic: blockQuic,
    max_body_bytes: (body ?? 0) * 1024,
    retention_hours: hours ?? current.retention_hours,
  };
  const dirty = JSON.stringify(next) !== JSON.stringify({ ...current, bypass: optList(current.bypass ?? []) });

  const setEnabled = (enabled: boolean) =>
    saveConfig((c) => (c.tls_inspection.enabled = enabled), enabled ? "HTTPS inspection turned on" : "HTTPS inspection turned off");

  return (
    <Card
      title={
        <span className="title-with-icon">
          <ShieldAlert size={16} aria-hidden="true" /> HTTPS inspection
        </span>
      }
      actions={<SaveButton dirty={dirty} disabled={!!error} onSave={() => saveConfig((c) => (c.tls_inspection = { ...next, enabled: c.tls_inspection.enabled }), "HTTPS inspection settings saved")} />}
    >
      <Toggle
        label="Allow HTTPS inspection"
        description="Main switch. A device is inspected only if you also allow it on the Devices page and its user accepts the terms and installs the Captun certificate."
        checked={current.enabled}
        onChange={(v) => (v ? setConfirming(true) : void setEnabled(false))}
      />
      {error && <div className="inline-alert inline-alert-danger">{error}</div>}
      <div className="form-grid">
        <Field label="Terms version" hint="Raise it after changing the terms; earlier consents stop counting.">
          <input inputMode="numeric" value={termsVersion} onChange={(e) => setTermsVersion(e.target.value)} />
        </Field>
        <Field label="Most content kept per request (KiB)">
          <input inputMode="numeric" value={maxBodyKb} onChange={(e) => setMaxBodyKb(e.target.value)} />
        </Field>
        <Field label="Keep what was captured for (hours)">
          <input inputMode="numeric" value={retention} onChange={(e) => setRetention(e.target.value)} />
        </Field>
        <Field label="Never inspect these websites (one per line)" wide hint="e.g. bank.com, full:accounts.google.com, keyword:pay">
          <textarea rows={4} value={bypass} onChange={(e) => setBypass(e.target.value)} spellCheck={false} />
        </Field>
      </div>
      <div className="toggle-list">
        <Toggle
          label="Skip apps that refuse inspection"
          description="Stop inspecting a website after its app keeps rejecting the connection (certificate pinning)."
          checked={autoBypass}
          onChange={setAutoBypass}
        />
        <Toggle
          label="Block QUIC for inspected devices"
          description="Browsers then fall back to a connection type that can be inspected."
          checked={blockQuic}
          onChange={setBlockQuic}
        />
      </div>

      {confirming && (
        <ConfirmDialog
          title="Turn on HTTPS inspection?"
          confirmLabel="Turn on inspection"
          danger
          acknowledge="I understand and will only inspect devices whose users have given informed consent."
          onCancel={() => setConfirming(false)}
          onConfirm={() => {
            setConfirming(false);
            void setEnabled(true);
          }}
        >
          <p>
            HTTPS inspection decrypts the secure web traffic of devices on your hotspot, including passwords, messages and
            other private data.
          </p>
          <ul className="notes">
            <li>
              Intercepting other people's communications without their consent is illegal in many countries. Use it only
              on your own devices or with the informed consent of each device's user.
            </li>
            <li>
              Each device must still be allowed one by one, and its user must accept the terms on the sign-in page and
              install the Captun certificate before anything is inspected.
            </li>
            <li>Banking and certificate-pinned apps stop working while inspected unless they are bypassed.</li>
            <li>Captured content is stored encrypted on this computer and deleted after the retention period.</li>
          </ul>
        </ConfirmDialog>
      )}
    </Card>
  );
}

function PortalSection({ current }: { current: PortalConfig }) {
  const { saveConfig } = useServiceCore();
  const [enabled, setEnabled] = useState(current.enabled);
  const [showTerms, setShowTerms] = useState(current.show_terms);
  const [password, setPassword] = useState(current.password ?? "");
  const [hours, setHours] = useState(String(current.session_hours));

  const sessionHours = optNumber(hours);
  const error = sessionHours === undefined || sessionHours < 1 || !Number.isInteger(sessionHours) ? "Session length must be at least 1 hour." : null;
  const next: PortalConfig = {
    enabled,
    show_terms: showTerms,
    password: password === "" ? undefined : password,
    session_hours: sessionHours ?? current.session_hours,
  };
  const dirty =
    enabled !== current.enabled ||
    showTerms !== current.show_terms ||
    password !== (current.password ?? "") ||
    next.session_hours !== current.session_hours;

  return (
    <Card title="Sign-in page" actions={<SaveButton dirty={dirty} disabled={!!error} onSave={() => saveConfig((c) => (c.portal = next), "Sign-in page settings saved")} />}>
      <div className="toggle-list">
        <Toggle
          label="Show a sign-in page to new devices"
          description="Devices see it before they get internet access."
          checked={enabled}
          onChange={setEnabled}
        />
        <Toggle label="Require accepting the usage terms" checked={showTerms} disabled={!enabled} onChange={setShowTerms} />
      </div>
      {error && <div className="inline-alert inline-alert-danger">{error}</div>}
      <div className="form-grid">
        <Field label="Sign-in password" hint="Leave empty for no password.">
          <input type="password" value={password} disabled={!enabled} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" />
        </Field>
        <Field label="Session length (hours)">
          <input inputMode="numeric" value={hours} disabled={!enabled} onChange={(e) => setHours(e.target.value)} />
        </Field>
      </div>
    </Card>
  );
}

function GroupsSection({ config }: { config: Config }) {
  const { saveConfig } = useServiceCore();
  const [editing, setEditing] = useState<GroupConfig | "new" | null>(null);
  const [deleting, setDeleting] = useState<GroupConfig | null>(null);
  const groups = config.group ?? [];
  const refs = deleting ? groupReferences(config, deleting.id) : [];

  return (
    <Card
      title="Device groups"
      actions={
        <button className="button" onClick={() => setEditing("new")}>
          <Plus size={14} aria-hidden="true" /> Add group
        </button>
      }
    >
      {groups.length === 0 ? (
        <p className="muted">A group gives several devices the same outbound, DNS server, speed limit and data allowance.</p>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>Group</th>
              <th>Outbound</th>
              <th>DNS server</th>
              <th>Speed limit down / up</th>
              <th>Data allowance</th>
              <th aria-label="Actions" />
            </tr>
          </thead>
          <tbody>
            {groups.map((g) => (
              <tr key={g.id}>
                <td>
                  <div className="cell-main">{g.name ?? g.id}</div>
                  <div className="cell-sub mono">{g.id}</div>
                </td>
                <td>{g.egress ? egressLabel(config, g.egress) : "default"}</td>
                <td>{g.dns_upstream ?? "default"}</td>
                <td>
                  {formatKbps(g.limit?.down_kbps)} / {formatKbps(g.limit?.up_kbps)}
                </td>
                <td>{g.quota ? describeQuota(g.quota) : "—"}</td>
                <td className="row-actions">
                  <button className="icon-button" aria-label={`Edit group ${g.id}`} onClick={() => setEditing(g)}>
                    <Pencil size={14} />
                  </button>
                  <button className="icon-button" aria-label={`Delete group ${g.id}`} onClick={() => setDeleting(g)}>
                    <Trash2 size={14} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {editing && <GroupEditor initial={editing === "new" ? null : editing} config={config} onClose={() => setEditing(null)} />}
      {deleting &&
        (refs.length > 0 ? (
          <Modal
            title={`Cannot delete group ${deleting.name ?? deleting.id}`}
            onClose={() => setDeleting(null)}
            footer={
              <button className="button" onClick={() => setDeleting(null)}>
                Close
              </button>
            }
          >
            <p>The group is still in use by:</p>
            <ul className="notes">
              {refs.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          </Modal>
        ) : (
          <ConfirmDialog
            title="Delete group"
            confirmLabel="Delete"
            danger
            onCancel={() => setDeleting(null)}
            onConfirm={() => {
              const id = deleting.id;
              setDeleting(null);
              void saveConfig((c) => (c.group = optList((c.group ?? []).filter((g) => g.id !== id))), "Group deleted");
            }}
          >
            Delete group <strong>{deleting.name ?? deleting.id}</strong>?
          </ConfirmDialog>
        ))}
    </Card>
  );
}

function GroupEditor({ initial, config, onClose }: { initial: GroupConfig | null; config: Config; onClose: () => void }) {
  const { saveConfig } = useServiceCore();
  const [id, setId] = useState(initial?.id ?? "");
  const [name, setName] = useState(initial?.name ?? "");
  const [egress, setEgress] = useState(initial?.egress ?? "");
  const [dns, setDns] = useState(initial?.dns_upstream ?? "");
  const [speedForm, setSpeedForm] = useState(() => speedToForm(initial?.limit));
  const [quotaForm, setQuotaForm] = useState(() => quotaToForm(initial?.quota));
  const speed = formToSpeed(speedForm);
  const quota = formToQuota(quotaForm);

  const idError = initial
    ? null
    : id.trim() === ""
      ? "Required."
      : (config.group ?? []).some((g) => g.id === id.trim())
        ? "Already used."
        : null;
  const choices = usableEgresses(config);
  const egressOff = egress !== "" && !choices.some((e) => e.id === egress);

  const save = async () => {
    const group: GroupConfig = {
      id: initial?.id ?? id.trim(),
      name: opt(name),
      egress: opt(egress),
      dns_upstream: opt(dns),
      quota: quota.quota,
      limit: speed.limit,
    };
    const ok = await saveConfig((c) => {
      const list = c.group ?? [];
      const index = list.findIndex((g) => g.id === group.id);
      if (index >= 0) list[index] = group;
      else list.push(group);
      c.group = list;
    }, initial ? "Group updated" : "Group added");
    if (ok) onClose();
  };

  return (
    <Modal
      wide
      title={initial ? `Edit group ${initial.name ?? initial.id}` : "Add group"}
      onClose={onClose}
      footer={
        <>
          <button className="button" onClick={onClose}>
            Cancel
          </button>
          <button className="button button-primary" disabled={!!idError || !!speed.error || egressOff || !!quota.error} onClick={() => void save()}>
            Save
          </button>
        </>
      }
    >
      <div className="dialog-columns">
        <Rows>
          <Section title="Group" />
          <Row label="ID" error={idError} hint={initial ? undefined : "short, for rules"}>
            <input className="input-l" value={initial?.id ?? id} disabled={!!initial} onChange={(e) => setId(e.target.value)} spellCheck={false} data-autofocus />
          </Row>
          <Row label="Name">
            <input className="input-l" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Kids" />
          </Row>
          <Section title="Internet" />
          <Row label="Outbound" error={egressOff ? "Turned off: pick another, or turn it on under Outbound." : null}>
            <select className="input-l" value={egress} onChange={(e) => setEgress(e.target.value)}>
              <option value="">Default ({egressLabel(config, config.network.default_egress)})</option>
              {egressOff && <option value={egress}>{egressLabel(config, egress)} (off)</option>}
              {choices.map((e) => (
                <option key={e.id} value={e.id}>
                  {egressName(e)}
                </option>
              ))}
            </select>
          </Row>
          <Row label="DNS server">
            <select className="input-l" value={dns} onChange={(e) => setDns(e.target.value)}>
              <option value="">Default ({config.dns.default_upstream})</option>
              {config.dns.upstream.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.id}
                </option>
              ))}
            </select>
          </Row>
        </Rows>
        <Rows>
          <Section title="Speed limit" />
          <SpeedRows form={speedForm} onChange={setSpeedForm} />
          <Section title="Data allowance" />
          <QuotaRows
            form={quotaForm}
            onChange={setQuotaForm}
            error={quota.error}
            inherited={config.network.device_quota ? `every device's: ${describeAmount(config.network.device_quota)}` : undefined}
          />
        </Rows>
      </div>
      <p className="muted small">Each device in the group gets these on its own: its own speed limit and its own allowance.</p>
    </Modal>
  );
}
