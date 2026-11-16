import { useState } from "react";
import { CircleAlert, CircleCheck, Eye, EyeOff, Info } from "lucide-react";
import { AddressChip } from "../components/AddressChip";
import { Card, Empty, Toggle } from "../components/Form";
import { Row, Rows } from "../components/Rows";
import { deviceAddress, deviceName, egressLabel, isWaiting } from "../configUtils";
import { useInterval } from "../hooks";
import { useNav } from "../nav";
import { useClients, useServiceCore, useServiceStatus } from "../service";
import { ADMIN_PROMPT, startServiceAndWait } from "../system";
import type { ClientView, Config, ProxyConfig, ProxyStatus } from "../types";

/** What settings saved before there was a proxy server stand for. */
const DEFAULTS: ProxyConfig = { enabled: false, port: 7374, other_devices: true, socks5: true, http: true };

/** The saved proxy server settings. */
export function proxySettings(config: Config): ProxyConfig {
  return { ...DEFAULTS, ...config.proxy };
}

/** The bytes a name or password takes on the wire, which is what the proxy kinds limit. */
function bytes(text: string): number {
  return new TextEncoder().encode(text).length;
}

/**
 * The proxy server: a phone, a computer or a single app names this computer
 * as its proxy and goes online through Captun without joining a network it
 * shares, under the same rules, outbounds and limits as the devices that do.
 */
export function Proxy() {
  const { config } = useServiceCore();
  if (!config) return <Empty>Loading…</Empty>;
  return (
    <div className="page">
      <ProxyCard key={JSON.stringify(proxySettings(config))} config={config} />
      <HowTo />
    </div>
  );
}

function ProxyCard({ config }: { config: Config }) {
  const { saveConfig, refreshStatus, connected } = useServiceCore();
  const status = useServiceStatus();
  const saved = proxySettings(config);
  const [enabled, setEnabled] = useState(saved.enabled);
  const [others, setOthers] = useState(saved.other_devices);
  const [port, setPort] = useState(String(saved.port));
  const [socks5, setSocks5] = useState(saved.socks5);
  const [http, setHttp] = useState(saved.http);
  const [username, setUsername] = useState(saved.username ?? "");
  const [password, setPassword] = useState(saved.password ?? "");
  const [reveal, setReveal] = useState(false);
  const [saving, setSaving] = useState(false);

  const typedPort = /^\d{1,5}$/.test(port.trim()) ? Number(port.trim()) : NaN;
  const portError = !(typedPort >= 1024 && typedPort <= 65535)
    ? "A port from 1024 to 65535."
    : config.dns.enabled && typedPort === config.dns.port
      ? "Captun's DNS answers on this port."
      : config.web?.enabled && typedPort === config.web.port
        ? "Captun's pages for other devices are on this port."
        : null;
  const kindError = !socks5 && !http ? "Leave at least one on." : null;
  const name = username.trim();
  const loginError =
    name === "" && password === ""
      ? null
      : name === "" || password === ""
        ? "Enter both a name and a password, or neither."
        : name.includes(":")
          ? "The name cannot have a colon in it."
          : bytes(name) > 255 || bytes(password) > 255
            ? "Too long: 255 characters at most each."
            : null;
  const invalid = enabled && (portError !== null || kindError !== null || loginError !== null);

  // What is typed under the switch only counts while it is on.
  const next: ProxyConfig = enabled
    ? {
        enabled: true,
        port: typedPort,
        other_devices: others,
        socks5,
        http,
        ...(name !== "" && password !== "" ? { username: name, password } : {}),
      }
    : { ...saved, enabled: false };
  const dirty = JSON.stringify(next) !== JSON.stringify(saved);
  const asksLogin = name !== "" && password !== "";
  // While it is starting, look again every second rather than at the usual pace.
  const starting = saved.enabled && status != null && status.proxy !== undefined && status.proxy.state !== "running" && status.proxy.state !== "failed";
  useInterval(() => void refreshStatus(), 1000, starting);

  const save = async () => {
    setSaving(true);
    await saveConfig((c) => (c.proxy = next), next.enabled ? "Proxy server saved" : "Proxy server turned off");
    // The service starts or stops it as it takes the settings: say so at once.
    await refreshStatus();
    setSaving(false);
  };

  return (
    <Card
      title="Proxy server"
      actions={
        <button className="button button-primary" disabled={!dirty || invalid || saving} onClick={save}>
          Save
        </button>
      }
    >
      <div className="toggle-list">
        <Toggle
          label="Let devices and apps use Captun as their proxy"
          checked={enabled}
          onChange={setEnabled}
          description="A phone, a computer or a single app goes online through Captun without joining its hotspot: you enter this computer's address and a port as its proxy. It gets the same rules, outbound and limits as a device on the hotspot, and shows up under Devices."
        />
      </div>
      {enabled && (
        <Rows className="proxy-rows">
          <Row
            label="Who can use it"
            hint={
              others
                ? "Anyone on the same network as this computer. On a network you do not trust, ask for a name and password, or choose only this computer."
                : "Only programs on this computer, at the address 127.0.0.1."
            }
          >
            <select className="input-l" value={others ? "network" : "here"} onChange={(e) => setOthers(e.target.value === "network")}>
              <option value="network">Devices on my network</option>
              <option value="here">Only this computer</option>
            </select>
          </Row>
          <Row label="Port" error={portError} hint="Change it only if another program uses this one.">
            <input className="input-s" inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value)} aria-label="Port" />
          </Row>
          {/* Not a Row: that is one label around its controls, and each of these two has its own. */}
          <div className="row">
            <span className="row-label">Kinds of proxy</span>
            <span className="row-control">
              <span className="check-row" role="group" aria-label="Kinds of proxy">
                <label>
                  <input type="checkbox" checked={socks5} onChange={(e) => setSocks5(e.target.checked)} />
                  SOCKS5
                </label>
                <label>
                  <input type="checkbox" checked={http} onChange={(e) => setHttp(e.target.checked)} />
                  HTTP
                </label>
              </span>
              {kindError ? (
                <span className="row-error">{kindError}</span>
              ) : (
                <span className="row-hint">Both answer on the same port. Most apps can use either.</span>
              )}
            </span>
          </div>
          <Row
            label="Name and password"
            error={loginError}
            hint="Leave both empty to ask for none. A phone's own Wi-Fi proxy setting often has no place to enter them (Android has none), so leave them empty for those."
          >
            <input
              className="input-m"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Name"
              autoComplete="off"
              spellCheck={false}
              aria-label="Name devices sign in to the proxy with"
            />
            <span className="input-with-button proxy-password">
              <input
                type={reveal ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Password"
                autoComplete="new-password"
                spellCheck={false}
                aria-label="Password devices sign in to the proxy with"
              />
              <button type="button" className="icon-button" aria-label={reveal ? "Hide password" : "Show password"} onClick={() => setReveal((r) => !r)}>
                {reveal ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            </span>
          </Row>
        </Rows>
      )}
      {enabled && others && !asksLogin && !loginError && (
        <p className="reach-state reach-state-warn">
          <CircleAlert size={13} aria-hidden="true" /> Without a name and password, anyone on the same network as this computer can go online through it.
        </p>
      )}
      {dirty ? (
        <p className="reach-state">{invalid ? "Fix what is marked above, then save." : "Save to apply your changes."}</p>
      ) : (
        saved.enabled &&
        (connected ? <ProxyState saved={saved} status={status?.proxy} loaded={status != null} platform={status?.platform} /> : <ServiceDown />)
      )}
      {!dirty && saved.enabled && status?.proxy?.state === "running" && <ProxyUsers config={config} />}
    </Card>
  );
}

/** Captun's service is not running, and neither is its proxy server: starts it. */
function ServiceDown() {
  const { run } = useServiceCore();
  const [starting, setStarting] = useState(false);
  const start = async () => {
    setStarting(true);
    await run(startServiceAndWait, "Captun could not start");
    setStarting(false);
  };
  return (
    <div className="proxy-down">
      <p className="reach-state">
        <Info size={13} aria-hidden="true" /> Captun is not running yet, so its proxy server is not either. {ADMIN_PROMPT.before}
      </p>
      <button type="button" className="button button-small" disabled={starting} onClick={start}>
        {starting ? "Starting…" : "Start Captun"}
      </button>
    </div>
  );
}

/** Whether it runs, and what to enter on a device. */
function ProxyState({
  saved,
  status,
  loaded,
  platform,
}: {
  saved: ProxyConfig;
  status: ProxyStatus | undefined;
  loaded: boolean;
  platform: string | undefined;
}) {
  // Connected, and the first word on how things stand is on its way.
  if (!loaded) return null;
  // A service from before there was a proxy server.
  if (!status) {
    return (
      <p className="reach-state reach-state-warn" role="alert">
        <CircleAlert size={13} aria-hidden="true" /> The running service is older than this window and has no proxy server. Restart it under Settings, About.
      </p>
    );
  }
  if (status.state === "failed") {
    return (
      <p className="reach-state reach-state-warn" role="alert">
        <CircleAlert size={13} aria-hidden="true" /> Not running. {status.error ?? "Captun tries again shortly."}
      </p>
    );
  }
  if (status.state !== "running") {
    return (
      <p className="reach-state">
        <Info size={13} aria-hidden="true" /> Starting…
      </p>
    );
  }
  // Other devices never see a virtual machine's adapter or a VPN's.
  const places = saved.other_devices
    ? status.addresses.filter((a) => a.kind !== "virtual" && a.kind !== "vpn" && a.kind !== "loopback")
    : [{ address: "127.0.0.1", adapter: "this computer", kind: "loopback" as const, main: true }];
  const kinds = saved.socks5 && saved.http ? "SOCKS5 or HTTP" : saved.socks5 ? "SOCKS5" : "HTTP";
  return (
    <div className="web-access">
      {status.full && (
        <p className="reach-state reach-state-warn" role="alert">
          <CircleAlert size={13} aria-hidden="true" /> Busy: it turned new connections away in the last minute, as it had as many as it takes at once. The service's log says more.
        </p>
      )}
      <p className="reach-state reach-state-ok">
        <CircleCheck size={13} aria-hidden="true" /> Running. {saved.other_devices ? "On the device, enter this as its proxy:" : "In the program, enter this as its proxy:"}
      </p>
      {places.length === 0 ? (
        <p className="reach-state">This computer is on no network other devices could reach it through right now.</p>
      ) : (
        <dl className="facts facts-compact proxy-facts">
          <dt>{places.length > 1 ? "Address, one of" : "Address"}</dt>
          <dd>
            <ul className="web-access-places">
              {places.map((place) => (
                <li key={place.address}>
                  <AddressChip address={place.address} />
                  {saved.other_devices && <span className="web-access-where">{place.adapter}</span>}
                </li>
              ))}
            </ul>
          </dd>
          <dt>Port</dt>
          <dd>
            <AddressChip address={String(status.port ?? saved.port)} />
          </dd>
          <dt>Kind</dt>
          <dd>{kinds}</dd>
          {saved.username && (
            <>
              <dt>Sign-in</dt>
              <dd>
                the name <span className="mono">{saved.username}</span> and its password
              </dd>
            </>
          )}
        </dl>
      )}
      {saved.other_devices && platform === "linux" && (
        <p className="reach-state">
          If this computer has a firewall of its own turned on (ufw, firewalld), let port {status.port ?? saved.port} in there too.
        </p>
      )}
      <p className="reach-state">A proxy carries websites and apps. Calls and games that need UDP do not go through it.</p>
    </div>
  );
}

/** The devices going online through it right now. */
function ProxyUsers({ config }: { config: Config }) {
  const clients = useClients();
  const nav = useNav();
  const users = clients.filter((c: ClientView) => c.via_proxy && c.online);
  return (
    <div className="proxy-users">
      <div className="proxy-users-head">
        <strong>{users.length === 0 ? "No device is using it right now" : users.length === 1 ? "1 device is using it" : `${users.length} devices are using it`}</strong>
        <button type="button" className="link-button" onClick={() => nav("clients")}>
          Manage under Devices
        </button>
      </div>
      {config.network.quarantine_new_clients && (
        <p className="reach-state">A device that uses it for the first time waits until you allow it on the Devices page.</p>
      )}
      {users.length > 0 && (
        <ul className="proxy-users-list">
          {users.map((c) => {
            const address = deviceAddress(c);
            return (
              <li key={c.mac}>
                <span className="proxy-user-name">{deviceName(c)}</span>
                {address && <AddressChip address={address} small />}
                <span className="web-access-where">via {egressLabel(config, c.effective_egress)}</span>
                {c.state === "blocked" && <span className="tag tag-warn">blocked</span>}
                {isWaiting(c, config) && <span className="tag tag-warn">waiting to be allowed</span>}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

/** Where each kind of device takes a proxy. */
function HowTo() {
  return (
    <Card title="Setting it on a device">
      <p className="muted card-intro">
        Enter the address and port shown above. Where a device asks for the kind of proxy, HTTP is the usual one for a whole device and SOCKS5 for a single
        app.
      </p>
      <dl className="facts proxy-howto">
        <dt>Android</dt>
        <dd>Settings, Wi-Fi, your network, Edit. Set Proxy to Manual, then fill in Host name and Port.</dd>
        <dt>iPhone, iPad</dt>
        <dd>Settings, Wi-Fi, the (i) beside your network, Configure Proxy, Manual. Fill in Server and Port.</dd>
        <dt>Windows</dt>
        <dd>Settings, Network &amp; internet, Proxy. Under Manual proxy setup choose Set up, turn it on, then fill in the address and port.</dd>
        <dt>Mac</dt>
        <dd>System Settings, Network, your network, Details, Proxies. Turn on Web proxy and Secure web proxy, with the address and port in each.</dd>
        <dt>One app</dt>
        <dd>Many apps have their own proxy setting (Telegram, browsers, download managers). Choose SOCKS5 there, with the same address and port.</dd>
      </dl>
    </Card>
  );
}
