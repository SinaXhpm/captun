import { useMemo, useState } from "react";
import { Ban, Check, Pause, Pencil, Play, Search, Trash2, Users } from "lucide-react";
import { api } from "../api";
import { deviceAddress, deviceName, egressLabel, egressName, isWaiting, profileFor, usableEgresses } from "../configUtils";
import { AddressChip } from "../components/AddressChip";
import { QuotaRows, SpeedRows, describeAmount, describeQuota, describeUse, formToQuota, formToSpeed, quotaToForm, speedToForm } from "../components/Limits";
import { Empty, EmptyState, Pill, Toggle } from "../components/Form";
import { Row, Rows, Section } from "../components/Rows";
import { ConfirmDialog, Modal } from "../components/Modal";
import { daysLabel, formatAgo, formatBytes, formatKbps, formatRate } from "../format";
import { useNav } from "../nav";
import { useClients, useDeviceTraffic, useServiceCore, useServiceStatus } from "../service";
import { MenuButton } from "../components/Menu";
import { KIND_ICON, KIND_LABEL, kindOf, makerOf, useMakers } from "../devices";
import type { ClientProfile, ClientState, ClientView, Config, MacAddr, RuleConfig, TrafficStats } from "../types";
import { openSettingsAt } from "./Settings";
import { opt } from "../validation";

type Filter = "all" | "online" | "pending" | "blocked";

const FILTER_LABEL: Record<Filter, string> = { all: "All", online: "Online", pending: "Waiting", blocked: "Blocked" };

const STATE_TONE: Record<ClientState, "ok" | "warn" | "danger"> = { approved: "ok", pending: "warn", blocked: "danger" };
const STATE_LABEL: Record<ClientState, string> = { approved: "allowed", pending: "waiting", blocked: "blocked" };

export function Clients() {
  const { connected, config, run, saveClient } = useServiceCore();
  const clients = useClients();
  const nav = useNav();
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<ClientView | null>(null);
  // Makers' names come from a table loaded the first time this page opens.
  useMakers();
  const [forgetting, setForgetting] = useState<ClientView | null>(null);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return clients
      .filter((c) => {
        if (filter === "online" && !c.online) return false;
        if (filter === "pending" && !isWaiting(c, config)) return false;
        if (filter === "blocked" && c.state !== "blocked") return false;
        if (!q) return true;
        return [deviceName(c), c.hostname ?? "", c.mac, ...c.addrs].some((s) => s.toLowerCase().includes(q));
      })
      .sort(
        (a, b) =>
          Number(b.online) - Number(a.online) ||
          Number(isWaiting(b, config)) - Number(isWaiting(a, config)) ||
          deviceName(a).localeCompare(deviceName(b)),
      );
  }, [clients, filter, query, config]);

  if (!connected) {
    return (
      <EmptyState icon={Users} title="No devices yet" action={<button className="button button-primary" onClick={() => nav("home")}>Start sharing</button>}>
        Devices show up here when they join your hotspot or a USB phone goes online.
      </EmptyState>
    );
  }
  if (!config) return <Empty>Loading…</Empty>;

  const pause = (c: ClientView, until: number | null) =>
    void saveClient(
      { ...profileFor(config, c), paused_until_ms: until ?? undefined },
      until ? `${deviceName(c)} is paused ${untilWords(until)}` : `${deviceName(c)} has internet again`,
    );

  const setState = (c: ClientView, state: ClientState) =>
    void saveClient({ ...profileFor(config, c), state }, state === "approved" ? `${deviceName(c)} allowed` : `${deviceName(c)} blocked`);

  return (
    <div className="page">
      <div className="toolbar">
        <div className="segmented" role="group" aria-label="Filter devices">
          {(["all", "online", "pending", "blocked"] as Filter[]).map((f) => (
            <button key={f} aria-pressed={filter === f} onClick={() => setFilter(f)}>
              {FILTER_LABEL[f]}
            </button>
          ))}
        </div>
        <label className="search">
          <Search size={14} aria-hidden="true" />
          <input placeholder="Search name or address" aria-label="Search devices" value={query} onChange={(e) => setQuery(e.target.value)} />
        </label>
      </div>

      <ThisComputer />

      {visible.length === 0 ? (
        clients.length === 0 ? (
          <EmptyState icon={Users} title="No devices yet">
            Devices show up here as soon as they join.
          </EmptyState>
        ) : (
          <Empty>No device matches.</Empty>
        )
      ) : (
        <ul className="device-list">
          {visible.map((c) => {
            const address = c.online ? deviceAddress(c) : undefined;
            const maker = makerOf(c.mac);
            const kind = kindOf(c, maker);
            const Icon = KIND_ICON[kind];
            const paused = c.paused_until_ms != null && c.paused_until_ms > Date.now() ? c.paused_until_ms : null;
            const detail = `${maker ? `${maker} · ` : ""}${c.online ? `via ${egressLabel(config, c.effective_egress)}` : `seen ${formatAgo(c.last_seen_ms)}`}`;
            return (
              <li key={c.mac} className={c.online ? "device" : "device device-offline"}>
                <span className={c.online ? "device-icon device-icon-on" : "device-icon"} title={`${KIND_LABEL[kind]}${maker ? ` by ${maker}` : ""}`}>
                  <Icon size={16} aria-hidden="true" />
                </span>
                <div className="device-body">
                  <div className="cell-main">
                    {deviceName(c)}
                    {(c.state === "blocked" || isWaiting(c, config)) && <Pill tone={STATE_TONE[c.state]}>{STATE_LABEL[c.state]}</Pill>}
                    {(c.limit?.down_kbps != null || c.limit?.up_kbps != null) && (
                      <span className="tag" title={`Speed limit: down ${formatKbps(c.limit?.down_kbps)}, up ${formatKbps(c.limit?.up_kbps)}`}>
                        speed limit
                      </span>
                    )}
                    {c.quota && (
                      <span className={c.quota.over ? "tag tag-warn" : "tag"} title={`Data allowance: ${describeQuota(c.quota.quota)}. ${describeUse(c.quota)}`}>
                        {c.quota.over
                          ? c.quota.quota.then_kbps != null
                            ? "allowance used: slowed"
                            : "allowance used up"
                          : `${formatBytes(c.quota.used)} of ${formatBytes(c.quota.allowed)}`}
                      </span>
                    )}
                    {c.online && c.over_limit && (
                      <span className="tag tag-warn" title="The hotspot is at its device limit; this device waits for a free slot.">
                        hotspot full
                      </span>
                    )}
                    {c.via_proxy && (
                      <span className="tag" title="It goes online through Captun's proxy server, not on a network Captun shares.">
                        proxy
                      </span>
                    )}
                    {c.inspect_tls && c.tls_consented && <span className="tag tag-warn">HTTPS inspected</span>}
                    {c.capture && (
                      <span className="tag tag-accent" title="Its connections show on the Capture page.">
                        recorded
                      </span>
                    )}
                    {paused && (
                      <span className="tag tag-warn" title="No internet until then; it comes back by itself.">
                        paused {untilWords(paused)}
                      </span>
                    )}
                  </div>
                  <div className="cell-sub">
                    {address && (
                      <>
                        <AddressChip address={address} small />
                        {" · "}
                      </>
                    )}
                    {detail}
                  </div>
                </div>
                {c.online && <DeviceRate mac={c.mac} listed={c.traffic} />}
                <div className="row-actions">
                  {isWaiting(c, config) && (
                    <button className="button button-primary" onClick={() => setState(c, "approved")}>
                      <Check size={14} aria-hidden="true" /> Allow
                    </button>
                  )}
                  {c.state === "blocked" && (
                    <button className="button" onClick={() => setState(c, "approved")}>
                      Unblock
                    </button>
                  )}
                  {paused && c.state !== "blocked" ? (
                    <button className="icon-button" aria-label={`Resume ${deviceName(c)}`} title="Give internet back now" onClick={() => pause(c, null)}>
                      <Play size={14} />
                    </button>
                  ) : (
                    c.state === "approved" && <PauseMenu name={deviceName(c)} onPause={(until) => pause(c, until)} />
                  )}
                  {c.state !== "blocked" && (
                    <button className="icon-button" aria-label={`Block ${deviceName(c)}`} title="Block" onClick={() => setState(c, "blocked")}>
                      <Ban size={14} />
                    </button>
                  )}
                  <button className="icon-button" aria-label={`Edit ${deviceName(c)}`} title="Details and settings" onClick={() => setEditing(c)}>
                    <Pencil size={14} />
                  </button>
                  {!c.online && (
                    <button className="icon-button" aria-label={`Forget ${deviceName(c)}`} title="Forget" onClick={() => setForgetting(c)}>
                      <Trash2 size={14} />
                    </button>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {editing && <ClientEditor view={editing} config={config} onClose={() => setEditing(null)} />}
      {forgetting && (
        <ConfirmDialog
          title="Forget device"
          confirmLabel="Forget"
          danger
          onCancel={() => setForgetting(null)}
          onConfirm={() => {
            const mac = forgetting.mac;
            setForgetting(null);
            void run(() => api.forgetClient(mac), "Could not forget the device", "Device forgotten");
          }}
        >
          Remove <strong>{deviceName(forgetting)}</strong> ({forgetting.mac}) and all its settings? If it reconnects it is treated
          as a new device.
        </ConfirmDialog>
      )}
    </div>
  );
}

/** "until 15:30", "until 7:00 tomorrow": when a pause ends, in few words. */
function untilWords(until: number): string {
  const end = new Date(until);
  const time = end.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  const today = new Date();
  const tomorrow = new Date(today.getFullYear(), today.getMonth(), today.getDate() + 1);
  if (end.toDateString() === today.toDateString()) return `until ${time}`;
  if (end.toDateString() === tomorrow.toDateString()) return `until ${time} tomorrow`;
  return `until ${end.toLocaleString([], { weekday: "short", hour: "numeric", minute: "2-digit" })}`;
}

/** Pausing a device's internet for a while: a small menu of how long. */
function PauseMenu({ name, onPause }: { name: string; onPause: (until: number) => void }) {
  // The times are worked out at the pick, not when the list was drawn.
  const morning = () => {
    const now = new Date();
    return new Date(now.getFullYear(), now.getMonth(), now.getDate() + (now.getHours() >= 7 ? 1 : 0), 7).getTime();
  };
  return (
    <MenuButton
      icon={Pause}
      label={`Pause ${name}`}
      title="Pause its internet"
      items={[
        { label: "For 15 minutes", onPick: () => onPause(Date.now() + 15 * 60_000) },
        { label: "For 1 hour", onPick: () => onPause(Date.now() + 60 * 60_000) },
        { label: new Date().getHours() >= 7 ? "Until 7:00 tomorrow" : "Until 7:00", onPick: () => onPause(morning()) },
      ]}
    />
  );
}

/**
 * A device's speeds right now. It redraws by itself every second as they
 * come; the list around it does not. `listed` is what the device list said,
 * until the service sends the device's speeds.
 */
function DeviceRate({ mac, listed }: { mac: MacAddr; listed: TrafficStats }) {
  const traffic = useDeviceTraffic(mac) ?? listed;
  return (
    <div className="device-rate mono" title="Download / upload right now">
      <span>↓ {formatRate(traffic.rx_bps)}</span>
      <span>↑ {formatRate(traffic.tx_bps)}</span>
    </div>
  );
}

/** What a device has downloaded and uploaded so far, kept current. */
function DataUsed({ mac, listed }: { mac: MacAddr; listed: TrafficStats }) {
  const traffic = useDeviceTraffic(mac) ?? listed;
  return (
    <>
      ↓ {formatBytes(traffic.rx_bytes)} · ↑ {formatBytes(traffic.tx_bytes)}
    </>
  );
}

/**
 * How a device's data allowance stands, from the latest device list, with a
 * way to start it over or give it more for now.
 */
function AllowanceNow({ mac }: { mac: MacAddr }) {
  const { run } = useServiceCore();
  const use = useClients().find((c) => c.mac === mac)?.quota;
  if (!use) return null;
  return (
    <div className="allowance">
      <span className="allowance-label">This period</span>
      <span className={use.over ? "allowance-text allowance-over" : "allowance-text"}>{describeUse(use)}</span>
      <span className="allowance-actions">
        <button className="link-button" onClick={() => void run(() => api.addQuota(mac, 1024), "Could not give more", "1 GB more for now")}>
          Add 1 GB
        </button>
        <button className="link-button" onClick={() => void run(() => api.resetQuota(mac), "Could not start it over", "Allowance started over")}>
          Start over
        </button>
      </span>
    </div>
  );
}

/**
 * This computer's address on the hotspot and what devices may reach, with a
 * way to change it: the addresses here are what devices use to find each
 * other and this computer.
 */
function ThisComputer() {
  const { config } = useServiceCore();
  const status = useServiceStatus();
  const nav = useNav();
  const gateway = status?.hotspot.state === "running" ? status.hotspot.gateway : status?.access_network.gateway;
  if (!gateway || !config) return null;
  const { block_host, isolate_clients, block_host_lan } = config.network;
  const reach = [
    !block_host && "this computer",
    !isolate_clients && status?.capabilities.wifi_isolation && "each other",
    !block_host_lan && "your home network",
  ].filter(Boolean);
  return (
    <p className="this-computer">
      <span>This computer:</span>
      <AddressChip address={gateway} />
      <span className="this-computer-reach">Devices reach {reach.length > 0 ? `the internet, ${reach.join(", ")}` : "the internet only"}.</span>
      <button
        className="link-button"
        onClick={() => {
          openSettingsAt("access");
          nav("settings");
        }}
      >
        Change
      </button>
    </p>
  );
}

/** Every half hour of a day, "00:00" to "23:30". */
const HALF_HOURS = Array.from({ length: 48 }, (_, i) => `${String(Math.floor(i / 2)).padStart(2, "0")}:${i % 2 ? "30" : "00"}`);

/**
 * A time of day as a short list of half hours, 24-hour as the service keeps
 * it: the same width in every language, where a time box with AM/PM is not.
 * A time set elsewhere (say 22:15, in Rules) stays listed.
 */
function ClockSelect({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  return (
    <select className="input-time" value={value} onChange={(e) => onChange(e.target.value)} aria-label={label}>
      {!HALF_HOURS.includes(value) && <option value={value}>{value}</option>}
      {HALF_HOURS.map((t) => (
        <option key={t} value={t}>
          {t}
        </option>
      ))}
    </select>
  );
}

/** The rule a device's dialog keeps for its internet hours: by its name and its one device. */
function hoursRuleIndex(config: Config, mac: MacAddr): number {
  return (config.rule ?? []).findIndex(
    (r) => r.name?.startsWith("Internet hours") && r.clients?.length === 1 && r.clients[0] === mac && r.action === "deny" && !!r.schedule,
  );
}

function ClientEditor({ view, config, onClose }: { view: ClientView; config: Config; onClose: () => void }) {
  const { saveClient, saveConfig } = useServiceCore();
  const base = profileFor(config, view);
  // Internet hours: a rule that denies the device outside them, at the top of
  // the rules so nothing below lets it through.
  const hoursRule = config.rule?.[hoursRuleIndex(config, view.mac)];
  const hoursWere = { on: !!hoursRule?.enabled, from: hoursRule?.schedule?.end ?? "07:00", to: hoursRule?.schedule?.start ?? "22:00" };
  const [hoursOn, setHoursOn] = useState(hoursWere.on);
  const [hoursFrom, setHoursFrom] = useState(hoursWere.from);
  const [hoursTo, setHoursTo] = useState(hoursWere.to);
  const hoursChanged = hoursOn !== hoursWere.on || (hoursOn && (hoursFrom !== hoursWere.from || hoursTo !== hoursWere.to));
  // Days set for it in Rules are kept: the dialog changes only the times.
  const hoursDays = hoursRule?.schedule?.days?.length ? hoursRule.schedule.days : undefined;
  const hoursError = hoursOn && hoursFrom === hoursTo ? "Pick two different times." : null;
  const [alias, setAlias] = useState(base.alias ?? "");
  const [group, setGroup] = useState(base.group ?? "");
  const [egress, setEgress] = useState(base.egress ?? "");
  const [dns, setDns] = useState(base.dns_upstream ?? "");
  const [speedForm, setSpeedForm] = useState(() => speedToForm(base.limit));
  const [quotaForm, setQuotaForm] = useState(() => quotaToForm(base.quota));
  const [inspect, setInspect] = useState(base.inspect_tls);
  const [capture, setCapture] = useState(base.capture ?? false);
  const [saving, setSaving] = useState(false);

  const groupConfig = config.group?.find((g) => g.id === group);
  const inheritedEgress = groupConfig?.egress ?? config.network.default_egress;
  const inheritedDns = groupConfig?.dns_upstream ?? config.dns.default_upstream;
  const inheritedQuota = groupConfig?.quota ?? config.network.device_quota;
  const speed = formToSpeed(speedForm);
  const quota = formToQuota(quotaForm);
  const aliasError = [...alias].length > 64 ? "At most 64 characters." : null;
  const egressChoices = usableEgresses(config);
  const egressOff = egress !== "" && !egressChoices.some((e) => e.id === egress);
  const consent = base.tls_consent;
  const consentCurrent = consent != null && consent.terms_version >= config.tls_inspection.terms_version;

  const save = async () => {
    setSaving(true);
    const profile: ClientProfile = {
      ...base,
      alias: opt(alias),
      group: opt(group),
      egress: opt(egress),
      dns_upstream: opt(dns),
      quota: quota.quota,
      limit: speed.limit,
      inspect_tls: inspect,
      capture,
    };
    // With the hours changed, the device and its rule are saved together.
    const ok = hoursChanged
      ? await saveConfig((c) => {
          const clients = c.client ?? [];
          const at = clients.findIndex((p) => p.mac === profile.mac);
          if (at >= 0) clients[at] = profile;
          else clients.push(profile);
          c.client = clients;
          const rules = c.rule ?? [];
          const old = hoursRuleIndex(c, view.mac);
          if (old >= 0) rules.splice(old, 1);
          if (hoursOn) {
            const rule: RuleConfig = {
              name: `Internet hours: ${opt(alias) ?? deviceName(view)}`,
              enabled: true,
              clients: [view.mac],
              schedule: { ...(hoursDays ? { days: hoursDays } : {}), start: hoursTo, end: hoursFrom },
              action: "deny",
            };
            rules.unshift(rule);
          }
          c.rule = rules.length > 0 ? rules : undefined;
        }, "Device updated")
      : await saveClient(profile, "Device updated");
    setSaving(false);
    if (ok) onClose();
  };

  return (
    <Modal
      wide
      title={`Edit ${deviceName(view)}`}
      onClose={onClose}
      footer={
        <>
          <button className="button" onClick={onClose}>
            Cancel
          </button>
          <button
            className="button button-primary"
            disabled={saving || !!speed.error || !!aliasError || egressOff || !!quota.error || !!hoursError}
            onClick={() => void save()}
          >
            Save
          </button>
        </>
      }
    >
      {/* What the device is, on one line: its address, where it is, its data. */}
      <div className="device-facts">
        <span className="mono" title="Hardware address">
          {view.mac}
        </span>
        {view.randomized_mac && (
          <span className="tag" title="The device may use a different address on each network">
            private
          </span>
        )}
        {view.addrs.map((a) => (
          <AddressChip key={a} address={a} small />
        ))}
        <span className="device-facts-muted">{view.online ? "online now" : `seen ${formatAgo(view.last_seen_ms)}`}</span>
        <span className="device-facts-muted">
          <DataUsed mac={view.mac} listed={view.traffic} />
        </span>
      </div>

      <div className="dialog-columns">
        <Rows>
          <Section title="Device" />
          <Row label="Name" error={aliasError} hint={view.hostname ? `calls itself ${view.hostname}` : undefined}>
            <input className="input-l" value={alias} onChange={(e) => setAlias(e.target.value)} placeholder={view.hostname ?? "e.g. Living room TV"} data-autofocus />
          </Row>
          <Row label="Group">
            <select className="input-l" value={group} onChange={(e) => setGroup(e.target.value)}>
              <option value="">No group</option>
              {(config.group ?? []).map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name ?? g.id}
                </option>
              ))}
            </select>
          </Row>
          <Section title="Internet" />
          <Row label="Outbound" error={egressOff ? "Turned off: pick another, or turn it on under Outbound." : null}>
            <select className="input-l" value={egress} onChange={(e) => setEgress(e.target.value)}>
              <option value="">Default ({egressLabel(config, inheritedEgress)})</option>
              {egressOff && <option value={egress}>{egressLabel(config, egress)} (off)</option>}
              {egressChoices.map((e) => (
                <option key={e.id} value={e.id}>
                  {egressName(e)}
                </option>
              ))}
            </select>
          </Row>
          <Row label="DNS server">
            <select className="input-l" value={dns} onChange={(e) => setDns(e.target.value)}>
              <option value="">Default ({inheritedDns})</option>
              {config.dns.upstream.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.id}
                </option>
              ))}
            </select>
          </Row>
          <Row label="Hours" error={hoursError} hint={hoursOn && hoursDays ? `only ${daysLabel(hoursDays)} (set in Rules)` : undefined}>
            <input type="checkbox" checked={hoursOn} onChange={(e) => setHoursOn(e.target.checked)} aria-label="Internet only between two times" />
            {hoursOn ? (
              <>
                <ClockSelect value={hoursFrom} onChange={setHoursFrom} label="Internet from" />
                <span className="unit">to</span>
                <ClockSelect value={hoursTo} onChange={setHoursTo} label="Internet until" />
              </>
            ) : (
              <span className="unit">any time</span>
            )}
          </Row>
          <Row label="Capture">
            <input
              type="checkbox"
              checked={capture}
              onChange={(e) => setCapture(e.target.checked)}
              aria-label="Record its connections"
              title="Each website and app connection it opens shows on the Capture page as it happens, kept in this computer's memory only."
            />
            <span className="unit">record its connections</span>
          </Row>
        </Rows>

        <Rows>
          <Section title="Speed limit" />
          <SpeedRows form={speedForm} onChange={setSpeedForm} inherited={groupConfig?.limit} />
          <Section title="Data allowance" />
          <QuotaRows
            form={quotaForm}
            onChange={setQuotaForm}
            error={quota.error}
            inherited={inheritedQuota ? `${groupConfig?.quota ? "its group's" : "every device's"}: ${describeAmount(inheritedQuota)}` : undefined}
          />
        </Rows>
      </div>

      {view.quota && <AllowanceNow mac={view.mac} />}

      <Toggle
        label="Allow HTTPS inspection for this device"
        checked={inspect}
        disabled={!config.tls_inspection.enabled}
        onChange={setInspect}
        description={
          !config.tls_inspection.enabled
            ? "HTTPS inspection is turned off for everyone (Settings)."
            : consentCurrent
              ? "The device's user accepted the current terms. Inspection is active while this is on."
              : "Takes effect only after the device's user accepts the terms on the sign-in page and installs the Captun certificate."
        }
      />
    </Modal>
  );
}
