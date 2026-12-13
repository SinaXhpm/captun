import { useState } from "react";
import { Cable, Info } from "lucide-react";
import { api, errorMessage } from "../api";
import { Card, Field } from "../components/Form";
import { MoreLink } from "../components/QuickSettings";
import { adapterDetails, cableAdapters, sameAdapter } from "../configUtils";
import { useNav } from "../nav";
import { useServiceCore, useServiceStatus } from "../service";
import { ADMIN_PROMPT, serviceRunning, startServiceAndWait, useAdapters } from "../system";
import type { Config } from "../types";
import { openSettingsAt } from "./Settings";
import type { ShareMode } from "./share";

type Step = "service" | "start";

/**
 * Cable sharing as Home's big button drives it: the devices, a switch or
 * access points plug into one of this computer's network adapters and get
 * their addresses and internet from Captun. The usual way for a server or a
 * small computer without Wi-Fi. Its adapter is picked on Home's card; the
 * rest is in Settings → Cable sharing.
 */
export function useCable(): ShareMode {
  const { config, run, refreshConfig, refreshStatus } = useServiceCore();
  const status = useServiceStatus();
  const nav = useNav();
  const [step, setStep] = useState<Step | null>(null);
  const [stopping, setStopping] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const cable = config?.access_network;
  const live = status?.access_network;
  const on = live?.running ?? false;
  const busy = step !== null || stopping;
  const adapter = cable?.interface ?? null;
  const failure = error ?? live?.error ?? null;
  const settings = () => {
    openSettingsAt("cable");
    nav("settings");
  };

  /** Turns cable sharing on in the settings if needed, starts the service if needed, then sharing. */
  const start = async () => {
    setError(null);
    let current: Step = "start";
    try {
      if (cable && !cable.enabled) {
        const draft = structuredClone(await api.getConfig());
        draft.access_network.enabled = true;
        await api.setConfig(draft);
      }
      if (!(await serviceRunning())) {
        current = "service";
        setStep("service");
        await startServiceAndWait();
      }
      current = "start";
      setStep("start");
      // A service that just started may be bringing it up by itself (autostart).
      const now = await api.getStatus().catch(() => null);
      if (now?.access_network.running) return;
      await api.startAccessNetwork();
    } catch (e) {
      setError(`${current === "service" ? "Captun could not start: " : ""}${errorMessage(e)}`);
    } finally {
      setStep(null);
      await Promise.all([refreshConfig(), refreshStatus()]);
    }
  };

  const stop = async () => {
    setStopping(true);
    await run(api.stopAccessNetwork, "Could not stop cable sharing");
    await refreshStatus();
    setStopping(false);
  };

  const base = {
    id: "cable" as const,
    label: "Network cable",
    hint: "A PC, switch or router",
    icon: Cable,
    active: on || busy,
    settings: busy ? undefined : settings,
    card: config ? <CableCard config={config} locked={on || busy} onMore={settings} /> : undefined,
  };

  if (busy) {
    const text = step === "service" ? `Starting Captun… ${ADMIN_PROMPT.during}` : stopping ? "Turning off…" : "Turning on…";
    return { ...base, phase: "busy", action: null, status: text };
  }
  if (on) {
    const devices = live?.leases ?? 0;
    return {
      ...base,
      phase: "on",
      action: { label: "Stop", run: () => void stop() },
      status: `Sharing over the cable on ${live?.interface ?? adapter ?? "?"} · ${devices} device${devices === 1 ? "" : "s"}`,
    };
  }
  if (!adapter) {
    return {
      ...base,
      phase: "off",
      action: { label: "Set up", run: settings },
      status: "Share this computer's internet over a network cable",
      detail: "Pick the network adapter the cable plugs into: an Ethernet port, or a USB-to-Ethernet adapter.",
    };
  }
  return {
    ...base,
    phase: failure ? "error" : "off",
    action: { label: failure ? "Try again" : "Start", hint: ADMIN_PROMPT.before, run: () => void start() },
    status: failure ? "Cable sharing is off" : `Ready to share on ${adapter}`,
    detail: failure ? (
      <span className="hero-problem" title={failure}>
        {failure}
      </span>
    ) : (
      "Plug a computer, a switch or a Wi-Fi router into it."
    ),
  };
}

/**
 * Home's card for cable sharing: the network adapter the cable plugs into,
 * picked in place, and the addresses the devices get. The adapter is kept
 * while sharing: a running cable share would not move to another one.
 */
function CableCard({ config, locked, onMore }: { config: Config; locked: boolean; onMore: () => void }) {
  const { saveConfig } = useServiceCore();
  const { adapters } = useAdapters();
  const cable = config.access_network;
  const chosen = cable.interface ?? "";
  const candidates = cableAdapters(adapters);
  const missing = chosen !== "" && adapters !== null && !candidates.some((a) => sameAdapter(a.name, chosen));
  const none = adapters !== null && candidates.length === 0;

  const pick = (name: string) =>
    void saveConfig((c) => {
      c.access_network.interface = name;
    }, `Cable sharing will use ${name}`);

  return (
    <Card
      title={
        <span className="title-with-icon">
          <Cable size={15} aria-hidden="true" /> Network cable
        </span>
      }
      actions={<MoreLink onClick={onMore} label="Cable sharing settings" />}
    >
      <Field
        label="Network adapter"
        hint={locked ? "Stop sharing to change it." : none ? "No free adapter: plug in a USB-to-Ethernet one." : undefined}
        error={missing && !locked ? "This adapter is not connected or is turned off." : null}
      >
        <select value={chosen} disabled={locked} onChange={(e) => pick(e.target.value)}>
          {chosen === "" && (
            <option value="" disabled>
              Choose an adapter…
            </option>
          )}
          {missing && <option value={chosen}>{chosen} (not found)</option>}
          {candidates.map((a) => (
            <option key={a.index} value={a.name}>
              {a.name} — {adapterDetails(a)}
            </option>
          ))}
        </select>
      </Field>
      <p className="quick-state">
        <Info size={14} aria-hidden="true" />
        <span>
          Devices get {cable.dhcp_start}–{cable.dhcp_end}; this computer is {cable.gateway}.
        </span>
      </p>
    </Card>
  );
}
