import { useState } from "react";
import { Cable } from "lucide-react";
import { api, errorMessage } from "../api";
import { useNav } from "../nav";
import { useServiceCore, useServiceStatus } from "../service";
import { ADMIN_PROMPT, serviceRunning, startServiceAndWait } from "../system";
import { openSettingsAt } from "./Settings";
import type { ShareMode } from "./share";

type Step = "service" | "start";

/**
 * Cable sharing as Home's big button drives it: the devices, a switch or
 * access points plug into one of this computer's network adapters and get
 * their addresses and internet from Captun. The usual way for a server or a
 * small computer without Wi-Fi. Its adapter and addresses are set in
 * Settings → Cable sharing.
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

  const links = (
    <button className="link-button" onClick={settings}>
      Cable settings
    </button>
  );
  const base = { id: "cable" as const, label: "Cable", icon: Cable, active: on || busy, settings: busy ? undefined : settings };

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
      links,
    };
  }
  if (!adapter) {
    return {
      ...base,
      phase: "off",
      action: { label: "Set up", run: settings },
      status: "Share this computer's internet over a network cable",
      detail: "Pick the Ethernet or USB network adapter the devices, a switch or access points plug into.",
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
      `Devices get addresses ${cable?.dhcp_start}–${cable?.dhcp_end}`
    ),
    links,
  };
}
