import { useState } from "react";
import { Cable, ChevronRight, Usb, Users, WifiOff } from "lucide-react";
import { Card } from "../components/Form";
import { PowerButton } from "../components/PowerButton";
import { QuickSettings } from "../components/QuickSettings";
import { useNav } from "../nav";
import { isWaiting } from "../configUtils";
import { useClients, useServiceCore } from "../service";
import { useHotspotSupport } from "../system";
import { useCable } from "./Cable";
import { useHotspot } from "./Hotspot";
import { useUsb } from "./Usb";

type ModeId = "wifi" | "usb" | "cable";

// The mode last picked, kept while the app runs.
let lastMode: ModeId | null = null;

/**
 * The first screen, laid out to fill the window without scrolling: the ways
 * to share (Wi-Fi hotspot, USB to phone, network cable) as tabs across the
 * top, the big wheel that starts or stops the one picked with what it is
 * doing beside it, then two cards of one shape: that way's own settings (the
 * Wi-Fi name and password, the phone, the cable's adapter) and the way
 * devices go out. Everything else about the devices (each one's outbound,
 * allowing or blocking) is on the Devices and Outbound pages.
 */
export function Home() {
  const support = useHotspotSupport();
  const wifi = useHotspot(support);
  const usb = useUsb();
  const cable = useCable();
  const { config } = useServiceCore();
  const [chosen, setChosen] = useState<ModeId | null>(lastMode);

  // What runs, else what this computer can do: without Wi-Fi, a server's
  // cable sharing once it has an adapter, else USB to a phone.
  const cableReady = !!config?.access_network.interface;
  const preferred: ModeId = wifi.active
    ? "wifi"
    : usb.active
      ? "usb"
      : cable.active
        ? "cable"
        : wifi.phase !== "unavailable"
          ? "wifi"
          : cableReady
            ? "cable"
            : "usb";
  const mode = chosen ?? preferred;
  const modes = [wifi, usb, cable];
  const current = mode === "wifi" ? wifi : mode === "usb" ? usb : cable;
  const choose = (id: ModeId) => {
    lastMode = id;
    setChosen(id);
  };
  const card = mode === "wifi" && wifi.phase === "unavailable" ? <OtherWays onPick={choose} /> : current.card;

  return (
    <div className="home">
      <div className="mode-switch" role="radiogroup" aria-label="Share over">
        {modes.map((m) => (
          <button key={m.id} role="radio" aria-checked={mode === m.id} className="mode" title={m.hint} onClick={() => choose(m.id)}>
            <m.icon size={18} aria-hidden="true" />
            <span className="mode-text">
              <span className="mode-label">
                {m.label}
                {m.active && <span className="mode-on" aria-label="on" />}
              </span>
              <span className="mode-hint">{m.hint}</span>
            </span>
          </button>
        ))}
      </div>
      <section className="hero" aria-label="Sharing">
        <PowerButton phase={current.phase} label={current.action?.label ?? "Wait"} title={current.action?.hint} onClick={current.action?.run} />
        <div className="hero-text">
          <h2 className="hero-status" aria-live="polite">
            {current.status}
          </h2>
          {current.detail && <div className="hero-detail">{current.detail}</div>}
          <DevicesLine sharing={modes.some((m) => m.phase === "on")} />
          {current.links && <div className="hero-links">{current.links}</div>}
        </div>
      </section>
      <QuickSettings>{card}</QuickSettings>
      {wifi.overlay}
      {usb.overlay}
    </div>
  );
}

/** Where the Wi-Fi card goes on a computer that cannot host a hotspot: the other ways. */
function OtherWays({ onPick }: { onPick: (id: ModeId) => void }) {
  return (
    <Card
      title={
        <span className="title-with-icon">
          <WifiOff size={15} aria-hidden="true" /> Wi-Fi
        </span>
      }
    >
      <p className="quick-text">This computer cannot host a Wi-Fi hotspot. Share its internet another way:</p>
      <div className="quick-buttons">
        <button className="button" onClick={() => onPick("usb")}>
          <Usb size={14} aria-hidden="true" /> USB to phone
        </button>
        <button className="button" onClick={() => onPick("cable")}>
          <Cable size={14} aria-hidden="true" /> Network cable
        </button>
      </div>
    </Card>
  );
}

/** How many devices are on, and how many wait to be allowed, with the way to the Devices page. */
function DevicesLine({ sharing }: { sharing: boolean }) {
  const nav = useNav();
  const { config } = useServiceCore();
  const online = useClients().filter((c) => c.online);
  const waiting = online.filter((c) => isWaiting(c, config)).length;
  if (!sharing && online.length === 0) return null;
  return (
    <div className="home-devices" aria-live="polite">
      <Users size={14} aria-hidden="true" />
      <span>
        {online.length === 0
          ? "No devices yet"
          : `${online.length} ${online.length === 1 ? "device" : "devices"} connected`}
        {waiting > 0 && <span className="home-waiting"> · {waiting} waiting to be allowed</span>}
      </span>
      {online.length > 0 && (
        <button className="link-button" onClick={() => nav("clients")}>
          See devices <ChevronRight size={13} aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
