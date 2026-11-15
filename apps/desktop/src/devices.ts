import { useEffect, useState, type ComponentType } from "react";
import { Cpu, Gamepad2, Laptop, MonitorSmartphone, Printer, Router, Smartphone, Tablet, Tv, Watch, type LucideProps } from "lucide-react";
import type { ClientView } from "./types";

/** What kind of device something is, as far as its name and maker tell. */
export type DeviceKind = "phone" | "tablet" | "computer" | "tv" | "console" | "watch" | "printer" | "network" | "gadget" | "unknown";

export const KIND_ICON: Record<DeviceKind, ComponentType<LucideProps>> = {
  phone: Smartphone,
  tablet: Tablet,
  computer: Laptop,
  tv: Tv,
  console: Gamepad2,
  watch: Watch,
  printer: Printer,
  network: Router,
  gadget: Cpu,
  unknown: MonitorSmartphone,
};

export const KIND_LABEL: Record<DeviceKind, string> = {
  phone: "Phone",
  tablet: "Tablet",
  computer: "Computer",
  tv: "TV or streaming box",
  console: "Game console",
  watch: "Watch",
  printer: "Printer",
  network: "Network device",
  gadget: "Smart gadget",
  unknown: "Device",
};

// ---- Makers, from the first half of a hardware address ------------------

let makers: { names: string[]; table: string } | null = null;
let loading: Promise<void> | null = null;

/** Loads the makers' table (about 700 KB) once, the first time it is needed. */
export function loadMakers(): Promise<void> {
  loading ??= import("./data/oui").then((m) => {
    makers = { names: m.NAMES, table: m.TABLE };
  });
  return loading;
}

/**
 * The maker of a device, by the first half of its hardware address, when the
 * table knows it. A private address (one a phone makes up for each network)
 * names no maker.
 */
export function makerOf(mac: string): string | null {
  if (!makers) return null;
  const hex = mac.replace(/[^0-9a-f]/gi, "").toUpperCase();
  if (hex.length < 6) return null;
  if (parseInt(hex.slice(0, 2), 16) & 0x02) return null;
  const prefix = hex.slice(0, 6);
  const { names, table } = makers;
  let lo = 0;
  let hi = table.length / 9 - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const key = table.slice(mid * 9, mid * 9 + 6);
    if (key === prefix) return names[parseInt(table.slice(mid * 9 + 6, mid * 9 + 9), 36)] ?? null;
    if (key < prefix) lo = mid + 1;
    else hi = mid - 1;
  }
  return null;
}

/** Whether the makers' table is in; loads it when not, and redraws once it is. */
export function useMakers(): boolean {
  const [ready, setReady] = useState(makers !== null);
  useEffect(() => {
    if (ready) return;
    let live = true;
    void loadMakers().then(() => live && setReady(true));
    return () => {
      live = false;
    };
  }, [ready]);
  return ready;
}

// ---- Kinds, from names and makers ---------------------------------------

/** Names devices give themselves, checked in this order (a "tv" box before a "pc"). */
const BY_NAME: [RegExp, DeviceKind][] = [
  [/xbox|playstation|\bps[345]\b|nintendo|\bswitch\b|steam ?deck/, "console"],
  [/watch/, "watch"],
  [/\btv\b|-tv\b|tv-|chromecast|roku|fire ?stick|fire ?tv|bravia|webos|tizen|shield|apple ?tv|google ?tv|android ?tv|smart ?tv/, "tv"],
  [/printer|laserjet|officejet|deskjet|epson|brother|canon/, "printer"],
  [/ipad|tablet|\btab\b|galaxy ?tab|kindle|lenovo ?tab|mipad|matepad/, "tablet"],
  [/iphone|android|galaxy|pixel|redmi|xiaomi|\bpoco\b|huawei|honor|oneplus|oppo|vivo|realme|nokia|\bmoto|\bsm-[a-z]\d|phone|mobile/, "phone"],
  [/\bcomputer\b|desktop|laptop|macbook|imac|mac ?mini|mac ?pro|\bpc\b|-pc\b|notebook|thinkpad|surface|windows|ubuntu|linux|elitebook|zenbook|vivobook|ideapad|chromebook|workstation/, "computer"],
  [/router|access ?point|\bap-|repeater|extender|\bmesh\b|gateway|modem|\bnas\b|synology/, "network"],
  [/esp32|esp8266|esp-|raspberry|\bpi\b|tasmota|shelly|sonoff|tuya|alexa|echo|nest|homepod|camera|\bcam\b|bulb|plug/, "gadget"],
];

/** Makers that mostly make one kind of thing. */
const BY_MAKER: [RegExp, DeviceKind][] = [
  [/^(nintendo|sony interactive)/i, "console"],
  [/^(roku|tcl|hisense|vizio|skyworth)/i, "tv"],
  [/^(epson|canon|brother|kyocera|lexmark|xerox|ricoh)/i, "printer"],
  [/^(tp-link|netgear|d-link|cisco|ubiquiti|mikrotik|zyxel|aruba|ruckus|tenda|mercusys|linksys)/i, "network"],
  [/^(espressif|raspberry pi|tuya|shelly|sonoff|itead|nabu casa)/i, "gadget"],
  [/^(intel|realtek|azurewave|lite-on|murata|liteon|compal|quanta|wistron|pegatron|dell|lenovo|hp|acer|asus|microsoft)$/i, "computer"],
  [/^(xiaomi|huawei|honor|oppo|vivo|realme|oneplus|motorola|zte|nokia|htc)$/i, "phone"],
];

/**
 * What kind of device it most likely is: by the name it gave itself (or was
 * given here), else by its maker. A private address with nothing else to go
 * on is most likely a phone, as phones make up one for each network.
 */
export function kindOf(c: ClientView, maker: string | null): DeviceKind {
  const name = `${c.alias ?? ""} ${c.hostname ?? ""}`.toLowerCase().replace(/[_.]/g, " ");
  for (const [re, kind] of BY_NAME) if (re.test(name)) return kind;
  if (maker) for (const [re, kind] of BY_MAKER) if (re.test(maker)) return kind;
  if (c.randomized_mac) return "phone";
  return "unknown";
}
