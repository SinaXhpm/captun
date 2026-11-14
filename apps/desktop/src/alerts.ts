import { useEffect, useRef } from "react";
import { isPermissionGranted, requestPermission, sendNotification } from "@tauri-apps/plugin-notification";
import { api, isWeb } from "./api";
import { deviceName, isWaiting } from "./configUtils";
import { formatBytes, formatKbps } from "./format";
import { useClients, useServiceCore } from "./service";
import type { ClientView, Weekday } from "./types";

/** Which desktop notifications the user wants. Kept on this computer only. */
export interface AlertPrefs {
  /** A new device joined, or waits to be allowed. */
  newDevice: boolean;
  /** A device used 80% of its data allowance, or all of it. */
  allowance: boolean;
  /** Last week's use, once a week. */
  weekly: boolean;
}

const PREFS = "captun.alerts.prefs";
/** The allowance stage each device was last told about, by device and period. */
const ALLOWANCE_TOLD = "captun.alerts.allowance";
/** When the week last summed up began (ms). */
const WEEK_TOLD = "captun.alerts.week";
const DEFAULT_PREFS: AlertPrefs = { newDevice: true, allowance: true, weekly: true };
/** How long after the service connects the devices listed count as already there. */
const SETTLE_MS = 3000;

function readJson<T>(key: string, fallback: T): T {
  try {
    const text = localStorage.getItem(key);
    return text ? (JSON.parse(text) as T) : fallback;
  } catch {
    return fallback;
  }
}

function writeJson(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Storage unavailable: the next start may tell again.
  }
}

export function loadAlertPrefs(): AlertPrefs {
  return { ...DEFAULT_PREFS, ...readJson<Partial<AlertPrefs>>(PREFS, {}) };
}

export function saveAlertPrefs(prefs: AlertPrefs) {
  writeJson(PREFS, prefs);
}

let granted: boolean | null = null;

/** Shows a desktop notification, asking for leave the first time. Silent where none can be shown. */
async function notify(title: string, body: string) {
  if (isWeb) {
    if (!("Notification" in window)) return;
    if (Notification.permission === "default") await Notification.requestPermission().catch(() => undefined);
    if (Notification.permission === "granted") new Notification(title, { body, icon: "/logo.png" });
    return;
  }
  try {
    if (granted === null) {
      granted = await isPermissionGranted();
      if (!granted) granted = (await requestPermission()) === "granted";
    }
    if (granted) sendNotification({ title, body });
  } catch {
    // No notifications on this system: nothing else to do.
  }
}

const WEEKDAY_NUMBER: Record<Weekday, number> = { sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 };

/** Local midnight on the day the week holding `now` began. */
export function weekStart(now: Date, starts: Weekday): Date {
  const back = (now.getDay() - WEEKDAY_NUMBER[starts] + 7) % 7;
  return new Date(now.getFullYear(), now.getMonth(), now.getDate() - back);
}

/** 0: under 80%, 1: 80% or more, 2: used up. */
function allowanceStage(c: ClientView): number {
  const q = c.quota;
  if (!q) return 0;
  if (q.over) return 2;
  return q.allowed > 0 && q.used / q.allowed >= 0.8 ? 1 : 0;
}

/**
 * Desktop notifications while the app runs: a new device on the network, a
 * device near or at the end of its data allowance, and last week's use
 * once a week, each as the user chose in Settings.
 */
export function Alerts() {
  const clients = useClients();
  const { config, connected } = useServiceCore();
  // The devices known so far. Those listed in the first moments after the
  // service connects are taken in quietly, so starting the app never
  // announces every device already there; an empty list then still counts,
  // so the first device to join after it is told.
  const known = useRef(new Set<string>());
  const settled = useRef<number | null>(null);

  useEffect(() => {
    if (!connected) {
      settled.current = null;
      return;
    }
    settled.current ??= Date.now() + SETTLE_MS;
    const quiet = Date.now() < settled.current;
    const prefs = loadAlertPrefs();
    for (const c of clients) {
      if (known.current.has(c.mac) || (!quiet && !c.online)) continue;
      known.current.add(c.mac);
      if (quiet || !prefs.newDevice) continue;
      if (isWaiting(c, config)) void notify("A new device is waiting", `${deviceName(c)} wants to get online. Allow it on the Devices page.`);
      else if (c.state !== "blocked") void notify("A new device joined", `${deviceName(c)} is online through Captun.`);
    }
  }, [clients, connected, config]);

  useEffect(() => {
    if (!connected || !loadAlertPrefs().allowance) return;
    const told = readJson<Record<string, number>>(ALLOWANCE_TOLD, {});
    let changed = false;
    for (const c of clients) {
      const stage = allowanceStage(c);
      const q = c.quota;
      if (!q) continue;
      const key = `${c.mac}:${q.resets_at_ms ?? "total"}`;
      if (stage <= (told[key] ?? 0)) continue;
      told[key] = stage;
      changed = true;
      if (stage === 1) {
        void notify("An allowance is running out", `${deviceName(c)} has used ${formatBytes(q.used)} of its ${formatBytes(q.allowed)}.`);
      } else {
        const then = q.quota.then_kbps != null ? `It is slowed to ${formatKbps(q.quota.then_kbps)}` : "It has no internet";
        void notify("An allowance is used up", `${deviceName(c)} used all of its ${formatBytes(q.allowed)}. ${then} until it starts over.`);
      }
    }
    if (changed) {
      // Only the periods still running are kept: the list never grows without end.
      const now = Date.now();
      for (const key of Object.keys(told)) {
        const until = Number(key.split(":").pop());
        if (Number.isFinite(until) && until < now) delete told[key];
      }
      writeJson(ALLOWANCE_TOLD, told);
    }
  }, [clients, connected]);

  const weekStarts = config?.network.week_starts ?? "mon";
  const names = useRef(new Map<string, string>());
  names.current = new Map(clients.map((c) => [c.mac, deviceName(c)]));
  useEffect(() => {
    if (!connected) return;
    let live = true;
    const check = async () => {
      if (!loadAlertPrefs().weekly) return;
      const thisWeek = weekStart(new Date(), weekStarts);
      if (readJson<number>(WEEK_TOLD, 0) >= thisWeek.getTime()) return;
      const lastWeek = new Date(thisWeek.getFullYear(), thisWeek.getMonth(), thisWeek.getDate() - 7);
      try {
        const report = await api.getUsage([lastWeek.getTime(), thisWeek.getTime()], null);
        if (!live) return;
        const total = report.buckets.reduce((sum, b) => sum + b.down + b.up, 0);
        const top = report.devices[0];
        if (total > 0) {
          const most = top ? ` Most: ${names.current.get(top.mac) ?? top.mac} (${formatBytes(top.down + top.up)}).` : "";
          void notify("Last week on Captun", `${formatBytes(total)} used.${most}`);
        }
        writeJson(WEEK_TOLD, thisWeek.getTime());
      } catch {
        // The service may be busy; asked again in a while.
      }
    };
    void check();
    const timer = window.setInterval(() => void check(), 30 * 60_000);
    return () => {
      live = false;
      window.clearInterval(timer);
    };
  }, [connected, weekStarts]);

  return null;
}
