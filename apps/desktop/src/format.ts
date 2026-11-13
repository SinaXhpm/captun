import { WEEKDAYS, type Weekday } from "./types";

const UNITS = ["B", "KB", "MB", "GB", "TB"];

export function formatBytes(bytes: number): string {
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value < 10 && unit > 0 ? value.toFixed(1) : Math.round(value)} ${UNITS[unit]}`;
}

/** Up to `digits` decimals, without trailing zeros. */
function trim(value: number, digits: number): string {
  return String(Number(value.toFixed(digits)));
}

/**
 * A speed given in bits per second (as the service measures it), shown in
 * bytes per second as downloads show it: B/s, KB/s, MB/s and GB/s of 1,000.
 */
export function formatRate(bps: number): string {
  const bytes = bps / 8;
  if (bytes < 1000) return `${Math.round(bytes)} B/s`;
  if (bytes < 1_000_000) return `${trim(bytes / 1000, bytes < 10_000 ? 1 : 0)} KB/s`;
  if (bytes < 1_000_000_000) return `${trim(bytes / 1_000_000, bytes < 10_000_000 ? 2 : 1)} MB/s`;
  return `${trim(bytes / 1_000_000_000, 2)} GB/s`;
}

/** A speed limit, kept in kbit/s, in the same words as every speed. */
export function formatKbps(kbps: number | null | undefined): string {
  if (kbps == null) return "unlimited";
  return formatRate(kbps * 1000);
}

/**
 * Speed limits are typed in KB/s (1,000 bytes a second) and kept in kbit/s,
 * as the service counts them: 1 KB/s is exactly 8 kbit/s.
 */
export function kbpsToKBps(kbps: number | null | undefined): string {
  return kbps == null ? "" : trim(kbps / 8, 3);
}

/** What a typed speed limit is in kbit/s (none when empty), or why it is not one. */
export function parseKBps(text: string): { kbps?: number; error?: string } {
  const t = text.trim();
  if (t === "") return {};
  const kb = Number(t);
  if (!Number.isFinite(kb) || kb <= 0) return { error: "Type a speed above 0 in KB/s, or leave it empty for no limit." };
  return { kbps: Math.max(1, Math.round(kb * 8)) };
}

/** A typed speed limit in MB/s, for the helper beside it: "= 2.5 MB/s". */
export function KBpsInMB(text: string): string | null {
  const kb = Number(text.trim());
  if (text.trim() === "" || !Number.isFinite(kb) || kb <= 0) return null;
  return `= ${trim(kb / 1000, kb < 100 ? 3 : 2)} MB/s`;
}

export function formatDuration(totalSecs: number): string {
  const s = Math.floor(totalSecs);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

export function formatAgo(ms: number, now = Date.now()): string {
  const secs = Math.max(0, (now - ms) / 1000);
  if (secs < 5) return "just now";
  return `${formatDuration(secs)} ago`;
}

// One formatter serves every row of the lookup log: making one per call is
// slow. The fields must be named, or it prints the date instead of the time.
function timeFormat(): Intl.DateTimeFormat {
  return new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "numeric", second: "numeric", hour12: false });
}

/**
 * This computer's offset from UTC right now. It changes when the time zone is
 * changed while the app runs (or summer time starts or ends), which a
 * formatter made earlier would not notice.
 */
export function timeZoneOffset(): number {
  return new Date().getTimezoneOffset();
}

let timeZone = timeZoneOffset();
let TIME = timeFormat();

export function formatTime(ms: number): string {
  const zone = timeZoneOffset();
  if (zone !== timeZone) {
    timeZone = zone;
    TIME = timeFormat();
  }
  return TIME.format(ms);
}

/** Weekdays in three letters. */
export const DAY_SHORT: Record<Weekday, string> = { mon: "Mon", tue: "Tue", wed: "Wed", thu: "Thu", fri: "Fri", sat: "Sat", sun: "Sun" };

/** "every day", "Mon–Fri", or "Mon, Wed, Sat". */
export function daysLabel(days: Weekday[] | undefined): string {
  const picked = WEEKDAYS.filter((d) => days?.includes(d));
  if (picked.length === 0 || picked.length === WEEKDAYS.length) return "every day";
  const at = picked.map((d) => WEEKDAYS.indexOf(d));
  const run = at.every((v, i) => i === 0 || v === (at[i - 1] ?? -2) + 1);
  const first = picked[0];
  const last = picked[picked.length - 1];
  if (run && picked.length >= 3 && first && last) return `${DAY_SHORT[first]}–${DAY_SHORT[last]}`;
  return picked.map((d) => DAY_SHORT[d]).join(", ");
}
