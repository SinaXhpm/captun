import { KBpsInMB, formatBytes, formatKbps, kbpsToKBps, parseKBps } from "../format";
import type { Quota, QuotaPeriod, QuotaUse, RateLimit } from "../types";
import { Row } from "./Rows";

/** Mirrors captun-core's MAX_QUOTA_MB. */
const MAX_QUOTA_MB = 1_000_000_000;

export const PERIOD_LABEL: Record<QuotaPeriod, string> = {
  day: "a day",
  week: "a week",
  month: "a month",
  total: "in total",
};

/** "2 GB a day, then 32 KB/s" or "…, then no internet". */
export function describeQuota(q: Quota): string {
  const amount = formatBytes(q.mb * 1_048_576);
  const then = q.then_kbps != null ? `then ${formatKbps(q.then_kbps)}` : "then no internet";
  return `${amount} ${PERIOD_LABEL[q.every]}, ${then}`;
}

/** Just how much and how often: "2.0 GB a day", for a hint. */
export function describeAmount(q: Quota): string {
  return `${formatBytes(q.mb * 1_048_576)} ${PERIOD_LABEL[q.every]}`;
}

/** "1.2 GB of 2.0 GB used", with when it starts over. */
export function describeUse(use: QuotaUse): string {
  const left = use.over ? "used up" : `${formatBytes(use.used)} of ${formatBytes(use.allowed)} used`;
  if (use.resets_at_ms == null) return left;
  const when = new Date(use.resets_at_ms).toLocaleString(undefined, { weekday: "short", day: "numeric", month: "short", hour: "numeric", minute: "2-digit" });
  return `${left} · starts over ${when}`;
}

// ---- Speed limits ----------------------------------------------------------

/** A speed limit's two directions as typed, in KB/s. */
export interface SpeedForm {
  down: string;
  up: string;
}

export function speedToForm(limit: RateLimit | null | undefined): SpeedForm {
  return { down: kbpsToKBps(limit?.down_kbps), up: kbpsToKBps(limit?.up_kbps) };
}

/** The limit the form describes (none when both are empty), or why it cannot be one. */
export function formToSpeed(form: SpeedForm): { limit?: RateLimit; error?: string } {
  const down = parseKBps(form.down);
  const up = parseKBps(form.up);
  const error = down.error ?? up.error;
  if (error) return { error };
  if (down.kbps === undefined && up.kbps === undefined) return {};
  return { limit: { down_kbps: down.kbps, up_kbps: up.kbps } };
}

/**
 * One direction of a speed limit: KB/s typed, MB/s shown beside it as it
 * changes. `empty` says what applies while nothing is typed, when that is
 * more than the box's own "No limit" (a group's limit).
 */
export function SpeedRow({ label, value, onChange, empty }: { label: string; value: string; onChange: (value: string) => void; empty?: string }) {
  const parsed = parseKBps(value);
  return (
    <Row label={label} error={parsed.error ? "Above 0, or empty" : null} hint={KBpsInMB(value) ?? (value.trim() === "" ? empty : undefined)}>
      <input className="input-s" inputMode="decimal" value={value} onChange={(e) => onChange(e.target.value)} placeholder="No limit" aria-label={`${label} limit in KB/s`} />
      <span className="unit">KB/s</span>
    </Row>
  );
}

/**
 * Download and upload limits, the rows of a speed limit; `inherited` is the
 * one that applies where nothing is typed (a device's group's).
 */
export function SpeedRows({ form, onChange, inherited }: { form: SpeedForm; onChange: (form: SpeedForm) => void; inherited?: RateLimit | null }) {
  const from = (kbps: number | null | undefined) => (kbps != null ? `its group's: ${formatKbps(kbps)}` : undefined);
  return (
    <>
      <SpeedRow label="Download" value={form.down} onChange={(down) => onChange({ ...form, down })} empty={from(inherited?.down_kbps)} />
      <SpeedRow label="Upload" value={form.up} onChange={(up) => onChange({ ...form, up })} empty={from(inherited?.up_kbps)} />
    </>
  );
}

// ---- Data allowances --------------------------------------------------------

export interface QuotaForm {
  /** Empty: no allowance of its own. */
  amount: string;
  unit: "mb" | "gb";
  every: QuotaPeriod;
  then: "block" | "slow";
  /** The speed once used up, in KB/s. */
  slow: string;
}

export function quotaToForm(q: Quota | null | undefined): QuotaForm {
  if (!q) return { amount: "", unit: "gb", every: "day", then: "block", slow: "32" };
  const gb = q.mb % 1024 === 0;
  return {
    amount: String(gb ? q.mb / 1024 : q.mb),
    unit: gb ? "gb" : "mb",
    every: q.every,
    then: q.then_kbps != null ? "slow" : "block",
    slow: q.then_kbps != null ? kbpsToKBps(q.then_kbps) : "32",
  };
}

/** The allowance the form describes (none when the amount is empty), or why it cannot be one. */
export function formToQuota(form: QuotaForm): { quota?: Quota; error?: string } {
  const text = form.amount.trim();
  if (text === "") return {};
  const amount = Number(text);
  if (!(amount > 0) || !Number.isFinite(amount)) return { error: "The amount must be a number above 0." };
  const mb = Math.round(form.unit === "gb" ? amount * 1024 : amount);
  if (mb < 1 || mb > MAX_QUOTA_MB) return { error: "The amount must be between 1 MB and about a petabyte." };
  let then_kbps: number | undefined;
  if (form.then === "slow") {
    const slow = parseKBps(form.slow);
    if (slow.error || slow.kbps === undefined) return { error: "The slow speed must be above 0 KB/s." };
    then_kbps = slow.kbps;
  }
  return { quota: { mb, every: form.every, ...(then_kbps !== undefined ? { then_kbps } : {}) } };
}

/**
 * A data allowance as rows: how much, how often it starts over, and what
 * happens once it is used up. `inherited` says what applies while the amount
 * is empty.
 */
export function QuotaRows({
  form,
  onChange,
  error,
  inherited,
}: {
  form: QuotaForm;
  onChange: (form: QuotaForm) => void;
  error?: string;
  inherited?: string;
}) {
  const set = (patch: Partial<QuotaForm>) => onChange({ ...form, ...patch });
  const off = form.amount.trim() === "";
  return (
    <>
      <Row label="Allowance" error={error} hint={off ? (inherited ?? "none: unlimited") : "download and upload together"}>
        <input className="input-xs" inputMode="decimal" value={form.amount} onChange={(e) => set({ amount: e.target.value })} placeholder="None" aria-label="Allowance amount" />
        <select className="select-unit" aria-label="Unit" value={form.unit} onChange={(e) => set({ unit: e.target.value as QuotaForm["unit"] })}>
          <option value="gb">GB</option>
          <option value="mb">MB</option>
        </select>
      </Row>
      <Row label="Starts over">
        <select className="input-m" value={form.every} disabled={off} onChange={(e) => set({ every: e.target.value as QuotaPeriod })}>
          <option value="day">Every day</option>
          <option value="week">Every week</option>
          <option value="month">Every month</option>
          <option value="total">Only by hand</option>
        </select>
      </Row>
      <Row label="When used up" hint={form.then === "slow" && !off ? (KBpsInMB(form.slow) ?? undefined) : undefined}>
        <select className="input-m" value={form.then} disabled={off} onChange={(e) => set({ then: e.target.value as QuotaForm["then"] })}>
          <option value="block">No internet</option>
          <option value="slow">Slow down to</option>
        </select>
        {form.then === "slow" && (
          <>
            <input
              className="input-xs"
              aria-label="Slow speed in KB/s"
              inputMode="decimal"
              disabled={off}
              value={form.slow}
              onChange={(e) => set({ slow: e.target.value })}
            />
            <span className="unit">KB/s</span>
          </>
        )}
      </Row>
    </>
  );
}
