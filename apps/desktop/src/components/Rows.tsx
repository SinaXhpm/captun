import type { ReactNode } from "react";

/**
 * A compact form: each setting on one line, its name on the left and its
 * controls (sized to what they hold, not stretched) on the right, under small
 * section headings. Used where many settings share little room, as in the
 * device and group dialogs.
 */
export function Rows({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={className ? `rows ${className}` : "rows"}>{children}</div>;
}

/** A heading across both columns of [`Rows`]. */
export function Section({ title }: { title: string }) {
  return <div className="rows-section">{title}</div>;
}

/**
 * One setting: its name, its controls, and under them a hint or what is
 * wrong. Wrapping in <label> ties the name to the first control.
 */
export function Row({
  label,
  hint,
  error,
  children,
}: {
  label: string;
  hint?: ReactNode;
  error?: string | null;
  children: ReactNode;
}) {
  return (
    <label className="row">
      <span className="row-label">{label}</span>
      <span className="row-control">
        {children}
        {error ? <span className="row-error">{error}</span> : hint ? <span className="row-hint">{hint}</span> : null}
      </span>
    </label>
  );
}
