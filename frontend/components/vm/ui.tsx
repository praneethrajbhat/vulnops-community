"use client";
import { ReactNode, useEffect, useState } from "react";
import { AlertTriangle, Download, Loader2 } from "lucide-react";

export const SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"];

export function Card({ id, title, actions, children, pad = true, collapsible, defaultOpen = true }: { id?: string; title?: ReactNode; actions?: ReactNode; children: ReactNode; pad?: boolean; collapsible?: boolean; defaultOpen?: boolean }) {
  const body = <div style={{ padding: pad ? "12px 14px" : 0 }}>{children}</div>;
  const head = (title || actions) && <>
    <h2 className="vmx-card-t">{title}</h2>
    {actions && <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }} onClick={e => collapsible && e.stopPropagation()}>{actions}</div>}
  </>;
  if (collapsible) {
    // Collapsed sections are not rendered at all until opened (the content mounts on demand).
    return <CollapsibleCard head={head} defaultOpen={defaultOpen}>{body}</CollapsibleCard>;
  }
  return (
    <section id={id} className="vmx-card" style={{ marginBottom: 12 }}>
      {head && <header className="vmx-card-h">{head}</header>}
      {body}
    </section>
  );
}

function CollapsibleCard({ head, defaultOpen, children }: { head: ReactNode; defaultOpen: boolean; children: ReactNode }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <details className="vmx-card" style={{ marginBottom: 12 }} open={open} onToggle={e => setOpen((e.currentTarget as HTMLDetailsElement).open)}>
      <summary>{head}</summary>
      {open && children}
    </details>
  );
}

export function Stat({ label, value, tone, sub }: { label: string; value: ReactNode; tone?: "danger" | "warning" | "success"; sub?: ReactNode }) {
  const cls = tone === "danger" ? " crit" : tone === "warning" ? " warn" : tone === "success" ? " good" : "";
  return (
    <div className={`vmx-kpi${cls}`} style={{ minWidth: 120, flex: "1 1 120px" }}>
      <div className="l">{label}</div>
      <div className="v">{value ?? "-"}</div>
      {sub && <div className="s">{sub}</div>}
    </div>
  );
}

export function EstateChip({ code, color }: { code?: string | null; color?: string }) {
  if (!code) return null;
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 5, padding: "1px 7px", borderRadius: 6, fontSize: 11, fontWeight: 700,
      color: "var(--color-text-primary)", border: "1px solid var(--color-border-secondary)", background: "var(--surface-card)", whiteSpace: "nowrap" }}>
      <span aria-hidden="true" style={{ width: 7, height: 7, borderRadius: "50%", background: color || "#64748b" }} />{code}
    </span>
  );
}

const SEV_DOT: Record<string, string> = { critical: "var(--vm-sev-c)", high: "var(--vm-sev-h)", medium: "var(--vm-sev-m)", low: "var(--vm-sev-l)", info: "var(--vm-sev-i)" };
export function SeverityBadge({ severity }: { severity: string }) {
  const k = (severity || "info").toLowerCase();
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 5, padding: "1px 8px", borderRadius: 6, fontSize: 11, fontWeight: 700, background: `var(--sev-${k}-bg)`, color: `var(--sev-${k}-text)`, border: `1px solid var(--sev-${k}-border)`, whiteSpace: "nowrap" }}>
      <span aria-hidden="true" style={{ width: 6, height: 6, borderRadius: "50%", background: SEV_DOT[k] || SEV_DOT.info }} />{severity}
    </span>
  );
}

export function Loading({ text = "Loading" }: { text?: string }) {
  return (
    <div role="status" aria-live="polite" style={{ padding: 12 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--color-text-quaternary)", fontSize: 13 }}><Loader2 size={14} className="spin" /> {text}...</div>
      <div className="vmx-skel" aria-hidden="true"><i /><i /><i /></div>
    </div>
  );
}

export function ErrorBox({ error }: { error: string | null }) {
  if (!error) return null;
  return (
    <div role="alert" style={{ display: "flex", gap: 8, alignItems: "flex-start", padding: "10px 12px", borderRadius: 8, background: "var(--sev-critical-bg)", color: "var(--sev-critical-text)", border: "1px solid var(--sev-critical-border)", fontSize: 13, marginBottom: 12 }}>
      <AlertTriangle size={15} /> <span>{error}</span>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div style={{ padding: 16, fontSize: 13, color: "var(--color-text-quaternary)" }}>{children}</div>;
}

export const btn = (variant: "primary" | "ghost" | "danger" | "outline" = "ghost") => ({
  display: "inline-flex", alignItems: "center", gap: 6,
  padding: "5px 11px", borderRadius: 7, fontSize: 12.5, fontWeight: 700, cursor: "pointer", lineHeight: 1.4,
  border: variant === "ghost" ? "1px solid var(--color-border-primary)" : variant === "outline" ? "1px solid var(--accent-primary)" : "1px solid transparent",
  background: variant === "primary" ? "var(--accent-primary)" : variant === "danger" ? "var(--danger)" : "var(--surface-card)",
  color: variant === "ghost" ? "var(--color-text-primary)" : variant === "outline" ? "var(--accent-primary)" : "var(--surface-card)",
} as const);

export const input = {
  padding: "5px 9px", borderRadius: 7, border: "1px solid var(--color-border-primary)", fontSize: 12.5,
  background: "var(--surface-card)", color: "var(--color-text-primary)",
} as const;

export const table = { width: "100%", borderCollapse: "collapse" as const, fontSize: 13 };
export const th = { textAlign: "left" as const, padding: "8px 10px", fontSize: 10.5, fontWeight: 700, textTransform: "uppercase" as const, letterSpacing: "0.06em", color: "var(--color-text-secondary)", borderBottom: "1px solid var(--color-border-secondary)", whiteSpace: "nowrap" as const, position: "sticky" as const, top: 0 };
export const td = { padding: "7px 10px", borderBottom: "1px solid var(--color-border-tertiary)", verticalAlign: "top" as const, fontSize: 12.5 };

export function TableWrap({ children }: { children: ReactNode }) {
  return <div style={{ overflowX: "auto" }}>{children}</div>;
}

// Destructive actions arm on the first click and run on the second (spec 10).
export function ConfirmButton({ label, confirmLabel, onConfirm, disabled }: { label: string; confirmLabel?: string; onConfirm: () => void; disabled?: boolean }) {
  const [armed, setArmed] = useState(false);
  useEffect(() => {
    if (!armed) return;
    const t = setTimeout(() => setArmed(false), 5000);
    return () => clearTimeout(t);
  }, [armed]);
  return (
    <button type="button" disabled={disabled} style={btn(armed ? "danger" : "ghost")}
      onClick={() => (armed ? (setArmed(false), onConfirm()) : setArmed(true))}>
      {armed ? confirmLabel || `Click again to ${label.toLowerCase()}` : label}
    </button>
  );
}

export function fmtDate(d?: string | null) {
  if (!d) return "-";
  const x = new Date(d.length === 10 ? `${d}T00:00:00Z` : d);
  return x.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric", timeZone: "UTC" });
}

// Download button: shows progress, then what was saved or why it failed.
export function DownloadButton({ label, run, primary }: { label: string; run: () => Promise<string>; primary?: boolean }) {
  const [state, setState] = useState<{ busy: boolean; msg: string | null; err: boolean }>({ busy: false, msg: null, err: false });
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
      <button type="button" style={btn(primary ? "primary" : "outline")} disabled={state.busy}
        onClick={async () => {
          setState({ busy: true, msg: null, err: false });
          try { const name = await run(); setState({ busy: false, msg: `Saved ${name}`, err: false }); }
          catch (e) { setState({ busy: false, msg: e instanceof Error ? e.message : String(e), err: true }); }
        }}><Download size={13} aria-hidden="true" />{state.busy ? "Preparing..." : label}</button>
      {state.msg && <span role="status" style={{ fontSize: 12, color: state.err ? "var(--danger)" : "var(--color-text-quaternary)" }}>{state.msg}</span>}
    </span>
  );
}

// Shown when stored history figures are being rebuilt after a change.
export function UpdatingNote({ on }: { on?: boolean }) {
  if (!on) return null;
  return <div role="status" style={{ fontSize: 12, padding: "6px 10px", borderRadius: 8, background: "var(--surface-muted)", color: "var(--color-text-tertiary)", marginBottom: 10 }}>
    Figures are being updated after a recent change; refresh in a minute for the latest numbers.
  </div>;
}
