"use client";
// Fix-flow chip (spec 7.1): state per estate (or "All" estates at once), click
// for next steps. Destructive actions need a second click.
import { useEffect, useRef, useState } from "react";
import { errMsg } from "@/lib/vmTypes";
import { vmGet, vmPost } from "@/lib/vmApi";
import { useVm } from "./VmContext";
import { btn } from "./ui";

const LABEL: Record<string, string> = { none: "+ Track", trk: "Tracker", it: "IT team", fixed: "Fixed", rr: "Risk reg", mixed: "All" };
const COLOR: Record<string, string> = { none: "var(--color-text-quaternary)", trk: "var(--accent-primary)", it: "var(--warning)", fixed: "var(--success)", rr: "#7c3aed", mixed: "var(--color-text-secondary)" };
const DESTRUCTIVE = new Set(["untrack_it", "remove_rr", "stop_tracking"]);
type RiskOption = { id: string; risk_code: string; is_acceptance: boolean };

export default function FixFlowChip({ state, estateId, estateIds, hostType, pluginId, device, onChange, label }: {
  state: string; estateId?: string; estateIds?: string[]; hostType: string; pluginId: string; device?: string | null;
  onChange?: (s: string) => void; label?: string;
}) {
  const { me } = useVm();
  const ids = estateIds && estateIds.length ? estateIds : estateId ? [estateId] : [];
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [armed, setArmed] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [risks, setRisks] = useState<RiskOption[] | null>(null);
  const [riskId, setRiskId] = useState("");
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ top: number; left: number; maxH: number } | null>(null);
  useEffect(() => {
    const close = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) { setOpen(false); setArmed(null); } };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, []);
  // The menu is fixed-positioned from the chip, so table scroll areas cannot clip it.
  const chipRef = useRef<HTMLButtonElement>(null);
  const place = () => {
    const el = chipRef.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    const w = 270, below = window.innerHeight - r.bottom - 12, above = r.top - 12;
    const up = below < 220 && above > below;
    setPos({ left: Math.max(8, Math.min(r.left, window.innerWidth - w - 8)), top: up ? Math.max(8, r.top - Math.min(above, 360) - 4) : r.bottom + 4,
             maxH: Math.min(360, up ? above : below) });
  };
  useEffect(() => {
    if (!open) return;
    const follow = (e: Event) => { if (!ref.current?.contains(e.target as Node)) place(); };
    window.addEventListener("resize", place);
    window.addEventListener("scroll", follow, true);
    return () => { window.removeEventListener("resize", place); window.removeEventListener("scroll", follow, true); };
  }, [open]);
  const toggle = () => {
    if (open) { setOpen(false); return; }
    place();
    setOpen(true);
  };
  useEffect(() => { if (!armed) return; const t = setTimeout(() => setArmed(null), 5000); return () => clearTimeout(t); }, [armed]);

  const act = async (action: string, extra: Record<string, unknown> = {}) => {
    const key = `${action}:${JSON.stringify(extra)}`;
    if (DESTRUCTIVE.has(action) && armed !== key) { setArmed(key); return; }
    setArmed(null); setBusy(true); setErr(null);
    try {
      const r = await vmPost<{ states: Record<string, string> }>("/fixflow", { action, estate_ids: ids, host_type: hostType, plugin_id: pluginId, ...extra });
      const vals = Object.values(r.states);
      onChange?.(vals.every(v => v === vals[0]) ? vals[0] : "mixed"); setOpen(false);
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  };
  const label2 = (action: string, text: string, extra: Record<string, unknown> = {}) =>
    armed === `${action}:${JSON.stringify(extra)}` ? `Click again: ${text.toLowerCase()}` : text;
  const loadRisks = async () => { if (!risks) setRisks((await vmGet<{ risks: RiskOption[] }>("/risks")).risks); };
  if ((hostType !== "S" && hostType !== "D") || !ids.length) return null;
  const s = state === "mixed" ? "none" : state;
  return (
    <div ref={ref} style={{ position: "relative", display: "inline-block" }}>
      <button ref={chipRef} type="button" aria-label={`Fix flow${ids.length > 1 ? " for all estates" : ""}: ${LABEL[state] || state}`} onClick={toggle}
        style={{ fontSize: 11, fontWeight: 700, padding: "2px 8px", borderRadius: 999, cursor: "pointer", whiteSpace: "nowrap", background: "transparent", color: COLOR[state], border: `1px solid ${COLOR[state]}` }}>
        {label || LABEL[state] || state}
      </button>
      {open && pos && (
        <div role="menu" aria-label="Fix flow actions" style={{ position: "fixed", zIndex: 60, top: pos.top, left: pos.left, width: 270, maxHeight: pos.maxH, overflowY: "auto", background: "var(--surface-card)", border: "1px solid var(--color-border-primary)", borderRadius: 10, padding: 10, boxShadow: "0 8px 24px rgba(0,0,0,0.12)", display: "grid", gap: 6 }}>
          {ids.length > 1 && <div style={{ fontSize: 11, color: "var(--color-text-quaternary)" }}>Applies to {ids.length} estates</div>}
          {(s === "none" || state === "mixed") && <button style={btn()} disabled={busy} onClick={() => act("track")}>Add to remediation tracker</button>}
          {(s === "none" || s === "trk") && hostType === "D" && <button style={btn()} disabled={busy} onClick={() => act("send_it")}>Send to IT team</button>}
          {s === "it" && <button style={btn()} disabled={busy} onClick={() => act("untrack_it")}>{label2("untrack_it", "Take off IT team list")}</button>}
          {s !== "rr" && (
            <div style={{ display: "grid", gap: 4 }} onMouseEnter={loadRisks}>
              <select aria-label="Risk register entry" value={riskId} onFocus={loadRisks} onChange={e => setRiskId(e.target.value)} style={{ fontSize: 12, padding: 4 }}>
                <option value="">Accept: choose risk...</option>
                {(risks || []).map(r => <option key={r.id} value={r.id}>{r.risk_code}{r.is_acceptance ? "" : " (not an acceptance yet)"}</option>)}
              </select>
              {riskId && device && <button style={btn()} disabled={busy} onClick={() => act("accept_rr", { risk_id: riskId, device })}>Accept {device} only</button>}
              {riskId && <button style={btn()} disabled={busy} onClick={() => act("accept_rr", { risk_id: riskId })}>Accept every device</button>}
            </div>
          )}
          {s === "rr" && device && <button style={btn()} disabled={busy} onClick={() => act("remove_rr", { device })}>{label2("remove_rr", `Take ${device} off the risk register`, { device })}</button>}
          {s === "rr" && <button style={btn()} disabled={busy} onClick={() => act("remove_rr")}>{label2("remove_rr", "Take off risk register")}</button>}
          {(s === "trk" || s === "it" || s === "fixed") && me.is_admin && <button style={btn()} disabled={busy} onClick={() => act("stop_tracking")}>{label2("stop_tracking", "Stop tracking")}</button>}
          {s !== "none" && s !== "rr" && <a href="/dashboard/vm/tracker" style={{ fontSize: 12 }}>Open in tracker</a>}
          {s === "rr" && <a href="/dashboard/vm/risks" style={{ fontSize: 12 }}>Open in risk register</a>}
          {err && <div style={{ color: "var(--danger)", fontSize: 12 }}>{err}</div>}
        </div>
      )}
    </div>
  );
}
