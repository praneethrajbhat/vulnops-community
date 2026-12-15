"use client";
// Bulk bar for ticked finding rows (spec 8.1 side panel, 8.2 search):
// + Tracker, Send to IT team, Accept (risk register), Mark fixed, Stop tracking.
import { useState } from "react";
import { Finding, errMsg } from "@/lib/vmTypes";
import { qs, vmDownload, vmGet, vmPost } from "@/lib/vmApi";
import { useVm } from "./VmContext";
import { btn, input } from "./ui";

type RiskOption = { id: string; risk_code: string };

function groups(rows: Finding[], filter?: (r: Finding) => boolean) {
  const m = new Map<string, Finding>();
  for (const r of rows) if (!filter || filter(r)) m.set(`${r.estate_id}|${r.host_type}|${r.plugin_id}`, r);
  return Array.from(m.values());
}

export default function BulkBar({ rows, onDone, onClear }: { rows: Finding[]; onDone: () => void; onClear?: () => void }) {
  const { me, params } = useVm();
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [risks, setRisks] = useState<RiskOption[] | null>(null);
  const [riskId, setRiskId] = useState("");
  const [armed, setArmed] = useState(false);
  const today = new Date().toISOString().slice(0, 10);
  if (!rows.length) return null;
  if (params.subdivision) return <button style={btn()} onClick={() => void vmDownload(
    `/exports/vulnerabilities${qs({ subdivision: params.subdivision })}`,
    { status: "all", finding_ids: rows.map(row => row.id), layout: "sheets" },
  ).catch(error => setMsg(errMsg(error)))}>Excel{msg && ` · ${msg}`}</button>;

  const hasOthers = rows.some(r => r.host_type === "O");
  const run = async (label: string, fn: () => Promise<number>) => {
    setBusy(true); setMsg(null);
    try { const n = await fn(); setMsg(`${label}: ${n} done.`); onDone(); } catch (e) { setMsg(errMsg(e)); } finally { setBusy(false); setArmed(false); }
  };
  const perGroup = (action: string, filter?: (r: Finding) => boolean) => async () => {
    const g = groups(rows, filter);
    for (const r of g) await vmPost("/fixflow", { action, estate_ids: [r.estate_id], host_type: r.host_type, plugin_id: r.plugin_id });
    return g.length;
  };
  const accept = async () => {
    for (const r of rows) await vmPost("/fixflow", { action: "accept_rr", estate_ids: [r.estate_id], host_type: r.host_type, plugin_id: r.plugin_id, device: r.short_key || r.host, risk_id: riskId });
    return rows.length;
  };
  const markFixed = async () => {
    const r = await vmPost<{ created: number }>("/exclusions/mark-fixed", { effective_on: today, items: rows.map(x => ({ estate_id: x.estate_id, device: x.short_key || x.host, plugin_id: x.plugin_id })) });
    return r.created;
  };
  return (
    <div role="toolbar" aria-label="Bulk actions" style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", padding: "8px 12px", background: "var(--accent-primary-bg)", borderRadius: 8, margin: "8px 12px" }}>
      <b style={{ fontSize: 13 }}>{rows.length} ticked</b>
      <button style={btn()} disabled={busy} onClick={async () => { setBusy(true); setMsg(null); try { setMsg(`Saved ${await vmDownload("/exports/vulnerabilities", { status: "all", finding_ids: rows.map(r => r.id), layout: "sheets" })}`); } catch (e) { setMsg(errMsg(e)); } finally { setBusy(false); } }}>Excel</button>
      <button style={btn()} disabled={busy || hasOthers} onClick={() => run("Added to tracker", perGroup("track"))}>+ Tracker</button>
      <button style={btn()} disabled={busy || !rows.some(r => r.host_type === "D")} onClick={() => run("Sent to IT team", perGroup("send_it", r => r.host_type === "D"))}>Send to IT team</button>
      <select aria-label="Risk for acceptance" value={riskId} onFocus={async () => { if (!risks) setRisks((await vmGet<{ risks: RiskOption[] }>("/risks")).risks); }} onChange={e => setRiskId(e.target.value)} style={input}>
        <option value="">Risk register...</option>{(risks || []).map(r => <option key={r.id} value={r.id}>{r.risk_code}</option>)}
      </select>
      <button style={btn()} disabled={busy || !riskId || hasOthers} onClick={() => run("Accepted (these devices only)", accept)}>Accept ticked devices</button>
      <button style={btn()} disabled={busy} onClick={() => run("Marked fixed by hand", markFixed)}>Mark fixed</button>
      {me.is_admin && <button style={btn(armed ? "danger" : "ghost")} disabled={busy || hasOthers} onClick={() => armed ? run("Stopped tracking", perGroup("stop_tracking")) : setArmed(true)}>{armed ? "Click again to stop tracking" : "Stop tracking"}</button>}
      <button style={btn()} disabled={busy} title="One sheet per estate in the remediation plan layout, for the ticked plugins"
        onClick={async () => { setBusy(true); setMsg(null); try { const est = Array.from(new Set(rows.map(r => r.estate_code))).join(",");
          setMsg(`Saved ${await vmDownload(`/exports/remediation-plan${qs({ estates: est, host_type: params.host_type, plugins: Array.from(new Set(rows.map(r => `${r.host_type}:${r.plugin_id}`))).join(","), limit: 200 })}`)}`); } catch (e) { setMsg(errMsg(e)); } finally { setBusy(false); } }}>Remediation plan</button>
      {onClear && <button style={btn("ghost")} disabled={busy} onClick={onClear}>Clear</button>}
      {msg && <span style={{ fontSize: 12 }}>{msg}</span>}
    </div>
  );
}
