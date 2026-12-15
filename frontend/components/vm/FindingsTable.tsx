"use client";
import { Finding } from "@/lib/vmTypes";
import Link from "next/link";
import { memo, useCallback, useState } from "react";
import { useVm } from "./VmContext";
import FixFlowChip from "./FixFlowChip";
import BulkBar from "./BulkBar";
import { EstateChip, SeverityBadge, table, th, td, TableWrap, fmtDate } from "./ui";

// One row; memoised so ticking a row or changing one chip redraws only that row.
type AddFilter = (c: { field: string; op: string; value: string }) => void;
const linkBtn = { border: "none", background: "none", padding: 0, cursor: "pointer", color: "var(--accent-primary)", fontSize: 11 } as const;
const Row = memo(function Row({ r, i, ticked, onTick, onChip, color, onAddFilter, onDetail }: { r: Finding; i: number; ticked: boolean; onTick: (id: string) => void; onChip?: (i: number, s: string) => void; color?: string; onAddFilter?: AddFilter; onDetail?: (finding: Finding) => void }) {
  return (
    <tr>
      <td style={td}><input type="checkbox" aria-label={`Tick ${r.host} ${r.plugin_id}`} checked={ticked} onChange={() => onTick(r.id)} /></td>
      <td style={td}><EstateChip code={r.estate_code} color={color} /></td>
      <td style={td}><Link href={`/dashboard/vm/assets/${r.asset_id}`}>{r.host}</Link><div style={{ fontSize: 11, color: "var(--color-text-quaternary)" }}>{r.ipv4 || ""} {({ S: "Server", D: "Desktop", O: "Other" })[r.host_type]}{onAddFilter && <> <button type="button" style={linkBtn} title="Add an Asset filter" onClick={() => onAddFilter({ field: "asset", op: "contains", value: r.host })}>+ filter</button></>}</div></td>
      <td style={td}>{onDetail ? <button type="button" className="vmx-linkbtn" onClick={() => onDetail(r)}>{r.plugin_name}</button> : r.plugin_name}<div style={{ fontSize: 11, color: "var(--color-text-quaternary)" }}>{r.plugin_id}{r.kev ? " - CISA KEV" : ""}{r.exploit ? " - exploit" : ""}{r.epss != null ? ` - EPSS ${Math.round(r.epss * 1000) / 10}%` : ""}{r.vpr != null ? ` - VPR ${r.vpr}` : ""}{onAddFilter && <> <button type="button" style={linkBtn} title="Add a Plugin ID filter" onClick={() => onAddFilter({ field: "plugin_id", op: "eq", value: r.plugin_id })}>+ filter</button></>}</div></td>
      <td style={td}><SeverityBadge severity={r.severity} /></td>
      <td style={td}>{r.age ?? "-"} d<div style={{ fontSize: 11, color: "var(--color-text-quaternary)" }}>since {fmtDate(r.age_started_on)}</div></td>
      <td style={td}>{r.status}{r.reason && <div style={{ fontSize: 11, color: "var(--color-text-quaternary)" }}>{r.reason}</div>}</td>
      <td style={td}>{r.priority}</td>
      <td style={td}>{r.fixer}</td>
      <td style={td}>{r.host_type !== "O" && <FixFlowChip state={r.chip} estateId={r.estate_id} hostType={r.host_type} pluginId={r.plugin_id} device={r.short_key || r.host} onChange={s => onChip?.(i, s)} />}</td>
    </tr>
  );
});

const SORT_KEYS: Record<string, string> = { Estate: "estate", Asset: "asset", Plugin: "plugin_name", Severity: "severity", Age: "age", Status: "status", Priority: "priority", "Who fixes": "fixer" };

export default function FindingsTable({ items, onChip, onReload, sort, onSort, onAddFilter, onDetail }: { items: Finding[]; onChip?: (i: number, s: string) => void; onReload?: () => void; sort?: string; onSort?: (k: string) => void; onAddFilter?: AddFilter; onDetail?: (finding: Finding) => void }) {
  const { estateColor } = useVm();
  const [ticked, setTicked] = useState<Set<string>>(new Set());
  const tick = useCallback((id: string) => setTicked(t => { const n = new Set(t); if (n.has(id)) n.delete(id); else n.add(id); return n; }), []);
  if (!items.length) return <div style={{ padding: 16, fontSize: 13, color: "var(--color-text-quaternary)" }}>No findings match.</div>;
  const sel = items.filter(r => ticked.has(r.id));
  const all = sel.length === items.length;
  return (<>
    <BulkBar rows={sel} onClear={() => setTicked(new Set())} onDone={() => { setTicked(new Set()); onReload?.(); }} />
    <TableWrap><table style={table}><thead><tr>
      <th style={th}><input type="checkbox" aria-label="Tick all rows" checked={all} onChange={() => setTicked(all ? new Set() : new Set(items.map(r => r.id)))} /></th>
      {["Estate", "Asset", "Plugin", "Severity", "Age", "Status", "Priority", "Who fixes", "Fix flow"].map(h => { const k = SORT_KEYS[h];
        return <th key={h} style={th}>{onSort && k ? <button type="button" className="vmx-sort" onClick={() => onSort(k)}>{h}{sort === k ? " ▲" : sort === `-${k}` ? " ▼" : ""}</button> : h}</th>; })}
    </tr></thead><tbody>
      {items.map((r, i) => <Row key={r.id} r={r} i={i} ticked={ticked.has(r.id)} onTick={tick} onChip={onChip} color={estateColor(r.estate_code)} onAddFilter={onAddFilter} onDetail={onDetail} />)}
    </tbody></table></TableWrap>
  </>);
}
