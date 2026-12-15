"use client";
import { Finding, GroupRow, MatrixResponse, SearchResponse, Severity, errMsg } from "@/lib/vmTypes";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import RemediationTrend from "@/components/vm/RemediationTrend";
import AgeMatrix, { MatrixLegend } from "@/components/vm/AgeMatrix";
import { ArrowLeft, ArrowRight, ChevronLeft, ChevronRight, ChevronUp, ChevronDown, X } from "lucide-react";
import { localPref, qs, setLocalPref, vmPost, vmDownload } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import { useVm } from "@/components/vm/VmContext";
import FindingsTable from "@/components/vm/FindingsTable";
import FixFlowChip from "@/components/vm/FixFlowChip";
import { Card, ErrorBox, Loading, btn, fmtDate, table, th, td, TableWrap, EstateChip, SeverityBadge, DownloadButton } from "@/components/vm/ui";

type HT = "" | "S" | "D" | "O";
const HT_LABEL: Record<string, string> = { D: "Desktops", S: "Servers", O: "Others", "": "Servers and desktops" };

// Days since first seen, as on Tenable's own dashboard: fetched only when opened.
function TenableBuckets({ params }: { params: Record<string, string> }) {
  const { data } = useVmData<MatrixResponse>(`/matrix${qs(params)}`);
  if (!data) return <Loading />;
  return <TableWrap><table style={table}><thead><tr><th style={th}>Class</th>{data.tenable_buckets.map((b: string) => <th key={b} style={th}>{b}</th>)}</tr></thead><tbody>
    {["Critical", "High", "Medium", "Low"].map(s => <tr key={s}><td style={td}>{s}</td>{data.tenable_buckets.map((b: string) => <td key={b} style={td}>{data.tenable_cells.find((c) => c.severity === s && c.bucket === b)?.value}</td>)}</tr>)}
  </tbody></table></TableWrap>;
}

export default function MatrixPage() {
  const { params, estateColor, filters, me } = useVm();
  const sp = useSearchParams();
  const [count, setCountState] = useState("findings");
  useEffect(() => { const t = setTimeout(() => setCountState(localPref("vulnops-mxmode", "findings")), 0); return () => clearTimeout(t); }, []);
  const setCount = (v: string) => { setCountState(v); setLocalPref("vulnops-mxmode", v); };
  const split = !params.host_type;
  const dD = useVmData<MatrixResponse>(split ? `/matrix${qs({ ...params, count, host_type: "D" })}` : null);
  const dS = useVmData<MatrixResponse>(split ? `/matrix${qs({ ...params, count, host_type: "S" })}` : null);
  const dOne = useVmData<MatrixResponse>(split ? null : `/matrix${qs({ ...params, count })}`);
  const mats: { ht: HT; data: MatrixResponse | null }[] = useMemo(() => split
    ? [{ ht: "D", data: dD.data }, { ht: "S", data: dS.data }] : [{ ht: params.host_type as HT, data: dOne.data }],
  [split, dD.data, dS.data, dOne.data, params.host_type]);
  const error = dD.error || dS.error || dOne.error;
  const loading = mats.some(m => !m.data);
  const asAt = mats.find(m => m.data?.as_at)?.data?.as_at;
  // Drill side panel (spec 8.1): Plugins / Assets / Findings views, a filter box,
  // and Back / Forward through what was opened (Alt+Left / Alt+Right).
  type View = "findings" | "plugins" | "assets";
  type Drill = { severity: string; bucket: string; ht: HT; view: View; q: string; pin?: { field: string; op: string; value: string; label: string } };
  const [hist, setHist] = useState<{ list: Drill[]; pos: number }>({ list: [], pos: -1 });
  const cell = hist.pos >= 0 ? hist.list[hist.pos] : null;
  const [drill, setDrill] = useState<Finding[] | GroupRow[] | null>(null);
  const [drillView, setDrillView] = useState<View>("findings");
  const [drillErr, setDrillErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const seq = useRef(0);

  const fetchDrill = useCallback(async (d: Drill) => {
    const n = ++seq.current;
    setDrill(null); setDrillErr(null); setFilter(d.q);
    const chips = [{ field: "severity", op: "eq", value: d.severity }, { field: "bucket", op: "eq", value: d.bucket }];
    if (d.pin) chips.push({ field: d.pin.field, op: d.pin.op, value: d.pin.value });
    try {
      const r = await vmPost<SearchResponse>("/search", { ...params, host_type: d.ht || params.host_type, q: d.q || undefined, chips, group_by: d.view, page_size: 500 });
      if (n === seq.current) { setDrill(r.items as Finding[] | GroupRow[]); setDrillView(d.view); }
    } catch (e) { if (n === seq.current) setDrillErr(errMsg(e)); }
  }, [params]);
  const go = useCallback((d: Drill) => {
    setHist(h => ({ list: [...h.list.slice(0, h.pos + 1), d], pos: h.pos + 1 }));
    fetchDrill(d);
  }, [fetchDrill]);
  const move = useCallback((delta: number) => {
    const pos = hist.pos + delta;
    if (pos < 0 || pos >= hist.list.length) return;
    setHist({ ...hist, pos }); fetchDrill(hist.list[pos]);
  }, [hist, fetchDrill]);
  const close = () => setHist({ list: [], pos: -1 });
  const open = useCallback((severity: string, bucket: string, ht: HT) => go({ severity, bucket, ht, view: cell?.view || "findings", q: "" }), [go, cell?.view]);
  // Deep link from the home page: ?cell=Critical|91-180|D
  const deep = sp.get("cell");
  const opened = useRef(false);
  useEffect(() => {
    if (!deep || opened.current) return;
    opened.current = true;
    const [sev, bucket, ht] = deep.split("|");
    const t = setTimeout(() => open(sev, bucket, (ht || "") as HT), 0);
    return () => clearTimeout(t);
  }, [deep, open]);

  // Step to the next older / newer column and more / less severe row, skipping empty cells (spec 8.2).
  const step = useCallback((dCol: number, dRow: number) => {
    const data = mats.find(m => m.ht === cell?.ht)?.data || mats[0]?.data;
    if (!data || !cell) return;
    const value = (s: string, b: string) => data.cells.find((c) => c.severity === s && c.bucket === b)?.value || 0;
    let ci = data.buckets.indexOf(cell.bucket), ri = data.classes.indexOf(cell.severity as Severity);
    for (;;) {
      ci += dCol; ri += dRow;
      if (ci < 0 || ci >= data.buckets.length || ri < 0 || ri >= data.classes.length) return;
      if (value(data.classes[ri], data.buckets[ci])) return open(data.classes[ri], data.buckets[ci], cell.ht);
    }
  }, [mats, cell, open]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      if (!cell) return;
      if (e.altKey && e.key === "ArrowLeft") { e.preventDefault(); move(-1); return; }
      if (e.altKey && e.key === "ArrowRight") { e.preventDefault(); move(1); return; }
      if (["INPUT", "SELECT", "TEXTAREA"].includes(t.tagName)) return;
      if (e.key === "ArrowLeft") step(-1, 0);
      if (e.key === "ArrowRight") step(1, 0);
      if (e.key === "ArrowUp") step(0, -1);
      if (e.key === "ArrowDown") step(0, 1);
      if (e.key === "Escape") close();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [cell, step, move]);

  const assetChips = drillView === "findings" && drill ? Object.entries((drill as Finding[]).reduce((m: Record<string, number>, r) => { m[r.host] = (m[r.host] || 0) + 1; return m; }, {}))
    .sort((x, y) => y[1] - x[1]) : [];
  const estatesText = (filters.estates.length ? filters.estates : me.estates.map(e => e.code)).join(", ");
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Open by severity and age</h1>
      <ErrorBox error={error} />
      <RemediationTrend />
        <Card title="Open vulnerabilities by severity and age" actions={<>
        <span style={{ fontSize: 11, fontWeight: 700, color: "var(--color-text-secondary)" }}>Count by</span>
        <span className="vmx-seg" role="group" aria-label="Count">
          {([["findings", "Findings"], ["assets", "Assets"], ["plugins", "Plugins"]] as const).map(([v, l]) =>
            <button key={v} type="button" aria-pressed={count === v} onClick={() => setCount(v)}>{l}</button>)}
        </span></>}>
        {loading && <Loading />}
        {!loading && <div className="vmx-mx-pair">
          {mats.map(m => m.data && <AgeMatrix key={m.ht} data={m.data} label={HT_LABEL[m.ht]} unit={count}
            selected={cell && cell.ht === m.ht ? cell : null} onCell={(sv, bk) => open(sv, bk, m.ht)} />)}
        </div>}
        <MatrixLegend />
        <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 10, flexWrap: "wrap" }}>
          <DownloadButton label="Critical and High by age (Excel)" run={() => vmDownload(`/exports/critical-high-by-age${qs(params)}`)} />
          {asAt && <span style={{ fontSize: 12, color: "var(--color-text-quaternary)" }}>As at {fmtDate(asAt)}. Age counts from the age start (resurfaced date, or first seen).</span>}
        </div>
      </Card>
      <Card collapsible defaultOpen={false} title="Tenable dashboard buckets (days since first seen)"><TenableBuckets params={params} /></Card>
      {cell && <div aria-hidden="true" onClick={close} style={{ position: "fixed", inset: 0, background: "var(--vm-overlay)", zIndex: 49 }} />}
      {cell && (
        <aside aria-label="Findings for the selected cell" style={{ position: "fixed", top: 0, right: 0, bottom: 0, width: "min(1080px, 100%)", background: "var(--surface-card)", borderLeft: "1px solid var(--color-border-primary)", zIndex: 50, overflowY: "auto", padding: "14px 18px", boxShadow: "-8px 0 24px rgba(0,0,0,0.18)" }}>
          <div style={{ display: "flex", gap: 6, alignItems: "center", marginBottom: 12, flexWrap: "wrap" }}>
            <button style={btn()} title="Back (Alt+Left)" aria-label="Back" disabled={hist.pos <= 0} onClick={() => move(-1)}><ArrowLeft size={14} /></button>
            <button style={btn()} title="Forward (Alt+Right)" aria-label="Forward" disabled={hist.pos >= hist.list.length - 1} onClick={() => move(1)}><ArrowRight size={14} /></button>
            <div style={{ flex: 1, minWidth: 200 }}>
              <h2 style={{ fontSize: 17, fontWeight: 700, margin: 0 }}>{cell.severity} · {cell.bucket} days · {HT_LABEL[cell.ht]}{cell.pin ? ` · ${cell.pin.label}` : ""}</h2>
              <div style={{ fontSize: 11.5, color: "var(--color-text-quaternary)" }}>{estatesText} · as at {fmtDate(asAt)} · open findings (Active, New, Resurfaced)</div>
            </div>
            <button style={btn()} title="Older" aria-label="Next older column" onClick={() => step(-1, 0)}><ChevronLeft size={14} /></button>
            <button style={btn()} title="Newer" aria-label="Next newer column" onClick={() => step(1, 0)}><ChevronRight size={14} /></button>
            <button style={btn()} title="More severe" aria-label="More severe row" onClick={() => step(0, -1)}><ChevronUp size={14} /></button>
            <button style={btn()} title="Less severe" aria-label="Less severe row" onClick={() => step(0, 1)}><ChevronDown size={14} /></button>
            <DownloadButton label="Excel" run={() => {
              const chips = [{ field: "severity", op: "eq", value: cell.severity }, { field: "bucket", op: "eq", value: cell.bucket }, ...(cell.pin ? [{ field: cell.pin.field, op: cell.pin.op, value: cell.pin.value }] : [])];
              return vmDownload("/exports/vulnerabilities", { estates: params.estates, host_type: cell.ht || params.host_type, q: cell.q || undefined, chips, layout: "sheets" });
            }} />
            <button style={btn()} aria-label="Close" onClick={close}><X size={14} /></button>
          </div>
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginBottom: 10, alignItems: "center" }}>
            <form onSubmit={e => { e.preventDefault(); go({ ...cell, q: filter }); }} className="vmx-search" style={{ flex: "1 1 280px" }}>
              <input aria-label="Filter the panel" placeholder="Filter by asset, vulnerability or plugin" value={filter} onChange={e => setFilter(e.target.value)} style={{ padding: "7px 0", fontSize: 13 }} />
              <button type="submit" style={btn()}>Filter</button>
            </form>
            <span style={{ fontSize: 11, fontWeight: 700, color: "var(--color-text-secondary)" }}>Show</span>
            <span className="vmx-seg" role="group" aria-label="Show">
              {(["plugins", "assets", "findings"] as View[]).map(v => <button key={v} type="button" aria-pressed={cell.view === v} onClick={() => go({ ...cell, view: v })}>{v[0].toUpperCase() + v.slice(1)}</button>)}
            </span>
          </div>
          {assetChips.length > 1 && <div style={{ display: "flex", gap: 5, flexWrap: "wrap", marginBottom: 10 }}>
            <button type="button" className="vmx-assetchip" aria-pressed={!cell.pin}>All {assetChips.length} assets</button>
            {assetChips.slice(0, 40).map(([h, n]) => <button key={h} type="button" className="vmx-assetchip"
              onClick={() => go({ ...cell, view: "findings", pin: { field: "asset", op: "contains", value: h, label: h } })}>{h} <span className="n">· {n}</span></button>)}
            {assetChips.length > 40 && <span style={{ fontSize: 11, color: "var(--color-text-quaternary)", alignSelf: "center" }}>+{assetChips.length - 40} more, use the filter</span>}
          </div>}
          <ErrorBox error={drillErr} />
          {!drill ? <Loading /> : drillView === "findings"
            ? <FindingsTable items={drill as Finding[]} onReload={() => fetchDrill(cell)} onChip={(i, s) => setDrill(d => d && (d as Finding[]).map((r, j) => j === i ? { ...r, chip: s } : r))} />
            : <TableWrap><table style={table}><thead><tr>
                {["Estate", drillView === "plugins" ? "Plugin" : "Asset", "Worst", "Findings", drillView === "plugins" ? "Assets" : "Plugins", "High priority", ...(drillView === "plugins" ? ["Fix flow"] : [])].map(h => <th key={h} style={th}>{h}</th>)}
              </tr></thead><tbody>
                {(drill as GroupRow[]).map(g => <tr key={g.key}>
                  <td style={td}><EstateChip code={g.estate_code} color={estateColor(g.estate_code)} /></td>
                  <td style={td}><button type="button" style={{ border: "none", background: "none", padding: 0, cursor: "pointer", color: "var(--accent-primary)", textAlign: "left" }}
                    onClick={() => go({ ...cell, view: "findings", pin: drillView === "plugins" ? { field: "plugin_id", op: "eq", value: g.plugin_id || "", label: g.label } : { field: "asset", op: "contains", value: g.label, label: g.label } })}>{g.label}</button>
                    {g.plugin_id && <div style={{ fontSize: 11, color: "var(--color-text-quaternary)" }}>{g.plugin_id}</div>}</td>
                  <td style={td}><SeverityBadge severity={g.worst_severity} /></td>
                  <td style={td}>{g.findings}</td><td style={td}>{drillView === "plugins" ? g.asset_count : g.plugin_count}</td><td style={td}>{g.high_priority}</td>
                  {drillView === "plugins" && <td style={td}><FixFlowChip state={g.chip || "none"} estateId={g.estate_id} hostType={g.host_type} pluginId={g.plugin_id || ""} />{(() => { const ids = Array.from(new Set((drill as GroupRow[]).filter(x => x.plugin_id === g.plugin_id && x.host_type === g.host_type).map(x => x.estate_id))); return ids.length > 1 && <> <FixFlowChip state="mixed" label="All" estateIds={ids} hostType={g.host_type} pluginId={g.plugin_id || ""} /></>; })()}</td>}
                </tr>)}
                {!(drill as GroupRow[]).length && <tr><td style={td} colSpan={7}>Nothing matches.</td></tr>}
              </tbody></table></TableWrap>}
        </aside>
      )}
    </>
  );
}
