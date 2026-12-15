"use client";
import { Finding, FindingDetail, GroupRow, SearchResponse, errMsg } from "@/lib/vmTypes";
import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Search as SearchIcon, X } from "lucide-react";
import { qs, vmDelete, vmDownload, vmGet, vmPost, vmPut } from "@/lib/vmApi";
import { useVm } from "@/components/vm/VmContext";
import { useVmData } from "@/lib/useVmData";
import FindingsTable from "@/components/vm/FindingsTable";
import FixFlowChip from "@/components/vm/FixFlowChip";
import { Card, ConfirmButton, DownloadButton, ErrorBox, Loading, btn, input, table, th, td, TableWrap, EstateChip, SeverityBadge } from "@/components/vm/ui";

type Chip = { field: string; op: string; value: string; join?: string };
type Saved = { id: string; name: string; query: { q?: string; chips?: Chip[]; group_by?: string; status?: string }; created_by: string | null; updated_by: string | null; updated_at: string; can_edit: boolean };

const FIELDS: [string, string][] = [
  ["estate", "Estate"], ["asset", "Asset name"], ["ipv4", "IPv4"], ["fqdn", "FQDN"], ["os", "OS"], ["asset_type", "Asset type"],
  ["severity", "Severity"], ["state", "State"], ["risk_modified", "Risk modified"], ["plugin_id", "Plugin ID"], ["plugin_name", "Plugin name"],
  ["plugin_family", "Plugin family"], ["cve", "CVE"], ["port", "Port"], ["cvss", "CVSS"], ["vpr", "VPR"], ["epss_pct", "EPSS %"], ["age", "Age"],
  ["exploit", "Exploit available"], ["kev", "CISA KEV"], ["unsupported", "Unsupported by vendor"], ["high_priority", "High priority"],
  ["priority", "Priority"], ["first_seen", "First seen"], ["last_seen", "Last seen"],
  ["last_fixed", "Last fixed"], ["patch_published", "Patch published"], ["last_auth_scan", "Last authenticated scan"], ["fixer", "Who fixes"],
];
const OPS: [string, string][] = [["eq", "is"], ["ne", "is not"], ["contains", "contains"], ["not_contains", "does not contain"], ["gt", ">"], ["gte", ">="], ["lt", "<"], ["lte", "<="], ["in", "is one of (a,b)"]];
// Quick filters: counts come from /search/quick-counts.
const QUICK: Record<string, Chip> = {
  high_priority: { field: "high_priority", op: "eq", value: "true" },
  crit_high: { field: "severity", op: "in", value: "Critical,High" }, exploitable: { field: "exploitable", op: "eq", value: "true" },
  older_90: { field: "age", op: "gt", value: "90" }, it_team: { field: "it_team", op: "eq", value: "true" },
};

function DetailDialog({ finding, onClose }: { finding: Finding; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const { data, error } = useVmData<FindingDetail>(`/findings/${encodeURIComponent(finding.id)}`);
  useEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
  }, []);
  return <dialog ref={ref} onClose={onClose} aria-labelledby="vm-finding-detail" className="vmx-detail-dialog">
    <button type="button" className="vmx-iconbtn" onClick={() => ref.current?.close()} aria-label="Close finding details"><X size={16} /></button>
    <h2 id="vm-finding-detail">{finding.plugin_name}</h2>
    <p>Plugin {finding.plugin_id}{data?.kev && " · CISA KEV"}{data?.exploitable && " · Exploitable"}</p>
    <ErrorBox error={error} />
    {data ? <dl>
      {([["Description", data.description], ["Solution", data.solution], ["Tenable output", data.output]] as const)
        .map(([label, text]) => <div key={label}><dt>{label}</dt><dd>{text || "Unavailable for this finding"}</dd></div>)}
    </dl> : !error && <Loading />}
  </dialog>;
}

export default function SearchPage() {
  const { params, estateColor } = useVm();
  const [q, setQ] = useState("");
  const [detail, setDetail] = useState<Finding | null>(null);
  const requestNumber = useRef(0);
  const [chips, setChips] = useState<Chip[]>([]);
  const [draft, setDraft] = useState({ field: "severity", op: "eq", value: "", join: "and" });
  const [groupBy, setGroupBy] = useState("findings");
  const [status, setStatus] = useState("open");
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState("");
  const [res, setRes] = useState<SearchResponse | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const qRef = useRef<HTMLInputElement>(null);
  const [builder, setBuilder] = useState(false);
  const quick = useVmData<{ open: number; filters: { key: string; label: string; count: number }[] }>(`/search/quick-counts${qs({ estates: params.estates, host_type: params.host_type, subdivision: params.subdivision })}`);
  const [saved, setSaved] = useState<Saved[]>([]);
  const [savedId, setSavedId] = useState("");
  const [saveName, setSaveName] = useState("");
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const loadSaved = () => vmGet<{ items: Saved[] }>("/saved-searches").then(r => setSaved(r.items)).catch(e => setSavedMsg(errMsg(e)));
  useEffect(() => { const t = setTimeout(loadSaved, 0); return () => clearTimeout(t); }, []);
  const current = () => ({ q, chips, group_by: groupBy, status });
  const applySaved = (id: string) => {
    setSavedId(id);
    const sv = saved.find(x => x.id === id);
    if (!sv) return;
    const c = sv.query.chips || [];
    setQ(sv.query.q || ""); setChips(c); setGroupBy(sv.query.group_by || "findings"); setStatus(sv.query.status || "open");
    setSaveName(sv.name);
    run(1, c, { q: sv.query.q || "", group: sv.query.group_by || "findings", status: sv.query.status || "open" });
  };
  const saveAs = async () => {
    setSavedMsg(null);
    try { const r = await vmPost<Saved>("/saved-searches", { name: saveName, query: current() }); setSavedMsg(`Saved "${r.name}" for everyone in your organisation.`); setSavedId(r.id); loadSaved(); }
    catch (e) { setSavedMsg(errMsg(e)); }
  };
  const update = async () => {
    setSavedMsg(null);
    try { await vmPut(`/saved-searches/${savedId}`, { name: saveName, query: current() }); setSavedMsg("Saved search updated."); loadSaved(); }
    catch (e) { setSavedMsg(errMsg(e)); }
  };
  const removeSaved = async () => {
    setSavedMsg(null);
    try { await vmDelete(`/saved-searches/${savedId}`); setSavedId(""); setSaveName(""); setSavedMsg("Saved search deleted."); loadSaved(); }
    catch (e) { setSavedMsg(errMsg(e)); }
  };
  const sel = saved.find(x => x.id === savedId);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "/" && document.activeElement?.tagName !== "INPUT") { e.preventDefault(); qRef.current?.focus(); } };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const run = async (p = 1, c = chips, o: { q?: string; status?: string; group?: string; sort?: string } = {}) => {
    const request = ++requestNumber.current;
    setBusy(true); setErr(null); setPage(p);
    try {
      const result = await vmPost<SearchResponse>(`/search${qs({ subdivision: params.subdivision })}`, { ...params, q: (o.q ?? q) || undefined, chips: c,
        group_by: o.group ?? groupBy, status: o.status ?? status, sort: (o.sort ?? sort) || undefined, page: p, page_size: 100 });
      if (request === requestNumber.current) setRes(result);
    } catch (e) {
      if (request === requestNumber.current) setErr(errMsg(e));
    } finally {
      if (request === requestNumber.current) setBusy(false);
    }
  };
  // Drill-down links from other pages (reference §9): ?chips=[...]&status=&group=&q= opens the results.
  const sp = useSearchParams();
  const drillKey = sp.get("chips");
  useEffect(() => {
    if (!drillKey) return;
    let c: Chip[] = [];
    try { c = JSON.parse(drillKey); } catch { return; }
    if (!Array.isArray(c)) return;
    const o = { q: sp.get("q") || "", status: sp.get("status") || "open", group: sp.get("group") || "findings" };
    const t = setTimeout(() => { setChips(c); setQ(o.q); setStatus(o.status); setGroupBy(o.group); run(1, c, o); }, 0);
    return () => clearTimeout(t);
  }, [drillKey]); // eslint-disable-line react-hooks/exhaustive-deps
  const sortBy = (k: string) => { const n = sort === k ? `-${k}` : sort === `-${k}` ? "" : k; setSort(n); run(1, chips, { sort: n }); };
  const addFilter = (c: Chip) => { const n = [...chips, { ...c, join: "and" }]; setChips(n); run(1, n); };
  // re-run when filters change after a first search (deferred: no setState in the effect body)
  useEffect(() => {
    if (!res) return;
    const t = setTimeout(() => run(1), 0);
    return () => clearTimeout(t);
  }, [params, groupBy, status]); // eslint-disable-line react-hooks/exhaustive-deps

  const addChip = () => { if (!draft.value) return; const c = [...chips, { ...draft }]; setChips(c); setDraft({ ...draft, value: "" }); };
  const pages = res ? Math.max(1, Math.ceil(res.total / res.page_size)) : 1;
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Search vulnerabilities</h1>
      <Card>
        <form onSubmit={e => { e.preventDefault(); run(1); }} style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
          <label className="vmx-search" style={{ flex: "1 1 360px" }}><SearchIcon size={15} aria-hidden="true" style={{ color: "var(--color-text-quaternary)" }} />
            <input ref={qRef} id="search-box" aria-label="Search" placeholder="Search findings: asset, IP, FQDN, plugin ID, vulnerability name or CVE" value={q} onChange={e => setQ(e.target.value)} />
            {q ? <button type="button" className="vmx-iconbtn" aria-label="Clear search" onClick={() => {
              setQ(""); qRef.current?.focus();
              if (res || busy) run(1, chips, { q: "" });
            }}><X size={14} /></button> : <span className="vmx-kbd" aria-hidden="true">/</span>}</label>
          <select aria-label="Group by" value={groupBy} onChange={e => setGroupBy(e.target.value)} style={input}>
            <option value="findings">Group by findings</option><option value="assets">Assets</option><option value="plugins">Plugins</option><option value="patches">Patches</option>
          </select>
          <select aria-label="Status" value={status} onChange={e => setStatus(e.target.value)} style={input}>
            <option value="open">Open</option><option value="all">All</option><option value="accepted">Accepted</option><option value="fixed">Fixed</option><option value="scheduled">Scheduled</option>
          </select>
          <button type="submit" style={btn("primary")}>Search</button>
        </form>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", marginBottom: 10 }}>
          <span style={{ fontSize: 11, fontWeight: 700, color: "var(--color-text-secondary)", marginRight: 2 }}>Quick</span>
          {(quick.data?.filters || []).map(f => {
            const on = chips.length === 1 && JSON.stringify(chips[0]) === JSON.stringify(QUICK[f.key]);
            return <button key={f.key} type="button" className="vmx-qf" aria-pressed={on}
              onClick={() => { const c = on ? [] : [QUICK[f.key]]; setChips(c); run(1, c); }}>{f.label} <span className="n">{f.count.toLocaleString()}</span></button>;
          })}
          {!quick.data && <span style={{ fontSize: 12, color: "var(--color-text-quaternary)" }}>Counting...</span>}
        </div>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          <button type="button" style={btn()} onClick={() => { setChips([]); setQ(""); run(1, [], { q: "" }); }}>Show all</button>
          <button type="button" style={btn()} aria-expanded={builder} onClick={() => setBuilder(!builder)}>+ Add filter</button>
          <select aria-label="Saved searches" value={savedId} onChange={e => applySaved(e.target.value)} style={input}>
            <option value="">Saved views ({saved.length})...</option>
            {saved.map(x => <option key={x.id} value={x.id}>{x.name}{x.created_by ? ` (by ${x.created_by})` : ""}</option>)}
          </select>
          <input aria-label="Saved search name" placeholder="Name this search" value={saveName} onChange={e => setSaveName(e.target.value)} style={input} maxLength={120} />
          <button type="button" style={btn()} disabled={!saveName.trim()} onClick={saveAs}>Save as new</button>
          {sel?.can_edit && <button type="button" style={btn()} disabled={!saveName.trim()} onClick={update}>Update &quot;{sel.name}&quot;</button>}
          {sel?.can_edit && <ConfirmButton label="Delete saved search" onConfirm={removeSaved} />}
          {savedMsg && <span role="status" style={{ fontSize: 12 }}>{savedMsg}</span>}
        </div>
        {(builder || chips.length > 0) && <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", marginTop: 10, padding: 10, borderRadius: 8, background: "var(--surface-muted)" }}>
          {chips.length > 0 && <select aria-label="Join" value={draft.join} onChange={e => setDraft({ ...draft, join: e.target.value })} style={input}><option value="and">AND</option><option value="or">OR</option></select>}
          <select aria-label="Field" value={draft.field} onChange={e => setDraft({ ...draft, field: e.target.value })} style={input}>{FIELDS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
          <select aria-label="Operator" value={draft.op} onChange={e => setDraft({ ...draft, op: e.target.value })} style={input}>{OPS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
          <input aria-label="Value" value={draft.value} onChange={e => setDraft({ ...draft, value: e.target.value })} onKeyDown={e => { if (e.key === "Enter") { e.preventDefault(); addChip(); } }} style={input} placeholder="value" />
          <button type="button" style={btn()} onClick={addChip}>Add filter</button>
        </div>}
        {chips.length > 0 && <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 8 }}>
          {chips.map((c, i) => <span key={i} style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 12, fontWeight: 600, padding: "2px 8px", borderRadius: 999, background: "var(--accent-primary-bg)", color: "var(--accent-primary)" }}>
            {i > 0 && <b>{(c.join || "and").toUpperCase()}</b>} {FIELDS.find(f => f[0] === c.field)?.[1] || c.field} {OPS.find(o => o[0] === c.op)?.[1]} {String(c.value)}
            <button type="button" aria-label="Remove filter" onClick={() => { const n = chips.filter((_, j) => j !== i); setChips(n); run(1, n); }} style={{ border: "none", background: "none", cursor: "pointer", color: "inherit" }}><X size={12} /></button>
          </span>)}
        </div>}
      </Card>
      <ErrorBox error={err} />
      {busy && <Loading text="Searching" />}
      {res && (
        <Card title={`${res.total} result${res.total === 1 ? "" : "s"}`} pad={false} actions={<>
          <DownloadButton label="Excel (all results)" run={() => vmDownload(`/exports/vulnerabilities${qs({ subdivision: params.subdivision })}`, { estates: params.estates, host_type: params.host_type, q: q || undefined, chips, status })} />
          {pages > 1 && <>
          <button style={btn()} disabled={page <= 1} onClick={() => run(page - 1)}>Previous</button>
          <span style={{ fontSize: 12, alignSelf: "center" }}>Page {page} of {pages}</span>
          <button style={btn()} disabled={page >= pages} onClick={() => run(page + 1)}>Next</button></>}</>}>
          {res.notice && <div role="status" style={{ margin: 12, padding: "10px 12px", borderRadius: 8, fontSize: 13, background: "var(--sev-high-bg)", color: "var(--sev-high-text)", border: "1px solid var(--sev-high-border)" }}>{res.notice}</div>}
          {res.notice ? null : res.group_by === "findings" ? <FindingsTable onDetail={setDetail} items={res.items as Finding[]} sort={sort} onSort={sortBy} onAddFilter={addFilter} onReload={() => run(page)} onChip={(i, s) => setRes({ ...res, items: res.items.map((r, j) => j === i ? { ...r, chip: s } : r) })} /> : (
            <TableWrap><table style={table}><thead><tr>
              {([["Estate", ""], [res.group_by === "assets" ? "Asset" : res.group_by === "plugins" ? "Plugin" : "Patch", "label"], ["Worst", "worst_severity"], ["Findings", "findings"], ["Assets", "asset_count"], ["High priority", "high_priority"], ...(res.group_by === "plugins" ? [["Fix flow", ""]] : [])] as [string, string][]).map(([h, k]) => <th key={h} style={th} aria-sort={k && sort.replace("-", "") === k ? (sort.startsWith("-") ? "descending" : "ascending") : undefined}>{k ? <button type="button" className="vmx-sort" onClick={() => sortBy(k)}>{h}{sort === k ? " ▲" : sort === `-${k}` ? " ▼" : ""}</button> : h}</th>)}
            </tr></thead><tbody>
              {(res.items as GroupRow[]).map((g) => <tr key={g.key}>
                <td style={td}>{res.group_by === "patches" ? "" : <EstateChip code={g.estate_code} color={estateColor(g.estate_code)} />}</td>
                <td style={td}>{res.group_by === "assets" ? <Link href={`/dashboard/vm/assets/${g.asset_id}`}>{g.label}</Link> : g.label}{g.plugin_id && <div style={{ fontSize: 11, color: "var(--color-text-quaternary)" }}>{g.plugin_id}</div>}
                  {!!g.versions?.length && <details><summary>Merged versions ({g.plugin_count})</summary>
                    <ul>{g.versions.map(([id, name]) => <li key={id}>{name || id} ({id})</li>)}</ul>
                    {g.plugin_count > g.versions.length && <p>Showing the first {g.versions.length} versions.</p>}
                  </details>}</td>
                <td style={td}><SeverityBadge severity={g.worst_severity} /></td>
                <td style={td}>{g.findings}</td><td style={td}>{g.asset_count}</td><td style={td}>{g.high_priority}</td>
                {res.group_by === "plugins" && <td style={td}><FixFlowChip state={g.chip || "none"} estateId={g.estate_id} hostType={g.host_type} pluginId={g.plugin_id || ""} />{(() => { const ids = Array.from(new Set((res.items as GroupRow[]).filter(x => x.plugin_id === g.plugin_id && x.host_type === g.host_type).map(x => x.estate_id))); return ids.length > 1 && <> <FixFlowChip state="mixed" label="All" estateIds={ids} hostType={g.host_type} pluginId={g.plugin_id || ""} /></>; })()}</td>}
              </tr>)}
            </tbody></table></TableWrap>
          )}
        </Card>
      )}
      {detail && <DetailDialog key={detail.id} finding={detail} onClose={() => setDetail(null)} />}
    </>
  );
}
