"use client";
import { TrackerHistory, TrackerItem, errMsg } from "@/lib/vmTypes";
import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { qs, searchHref, vmGet, vmPatch, vmPost, vmDownload } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import ScriptTracker from "@/components/legacy/ScriptTracker";
import { useVm } from "@/components/vm/VmContext";
import { Card, ConfirmButton, ErrorBox, Loading, btn, input, table, th, td, TableWrap, EstateChip, SeverityBadge, fmtDate, DownloadButton } from "@/components/vm/ui";

const TABS = ["Open", "In progress", "IT team", "Remediated"];
// Addendum 2 §7: the IT team tab shows every item sent to the IT team, whatever its status.
const inTab = (i: TrackerItem, t: string) => t === "IT team" ? !!i.it_team : i.tab === t;
type Act = { label: string; action: string; status?: string; admin?: boolean };
const TAB_ACTIONS: Record<string, Act[]> = {
  "Open": [{ label: "Move to In progress", action: "status", status: "In Progress" }, { label: "Mark remediated", action: "status", status: "Remediated" }, { label: "Mark sent to IT team", action: "send_it" }],
  "In progress": [{ label: "Move back to Open", action: "status", status: "Open" }, { label: "Mark remediated", action: "status", status: "Remediated" }, { label: "Mark sent to IT team", action: "send_it" }],
  "IT team": [{ label: "Mark remediated", action: "status", status: "Remediated" }, { label: "Take off IT team", action: "take_off_it" }],
  "Remediated": [{ label: "Reopen", action: "status", status: "Open" }],
};

const flow = (action: string, i: TrackerItem) =>
  vmPost("/fixflow", { action, estate_ids: [i.estate_id], host_type: i.host_type, plugin_id: i.plugin_id });

function Detail({ item, statuses, onSaved, isAdmin, onUntracked, assignees }: { item: TrackerItem; statuses: string[]; onSaved: (i: TrackerItem) => void; isAdmin: boolean; onUntracked: () => void; assignees: { id: string; name: string }[] }) {
  const [hist, setHist] = useState<TrackerHistory | null>(null);
  const [allDev, setAllDev] = useState(false);
  const devs = item.devices?.open_devices || [];
  const itFlow = async (action: string) => {
    try { await flow(action, item); onSaved({ ...item, it_team: action === "send_it" ? { at: new Date().toISOString(), note: null } : null }); load(); } catch (e) { setErr(errMsg(e)); }
  };
  const [text, setText] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const load = useCallback(() => vmGet<TrackerHistory>(`/tracker/${item.id}/history`).then(setHist).catch(e => setErr(errMsg(e))), [item.id]);
  useEffect(() => { const t = setTimeout(load, 0); return () => clearTimeout(t); }, [load]);
  const save = async (field: string, value: string) => {
    if ((item[field] || "") === value) return;
    try { onSaved(await vmPatch(`/tracker/${item.id}`, { [field]: value })); load(); } catch (e) { setErr(errMsg(e)); }
  };
  const field = (name: string, label: string) => (
    <label style={{ display: "grid", gap: 2, fontSize: 12 }}>{label}
      <input defaultValue={String(item[name] ?? "")} key={`${item.id}${name}`} style={input}
        onBlur={e => save(name, e.target.value)} onKeyDown={e => { if (e.key === "Enter") save(name, (e.target as HTMLInputElement).value); }} />
    </label>
  );
  return (
    <Card title={`${item.plugin_name} (${item.plugin_id})`} actions={isAdmin && <ConfirmButton label="Untrack" confirmLabel="Click again to stop tracking"
      onConfirm={async () => { try { await flow("stop_tracking", item); onUntracked(); } catch (e) { setErr(errMsg(e)); } }} />}>
      <ErrorBox error={err} />
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 10, marginBottom: 12 }}>
        <label style={{ display: "grid", gap: 2, fontSize: 12 }}>Status
          <select value={item.status} onChange={e => save("status", e.target.value)} style={input}>{statuses.map(s => <option key={s}>{s}</option>)}</select>
        </label>
        {field("ticket_ref", "Ticket ref")}{field("change_ref", "Change ref")}{field("patching", "Patching system")}
        {field("alternative_control", "Controls")}
        {isAdmin && <label style={{ display: "grid", gap: 2, fontSize: 12 }}>Engineer
          <select value={String(item.assigned_user_id || "")} onChange={async e => { try { onSaved(await vmPatch(`/tracker/${item.id}`, { assigned_user_id: e.target.value || null })); load(); } catch (er) { setErr(errMsg(er)); } }} style={input}>
            <option value="">Nobody</option>{assignees.map(u => <option key={u.id} value={u.id}>{u.name}</option>)}</select></label>}
      </div>
      <details style={{ marginBottom: 10 }}><summary style={{ fontSize: 12, cursor: "pointer" }}>More: solution and engineer notes</summary>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 10, marginTop: 6 }}>{field("solution", "Solution")}{field("engineer_comment", "Engineer comment")}</div>
      </details>
      <div style={{ fontSize: 13, marginBottom: 6, display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>{item.devices?.text}
        {item.it_team ? <>- sent to IT team {fmtDate(item.it_team.at)}{item.it_team.note ? `: ${item.it_team.note}` : ""} <ConfirmButton label="Take off IT team" confirmLabel="Click again to take it off the IT team" onConfirm={() => itFlow("untrack_it")} /></>
          : <button type="button" style={btn()} onClick={() => itFlow("send_it")}>Send to IT team</button>}
        <Link href={searchHref([{ field: "estate", op: "eq", value: item.estate_code }, { field: "plugin_id", op: "eq", value: item.plugin_id }, { field: "asset_type", op: "eq", value: item.host_type === "S" ? "Server" : "Desktop" }])}>Open findings</Link></div>
      {devs.length > 0 && <div style={{ fontSize: 12, marginBottom: 10, color: "var(--color-text-secondary)" }}>Open on: {(allDev ? devs : devs.slice(0, 8)).join(", ")}
        {devs.length > 8 && <> <button type="button" style={btn("ghost")} onClick={() => setAllDev(!allDev)}>{allDev ? "Show fewer" : `+${devs.length - 8} more`}</button></>}</div>}
      <form onSubmit={async e => { e.preventDefault(); if (!text.trim()) return; try { await vmPost(`/tracker/${item.id}/comments`, { text }); setText(""); load(); } catch (er) { setErr(errMsg(er)); } }} style={{ display: "flex", gap: 8, marginBottom: 10 }}>
        <input aria-label="Comment" value={text} onChange={e => setText(e.target.value)} placeholder="Add a comment" style={{ ...input, flex: 1 }} />
        <button style={btn("primary")} type="submit">Add</button>
      </form>
      {hist && <>
        {hist.comments.map((c, i) => <div key={i} style={{ fontSize: 13, padding: "4px 0", borderBottom: "1px solid var(--color-border-tertiary)" }}><b>{c.by}</b> {fmtDate(c.at)}: {c.text}</div>)}
        <details style={{ marginTop: 8 }}><summary style={{ fontSize: 12, cursor: "pointer" }}>History</summary>
          {hist.log.map((l, i) => <div key={i} style={{ fontSize: 12, color: "var(--color-text-tertiary)" }}>{fmtDate(l.at)} {l.by}: {l.what}</div>)}
        </details>
      </>}
    </Card>
  );
}

function EstateTracker() {
  const { params, estateColor, me } = useVm();
  const [marked, setMarked] = useState(false);
  const [assignees, setAssignees] = useState<{ id: string; name: string }[]>([]);
  useEffect(() => { if (me.is_admin) vmGet<{ id: string; name: string }[]>("/tracker/assignees").then(setAssignees).catch(() => setAssignees([])); }, [me.is_admin]);
  const [ticked, setTicked] = useState<Set<string>>(new Set());
  const [bulkMsg, setBulkMsg] = useState<string | null>(null);
  const [tab, setTab] = useState("Open");
  const [mine, setMine] = useState(false);
  const [sev, setSev] = useState("");
  const [find, setFind] = useState("");
  const [eng, setEng] = useState("");
  const [devState, setDevState] = useState("");
  const [sortKey, setSortKey] = useState("updated");
  const [desc, setDesc] = useState(true);
  const clearFilters = () => { setFind(""); setSev(""); setMine(false); setMarked(false); setEng(""); setDevState(""); };
  // One request for every tab: the tab, engineer and text filters work on the loaded items.
  const { data, error, loading, setData, reload } = useVmData<{ items: TrackerItem[]; statuses: string[] }>(`/tracker${qs({ estates: params.estates, host_type: params.host_type, mine, severity: sev })}`);
  const deepItem = useSearchParams().get("item");
  const [sel, setSel] = useState<string | null>(deepItem);
  useEffect(() => {
    const it = deepItem ? data?.items.find(i => i.id === deepItem) : undefined;
    if (!it) return;
    const id = setTimeout(() => setTab(TABS.find(t => inTab(it, t)) || "Open"), 0);
    return () => clearTimeout(id);
  }, [deepItem, data]);
  const item = data?.items.find((i) => i.id === sel);
  const all = data?.items || [];
  const tabRows = all.filter(i => inTab(i, tab));
  const f = find.trim().toLowerCase();
  const SEV = ["Critical", "High", "Medium", "Low"];
  const sortVal = (i: TrackerItem): string | number => sortKey === "devices" ? Number(i.devices?.open_now ?? 0) : sortKey === "severity" ? -SEV.indexOf(String(i.severity || "Low"))
    : sortKey === "name" ? String(i.plugin_name || "").toLowerCase() : sortKey === "engineer" ? String(i.assigned_to || "").toLowerCase() : String(i.updated_at || "");
  const engineers = Array.from(new Set(all.map(i => i.assigned_to || "").filter(Boolean))).sort();
  const rows = tabRows.filter(i => (!marked || !!i.mark_untrack)
    && (!eng || (eng === "-" ? !i.assigned_to : i.assigned_to === eng))
    && (!devState || (devState === "open" ? Number(i.devices?.open_now) > 0 : devState === "none" ? Number(i.devices?.open_now) === 0 : !!i.devices?.pending))
    && (!f || `${i.plugin_name} ${i.plugin_id} ${i.devices?.text || ""} ${i.ticket_ref || ""} ${i.change_ref || ""} ${i.engineer_comment || ""} ${i.estate_code}`.toLowerCase().includes(f)))
    .sort((a, b) => { const x = sortVal(a), y = sortVal(b); return (x < y ? -1 : x > y ? 1 : 0) * (desc ? -1 : 1); });
  const picked = rows.filter(i => ticked.has(i.id));
  const tick = (id: string) => setTicked(t => { const n = new Set(t); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const bulk = async (label: string, action: string, list: TrackerItem[]) => {
    setBulkMsg(null);
    try { for (const i of list) await flow(action, i); setBulkMsg(`${label}: ${list.length} done.`); setTicked(new Set()); setSel(null); reload(); }
    catch (e) { setBulkMsg(errMsg(e)); reload(); }
  };
  const act = async (label: string, body: Record<string, unknown>) => {
    setBulkMsg(null);
    try {
      const r = await vmPost<{ done: number; skipped: number }>("/tracker/bulk", { ids: picked.map(i => i.id), ...body });
      setBulkMsg(`${label}: ${r.done} done${r.skipped ? `, ${r.skipped} already so` : ""}.`); setTicked(new Set()); setSel(null); reload();
    } catch (e) { setBulkMsg(errMsg(e)); reload(); }
  };
  void bulk;
  return (
    <>
      <ErrorBox error={error} />
      <Card pad={false} title="Tracked vulnerabilities" actions={<DownloadButton label="Excel" run={() => vmDownload(`/exports/tracker${qs({ estates: params.estates, host_type: params.host_type, tab: tab === "IT team" ? undefined : tab, mine, it_team: tab === "IT team", severity: sev })}`)} />}>
        <div style={{ padding: "10px 14px", display: "grid", gap: 10, borderBottom: "1px solid var(--color-border-secondary)" }}>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <span className="vmx-tabs" role="group" aria-label="Tracker tabs">
              {TABS.map(t => <button key={t} type="button" aria-pressed={t === tab} onClick={() => { setTab(t); setSel(null); }}>{t}<span className="n">{all.filter(i => inTab(i, t)).length}</span></button>)}
            </span>
            <label className="vmx-search" style={{ flex: "1 1 240px" }}><input aria-label="Find in the tracker" placeholder="Find plugin, device, ticket or comment" value={find} onChange={e => setFind(e.target.value)} style={{ padding: "6px 0", fontSize: 12.5 }} /></label>
            <select aria-label="Severity" value={sev} onChange={e => setSev(e.target.value)} style={input}><option value="">All severities</option>{["Critical", "High", "Medium", "Low"].map(s => <option key={s}>{s}</option>)}</select>
            <label style={{ fontSize: 12.5 }}><input type="checkbox" checked={mine} onChange={e => setMine(e.target.checked)} /> Only mine</label>
            <select aria-label="Engineer" value={eng} onChange={e => setEng(e.target.value)} style={input}><option value="">Every engineer</option><option value="-">Nobody</option>{engineers.map(n => <option key={n}>{n}</option>)}</select>
            <select aria-label="Devices" value={devState} onChange={e => setDevState(e.target.value)} style={input}><option value="">Any devices state</option><option value="open">Still open</option><option value="none">Nothing open</option><option value="pending">Pending</option></select>
            <select aria-label="Sort" value={sortKey} onChange={e => setSortKey(e.target.value)} style={input}><option value="updated">Sort: updated</option><option value="devices">Devices open</option><option value="severity">Severity</option><option value="name">Name</option><option value="engineer">Engineer</option></select>
            <button type="button" style={btn()} aria-label="Sort direction" onClick={() => setDesc(!desc)}>{desc ? "↓" : "↑"}</button>
            <button type="button" style={btn("ghost")} onClick={clearFilters}>Clear filters</button>
            <label style={{ fontSize: 12.5 }} title="Marked to untrack"><input type="checkbox" checked={marked} onChange={e => setMarked(e.target.checked)} /> Marked ({tabRows.filter(i => i.mark_untrack).length})</label>
          </div>
        </div>
      {loading && !data && <Loading />}
      <div role="toolbar" aria-label="Actions on ticked items" style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", padding: "8px 12px", background: "var(--accent-primary-bg)", borderRadius: 8, margin: "8px 0" }}>
        <b style={{ fontSize: 13 }}>{picked.length ? `${picked.length} ticked` : "Tick items to act on them"}</b>
        {(TAB_ACTIONS[tab] || []).map(a => <button key={a.label} type="button" style={btn()} disabled={!picked.length}
          onClick={() => act(a.label, a.status ? { action: a.action, status: a.status } : { action: a.action })}>{a.label}</button>)}
        {me.is_admin && <select aria-label="Assign to" disabled={!picked.length} value="" style={input}
          onChange={e => { if (e.target.value) act("Assigned", { action: "assign", assigned_user_id: e.target.value === "-" ? null : e.target.value }); }}>
          <option value="">Assign to…</option><option value="-">Nobody</option>{assignees.map(u => <option key={u.id} value={u.id}>{u.name}</option>)}</select>}
        <button type="button" style={btn()} disabled={!picked.length} onClick={() => act("Marked to untrack", { action: picked.every(i => i.mark_untrack) ? "unmark_untrack" : "mark_untrack" })}>{picked.length && picked.every(i => i.mark_untrack) ? "Unmark" : "Mark to untrack"}</button>
        {me.is_admin && <ConfirmButton label="Untrack" confirmLabel={`Click again to stop tracking ${picked.length}`} onConfirm={() => { if (picked.length) act("Stopped tracking", { action: "untrack" }); }} />}
        <DownloadButton label="Remediation plan" run={() => vmDownload(`/exports/remediation-plan${qs(picked.length
          ? { estates: Array.from(new Set(picked.map(i => i.estate_code))).join(","), host_type: params.host_type, plugins: picked.map(i => `${i.host_type}:${i.plugin_id}`).join(","), limit: 200 }
          : { estates: params.estates, host_type: params.host_type })}`)} />
        {picked.length > 0 && <button type="button" style={btn("ghost")} onClick={() => setTicked(new Set())}>Clear</button>}
      </div>
      {bulkMsg && <div style={{ fontSize: 13, marginBottom: 8 }}>{bulkMsg}</div>}
      <div className={item && data ? "vmx-split" : undefined}>
      <div style={{ minWidth: 0 }}>
      {data && <>
        {!rows.length ? <div style={{ padding: 16, fontSize: 13, color: "var(--color-text-quaternary)" }}>Nothing tracked here yet. Click a + Track chip next to a vulnerability in Search, the side panel or Top fixes to do next.</div> : (
          <TableWrap><table style={table}><thead><tr><th style={th}><input type="checkbox" aria-label="Tick all rows" checked={picked.length === rows.length} onChange={() => setTicked(picked.length === rows.length ? new Set() : new Set(rows.map(i => i.id)))} /></th>{["Estate", "Type", "Vulnerability", "Severity", "Devices", "Status", "Engineer", "Ticket", "Updated"].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
            {rows.map((i) => <tr key={i.id} onClick={() => setSel(i.id)} style={{ cursor: "pointer", background: sel === i.id ? "var(--accent-primary-bg)" : undefined }}>
              <td style={td} onClick={e => e.stopPropagation()}><input type="checkbox" aria-label={`Tick ${i.plugin_name}`} checked={ticked.has(i.id)} onChange={() => tick(i.id)} /></td>
              <td style={td}><EstateChip code={i.estate_code} color={estateColor(i.estate_code)} /></td>
              <td style={td}>{i.host_type === "S" ? "Servers" : "Desktops"}</td>
              <td style={td}>{i.plugin_name}<div style={{ fontSize: 11, color: "var(--color-text-quaternary)" }}>{i.plugin_id}</div></td>
              <td style={td}>{i.severity && <SeverityBadge severity={i.severity} />}</td>
              <td style={td}>{i.devices?.text}</td>
              <td style={td}>{i.status}{i.mostly_fixed ? " (counted as fixed)" : ""}</td>
              <td style={td}>{i.assigned_to || "-"}</td><td style={td}>{i.ticket_ref || "-"}</td><td style={td}>{fmtDate(i.updated_at)}</td>
            </tr>)}
          </tbody></table></TableWrap>
        )}
      </>}
      </div>
      {item && data && <div className="vmx-split-side">
        <button type="button" className="vmx-iconbtn" style={{ justifySelf: "end" }} onClick={() => setSel(null)} aria-label="Close the item">Close</button>
        <Detail item={item} statuses={data.statuses} isAdmin={me.is_admin} assignees={assignees} onUntracked={() => { setSel(null); reload(); }} onSaved={u => data && setData({ ...data, items: data.items.map((x) => x.id === u.id ? { ...x, ...u } : x) })} />
      </div>}
      </div>
      </Card>
    </>
  );
}

// One tracker (NEXT_UI_UX 3): estate vulnerabilities, plus every legacy tracker
// item (definition- and script-linked) in the original full table.
export default function TrackerPage() {
  const sp = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const view = sp.get("view") === "all" ? "all" : "estates";
  const setView = (v: string) => {
    const p = new URLSearchParams(sp.toString());
    if (v === "all") p.set("view", "all"); else p.delete("view");
    router.replace(`${pathname}${p.toString() ? `?${p}` : ""}`);
  };
  return (
    <>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center", justifyContent: "space-between", margin: "0 0 12px" }}>
        <h1 style={{ fontSize: 20, fontWeight: 700, margin: 0 }}>Remediation tracker</h1>
        <span className="vmx-seg" role="group" aria-label="Tracker view">
          <button type="button" aria-pressed={view === "estates"} onClick={() => setView("estates")}>Estate vulnerabilities</button>
          <button type="button" aria-pressed={view === "all"} onClick={() => setView("all")}>All items and script links</button>
        </span>
      </div>
      {view === "estates" ? <EstateTracker /> : <Card><ScriptTracker embedded /></Card>}
    </>
  );
}
