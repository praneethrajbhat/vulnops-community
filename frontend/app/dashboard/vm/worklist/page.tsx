"use client";

import { useRef, useState } from "react";
import { useVm } from "@/components/vm/VmContext";
import { Card, DownloadButton, ErrorBox, Loading, SeverityBadge, TableWrap, btn, input, table, td, th } from "@/components/vm/ui";
import { useVmData } from "@/lib/useVmData";
import { qs, vmDownload, vmPatch, vmPut } from "@/lib/vmApi";
import { errMsg, type Severity } from "@/lib/vmTypes";

const STATUSES = ["To do", "In progress", "Waiting", "Done"];
const REASONS = ["Cannot be fixed", "Low business impact", "Other"];
type WorkFinding = { id: string; plugin_id: string; plugin_name: string; severity: Severity; age: number | null;
  high_priority: boolean; exploitable: boolean; trim: string | null };
type WorkServer = { id: string; name: string; estate: string; ip: string | null; status: string;
  note: string; trim: string | null; writable: boolean; findings: WorkFinding[]; finding_count: number };

function ServerRow({ server }: { server: WorkServer }) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [trim, setTrim] = useState<{ finding?: WorkFinding } | null>(null);
  const [reason, setReason] = useState("");
  const path = `/worklist/servers/${encodeURIComponent(server.id)}`;
  async function save(change: () => Promise<unknown>) {
    setBusy(true); setError(null);
    try { await change(); setTrim(null); setReason(""); }
    catch (e) { setError(errMsg(e)); }
    finally { setBusy(false); }
  }
  function changeTrim(finding?: WorkFinding, why?: string) {
    return save(() => vmPut(`${path}/trim`, { finding_id: finding?.id, reason: why, restore: !why }));
  }
  return <details className="vmx-worklist-server">
    <summary>{server.estate} · {server.name} · {server.finding_count} finding(s) · {server.status}{server.trim && " · Trimmed"}</summary>
    <ErrorBox error={error} />
    {server.ip && <p>{server.ip}</p>}
    {server.trim && <p>Whole-server trim reason: {server.trim}</p>}
    <form key={server.note} onSubmit={e => {
      e.preventDefault();
      const note = String(new FormData(e.currentTarget).get("note") ?? "");
      void save(() => vmPatch(path, { note }));
    }}>
      <label>Status <select aria-label={`Status for ${server.name}`} style={input} value={server.status}
        disabled={!server.writable || busy} onChange={e => { const status = e.target.value; void save(() => vmPatch(path, { status })); }}>
        {STATUSES.map(status => <option key={status}>{status}</option>)}
      </select></label>
      <label> Note <input name="note" aria-label={`Note for ${server.name}`} style={input} defaultValue={server.note} maxLength={2000} readOnly={!server.writable} /></label>
      {server.writable && <button type="submit" style={btn()} disabled={busy}>Save note</button>}
      {server.writable && (server.trim
        ? <button type="button" style={btn()} disabled={busy} onClick={() => changeTrim()}>Restore server</button>
        : <button type="button" style={btn()} disabled={busy} onClick={() => { setTrim({}); setReason(""); }}>Trim server</button>)}
    </form>
    {trim && <form onSubmit={e => { e.preventDefault(); void changeTrim(trim.finding, reason); }}>
      <label>{trim.finding ? `Trim ${trim.finding.plugin_name}` : `Trim ${server.name}`}
        <select aria-label="Trim reason" style={input} required value={reason} onChange={e => setReason(e.target.value)}>
          <option value="">Select a reason</option>{REASONS.map(value => <option key={value}>{value}</option>)}
        </select>
      </label>
      <button type="submit" style={btn()} disabled={busy || !reason}>Confirm trim</button>
      <button type="button" style={btn()} onClick={() => setTrim(null)}>Cancel</button>
    </form>}
    <TableWrap><table style={table}>
      <thead><tr>{["Vulnerability", "Severity", "Age", "High priority", "Exploitable", "Worklist"].map(h => <th style={th} key={h}>{h}</th>)}</tr></thead>
      <tbody>{server.findings.map(f => <tr key={f.id}>
        <td style={td}>{f.plugin_name || f.plugin_id} ({f.plugin_id})</td>
        <td style={td}><SeverityBadge severity={f.severity} /></td><td style={td}>{f.age ?? "—"}</td>
        <td style={td}>{f.high_priority ? "Yes" : "—"}</td><td style={td}>{f.exploitable ? "Yes" : "—"}</td>
        <td style={td}>{f.trim && <span>{f.trim} </span>}{server.writable && (f.trim
          ? <button type="button" style={btn()} disabled={busy} onClick={() => changeTrim(f)}>Restore finding</button>
          : <button type="button" style={btn()} disabled={busy} onClick={() => { setTrim({ finding: f }); setReason(""); }}>Trim finding</button>)}</td>
      </tr>)}</tbody>
    </table></TableWrap>
    {server.findings.length < server.finding_count && <p>Showing the first 250 findings. Narrow the filters to see more.</p>}
  </details>;
}

export default function WorklistPage() {
  const { params } = useVm();
  const [query, setQuery] = useState(""); const [draft, setDraft] = useState("");
  const [severity, setSeverity] = useState(""); const [age, setAge] = useState("");
  const [status, setStatus] = useState(""); const [sort, setSort] = useState("findings");
  const [past, setPast] = useState(false); const [exploitable, setExploitable] = useState(false);
  const [trimmed, setTrimmed] = useState(false);
  const list = useRef<HTMLDivElement>(null);
  const request = { ...params, q: query, severity, age, status, sort, high_priority: past, exploitable, show_trimmed: trimmed };
  const signature = qs(request);
  const [paging, setPaging] = useState({ key: "", page: 1 });
  const page = paging.key === signature ? paging.page : 1;
  const { data, error } = useVmData<{ servers: WorkServer[]; total: number }>(`/worklist${qs({ ...request, page })}`);
  return <>
    <h1>Server worklist</h1>
    <Card>
      <form onSubmit={e => { e.preventDefault(); setQuery(draft); }} className="vmx-worklist-filters">
        <input aria-label="Search worklist" placeholder="Server, IP or vulnerability" value={draft} maxLength={200} onChange={e => setDraft(e.target.value)} style={input} />
        <button style={btn("primary")}>Search</button>
        <select aria-label="Severity" style={input} value={severity} onChange={e => setSeverity(e.target.value)}>
          <option value="">All severities</option>{["Critical", "High", "Medium", "Low", "Info"].map(value => <option key={value}>{value}</option>)}
        </select>
        <select aria-label="Age" style={input} value={age} onChange={e => setAge(e.target.value)}>
          <option value="">Any age</option>{[15, 31, 61, 90].map(value => <option key={value} value={value}>{value}+ days</option>)}
        </select>
        <select aria-label="Status" style={input} value={status} onChange={e => setStatus(e.target.value)}>
          <option value="">All statuses</option>{STATUSES.map(value => <option key={value}>{value}</option>)}
        </select>
        <select aria-label="Sort" style={input} value={sort} onChange={e => setSort(e.target.value)}>
          <option value="findings">Most vulnerabilities</option><option value="high_priority">Most high priority</option>
          <option value="oldest">Oldest first</option><option value="name">Server name</option>
        </select>
        <label><input type="checkbox" checked={past} onChange={e => setPast(e.target.checked)} /> High priority</label>
        <label><input type="checkbox" checked={exploitable} onChange={e => setExploitable(e.target.checked)} /> Exploitable</label>
        <label><input type="checkbox" checked={trimmed} onChange={e => setTrimmed(e.target.checked)} /> Show trimmed</label>
      </form>
      <div className="vmx-worklist-filters">
        <button type="button" style={btn()} onClick={() => list.current?.querySelectorAll("details").forEach(row => { row.open = true; })}>Expand all</button>
        <DownloadButton label="Export Excel" run={() => vmDownload(`/worklist/export${qs(request)}`)} />
      </div>
    </Card>
    <ErrorBox error={error} />
    {!data && !error && <Loading />}
    {data && <Card title={`${data.total} servers`}>
      <div ref={list}>{data.servers.map(s => <ServerRow key={s.id} server={s} />)}</div>
      {data.total > 50 && <div className="vmx-worklist-filters">
        <button type="button" style={btn()} disabled={page === 1} onClick={() => setPaging({ key: signature, page: page - 1 })}>Previous</button>
        <span>Page {page} of {Math.ceil(data.total / 50)}</span>
        <button type="button" style={btn()} disabled={page * 50 >= data.total} onClick={() => setPaging({ key: signature, page: page + 1 })}>Next</button>
      </div>}
    </Card>}
  </>;
}
