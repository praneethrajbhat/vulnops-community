"use client";
import { RiskLinkRow, RisksResponse, errMsg } from "@/lib/vmTypes";
import { useState } from "react";
import { vmDelete, vmPatch, vmPost, vmPut, vmDownload } from "@/lib/vmApi";
import { useVm } from "@/components/vm/VmContext";
import { useVmData } from "@/lib/useVmData";
import { Card, ConfirmButton, ErrorBox, Loading, btn, input, table, th, td, TableWrap, fmtDate, DownloadButton } from "@/components/vm/ui";

// One plugin link (reference §12 data-rropen/rrsave/rkunlink): edit reason, approver,
// review date, reference and devices ([] = every device), or unlink it (two-click).
function LinkRow({ l, estateId, onDone, onErr }: { l: RiskLinkRow; estateId?: string; onDone: () => void; onErr: (e: string) => void }) {
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ reason: l.reason || "", approved_by: l.approved_by || "", review_by: l.review_by || "", ref: l.ref || "", hosts: l.hosts.join(", ") });
  const save = async () => {
    try { await vmPatch(`/risk-links/${l.id}`, { reason: f.reason || null, approved_by: f.approved_by || null, review_by: f.review_by || null, ref: f.ref || null, hosts: f.hosts.split(",").map(x => x.trim()).filter(Boolean) }); setOpen(false); onDone(); }
    catch (e) { onErr(errMsg(e)); }
  };
  return (
    <div style={{ fontSize: 12, padding: "4px 0", borderBottom: "1px solid var(--color-border-tertiary)" }}>
      {l.estate_code} {l.host_type === "S" ? "servers" : "desktops"} <b>{l.plugin_id}</b> {l.hosts.length ? `(${l.hosts.join(", ")})` : "(every device)"}{l.review_by ? ` - review by ${l.review_by}` : ""}
      {" "}{estateId && <button type="button" style={btn("ghost")} onClick={() => setOpen(!open)}>{open ? "Close" : "Edit"}</button>}
      {estateId && <ConfirmButton label="Unlink" confirmLabel="Click again to unlink" onConfirm={async () => { try { await vmPost("/fixflow", { action: "remove_rr", estate_ids: [estateId], host_type: l.host_type, plugin_id: l.plugin_id }); onDone(); } catch (e) { onErr(errMsg(e)); } }} />}
      {open && <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 4 }}>
        <input aria-label="Reason" placeholder="Reason" value={f.reason} onChange={e => setF({ ...f, reason: e.target.value })} style={input} />
        <input aria-label="Approved by" placeholder="Approved by" value={f.approved_by} onChange={e => setF({ ...f, approved_by: e.target.value })} style={input} />
        <input aria-label="Review by" type="date" value={f.review_by} onChange={e => setF({ ...f, review_by: e.target.value })} style={input} />
        <input aria-label="Reference" placeholder="Ref" value={f.ref} onChange={e => setF({ ...f, ref: e.target.value })} style={input} />
        <input aria-label="Devices" placeholder="Devices (blank = every device)" value={f.hosts} onChange={e => setF({ ...f, hosts: e.target.value })} style={{ ...input, minWidth: 240 }} />
        <button type="button" style={btn("primary")} onClick={save}>Save link</button>
      </div>}
    </div>
  );
}

const PICKS: Record<string, string[]> = {
  impact: ["Negligible", "Minor", "Moderate", "Major", "Severe"],
  likelihood: ["Very Unlikely", "Unlikely", "Possible", "Likely", "Very Likely"],
  score: ["Low", "Low-Medium", "Medium", "Medium-High", "High"],
  risk_type: ["Vulnerability Management", "Configuration / Hardening", "End-of-Life / Unsupported", "Patch Management", "Third Party / Supplier"],
  response: ["Sent to Client for Review", "Risk Accepted by Client (Retain)", "Risk Accepted - Time-Bound Exception (Retain)", "Treat (Remediate)", "Transfer", "Avoid"],
  status: ["Awaiting Client", "Accepted - Monitoring", "In Remediation", "Closed"],
  service: ["SOC", "Infra"],
};

function UnlinkedPlugin({ link, risks, onDone, onErr, estateId }: { link: RiskLinkRow; risks: RisksResponse["risks"];
  onDone: () => void; onErr: (error: string) => void; estateId?: string }) {
  const [risk, setRisk] = useState("");
  const [pending, setPending] = useState(false);
  return <div>
    <LinkRow l={link} estateId={estateId} onDone={onDone} onErr={onErr} />
    {estateId && <form onSubmit={async event => {
      event.preventDefault();
      setPending(true);
      try { await vmPut(`/risk-links/${encodeURIComponent(link.id)}/risk`, { risk_id: risk }); onDone(); }
      catch (error) { onErr(errMsg(error)); }
      finally { setPending(false); }
    }}>
      <label>Link to a risk <select aria-label="Link to a risk" value={risk} onChange={event => setRisk(event.target.value)} style={input} required>
        <option value="">Select Risk ID</option>{risks.map(r => <option value={r.id} key={r.id}>{r.risk_code}</option>)}
      </select></label> <button type="submit" style={btn()} disabled={pending || !risk}>Link</button>
    </form>}
  </div>;
}

const SHOWN = ["risk_id", "risk_type", "owner", "asset", "description", "impact", "likelihood", "response", "status", "last_reviewed", "review_period"];

export default function RisksPage() {
  const { data, error, loading, reload } = useVmData<RisksResponse>("/risks");
  const { me } = useVm();
  const writable = me.estates.filter(e => e.writable);
  const [find, setFind] = useState("");
  const [lk, setLk] = useState({ estate_id: "", host_type: "S", plugin_id: "", devices: "", reason: "" });
  const linkPlugin = async (riskId: string) => {
    setErr(null);
    const est = lk.estate_id || writable[0]?.id;
    const devs = lk.devices.split(",").map(x => x.trim()).filter(Boolean);
    try {
      for (const device of devs.length ? devs : [undefined]) await vmPost("/fixflow", { action: "accept_rr", estate_ids: [est], host_type: lk.host_type, plugin_id: lk.plugin_id.trim(), device, risk_id: riskId, reason: lk.reason || undefined });
      setLk({ ...lk, plugin_id: "", devices: "" }); setMsg(`Linked plugin ${lk.plugin_id}.`); reload();
    } catch (e) { setErr(errMsg(e)); }
  };
  const ff = find.trim().toLowerCase();
  const shown = (data?.risks || []).filter(r => !ff || `${Object.values(r.fields).join(" ")} ${r.links.map(l => l.plugin_id).join(" ")}`.toLowerCase().includes(ff));
  const [paste, setPaste] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [edit, setEdit] = useState<{ id?: string; fields: Record<string, string> } | null>(null);
  const editing = edit?.id ? data?.risks.find(r => r.id === edit.id) : undefined;
  const label = (k: string) => data?.columns.find((c) => c[0] === k)?.[1] || k;
  const doPaste = async () => {
    setErr(null);
    try { const r = await vmPost<{ added: number; updated: number }>("/risks/paste", { text: paste }); setMsg(`${r.added} added, ${r.updated} updated.`); setPaste(""); reload(); } catch (e) { setErr(errMsg(e)); }
  };
  const save = async () => {
    setErr(null);
    if (!edit) return;
    try {
      if (edit.id) await vmPatch(`/risks/${edit.id}`, { fields: edit.fields });
      else await vmPost("/risks", { fields: edit.fields });
      setEdit(null); reload();
    } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Risk register</h1>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}><DownloadButton label="Download register (Excel)" run={() => vmDownload("/exports/risks")} /></div>
      <ErrorBox error={error || err} />
      {msg && <div style={{ fontSize: 13, marginBottom: 8 }}>{msg}</div>}
      {loading && !data && <Loading />}
      {data && <Card title={`${shown.length} of ${data.risks.length} risks`} pad={false} actions={<>
        <input aria-label="Find a risk" placeholder="Find" value={find} onChange={e => setFind(e.target.value)} style={input} />
        <button style={btn("primary")} onClick={() => setEdit({ fields: {} })}>New risk</button></>}>
        <TableWrap><table style={table}><thead><tr>{[...SHOWN.map(label), "Days since review", "Needs review", "Linked plugins"].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
          {shown.map((r) => <tr key={r.id} onClick={() => setEdit({ id: r.id, fields: { ...r.fields } })} style={{ cursor: "pointer" }}>
            {SHOWN.map(k => <td key={k} style={td}>{r.fields[k] || "-"}</td>)}
            <td style={td}>{r.calculated.days_since_review ?? "-"}</td>
            <td style={{ ...td, color: r.calculated.needs_review ? "var(--danger)" : undefined }}>{r.calculated.needs_review == null ? "-" : r.calculated.needs_review ? "Yes" : "No"}</td>
            <td style={td}>{r.links.map((l) => <div key={l.id} style={{ fontSize: 12 }}>{l.estate_code} {l.host_type === "S" ? "servers" : "desktops"} {l.plugin_id}{l.hosts.length ? ` (${l.hosts.join(", ")})` : " (every device)"}</div>)}
              {r.links.length > 0 && !r.is_acceptance && <div style={{ fontSize: 11, color: "var(--sev-high-text)" }}>Its Response is not an acceptance yet, so it still counts as open.</div>}</td>
          </tr>)}
        </tbody></table></TableWrap>
      </Card>}
      {!!data?.unlinked.length && <Card title="Unlinked plugins">
        {data.unlinked.map(link => <UnlinkedPlugin key={link.id} link={link} risks={data.risks}
          estateId={writable.find(estate => estate.code === link.estate_code)?.id} onDone={reload} onErr={setErr} />)}
      </Card>}
      {edit && data && <Card title={edit.id ? `Edit ${edit.fields.risk_id}` : "New risk"} actions={<>{edit.id && <ConfirmButton label="Delete" confirmLabel="Click again to delete this risk and its links" onConfirm={async () => { try { await vmDelete(`/risks/${edit.id}`); setEdit(null); setMsg("Risk deleted."); reload(); } catch (e) { setErr(errMsg(e)); } }} />}
          <button style={btn()} onClick={() => setEdit(null)}>Close</button><button style={btn("primary")} onClick={save}>Save</button></>}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10 }}>
          {data.columns.filter((c) => !["days_since_review", "needs_review"].includes(c[0])).map((c) => (
            <label key={c[0]} style={{ display: "grid", gap: 2, fontSize: 12 }}>{c[1]}
              {PICKS[c[0]] ? <select aria-label={c[1]} value={edit.fields[c[0]] || ""} onChange={e => setEdit({ ...edit, fields: { ...edit.fields, [c[0]]: e.target.value } })} style={input}>
                <option value="">Select {c[1]}</option>
                {edit.fields[c[0]] && !PICKS[c[0]].includes(edit.fields[c[0]]) && <option>{edit.fields[c[0]]}</option>}
                {PICKS[c[0]].map(value => <option key={value}>{value}</option>)}
              </select> : <input value={edit.fields[c[0]] || ""} disabled={!!edit.id && c[0] === "risk_id"}
                onChange={e => setEdit({ ...edit, fields: { ...edit.fields, [c[0]]: e.target.value } })} style={input} />}
            </label>))}
        </div>
        {editing && <div style={{ marginTop: 14 }}>
          <b style={{ fontSize: 13 }}>Linked Tenable plugins</b>
          {!editing.links.length && <div style={{ fontSize: 12, color: "var(--color-text-quaternary)" }}>None yet.</div>}
          {editing.links.map(l => <LinkRow key={l.id + (l.hosts || []).join()} l={l} estateId={writable.find(e => e.code === l.estate_code)?.id} onDone={reload} onErr={setErr} />)}
          {writable.length > 0 && <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 8, alignItems: "center" }}>
            <select aria-label="Link estate" value={lk.estate_id || writable[0].id} onChange={e => setLk({ ...lk, estate_id: e.target.value })} style={input}>{writable.map(e => <option key={e.id} value={e.id}>{e.code}</option>)}</select>
            <select aria-label="Link host type" value={lk.host_type} onChange={e => setLk({ ...lk, host_type: e.target.value })} style={input}><option value="S">Servers</option><option value="D">Desktops</option></select>
            <input aria-label="Plugin ID" placeholder="Plugin ID" value={lk.plugin_id} onChange={e => setLk({ ...lk, plugin_id: e.target.value })} style={{ ...input, width: 110 }} />
            <input aria-label="Only these devices" placeholder="Only these devices (blank = every device)" value={lk.devices} onChange={e => setLk({ ...lk, devices: e.target.value })} style={{ ...input, minWidth: 240 }} />
            <input aria-label="Link reason" placeholder="Reason" value={lk.reason} onChange={e => setLk({ ...lk, reason: e.target.value })} style={input} />
            <button type="button" style={btn()} disabled={!/^\d{1,10}$/.test(lk.plugin_id.trim())} onClick={() => linkPlugin(editing.id)}>Link plugin</button>
          </div>}
        </div>}
      </Card>}
      <Card title="Paste rows from the spreadsheet">
        <p style={{ fontSize: 12, color: "var(--color-text-quaternary)", marginTop: 0 }}>Copy rows (with or without the header) from the client&apos;s register and paste them here. Rows are added or updated by Risk ID.</p>
        <textarea aria-label="Pasted rows" value={paste} onChange={e => setPaste(e.target.value)} rows={5} style={{ ...input, width: "100%", fontFamily: "var(--font-mono, monospace)" }} />
        <button style={{ ...btn("primary"), marginTop: 8 }} disabled={!paste.trim()} onClick={doPaste}>Import rows</button>
      </Card>
      <p style={{ fontSize: 12, color: "var(--color-text-quaternary)" }}>Last loaded {fmtDate(new Date().toISOString())}. Accept plugins from the fix-flow chips in Search or the age matrix.</p>
    </>
  );
}
