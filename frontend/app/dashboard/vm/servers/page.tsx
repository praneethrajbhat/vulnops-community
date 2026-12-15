"use client";
import AssetCorrections from "@/components/vm/AssetCorrections";
import { ExclusionRow, InventorySourceRow, RuleRow, errMsg } from "@/lib/vmTypes";
import { useEffect, useState } from "react";
import { qs, vmDelete, vmPost, vmDownload } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import { useVm } from "@/components/vm/VmContext";
import { Card, ConfirmButton, ErrorBox, btn, input, table, th, td, TableWrap, EstateChip, fmtDate, DownloadButton } from "@/components/vm/ui";

function Importer({ onDone }: { onDone: () => void }) {
  const { me } = useVm();
  const [estate, setEstate] = useState("");
  const [kind, setKind] = useState("master");
  const [file, setFile] = useState<File | null>(null);
  const [check, setCheck] = useState<Record<string, number | string[]> | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const send = async (dry: boolean) => {
    if (!file) return;
    setErr(null);
    const fd = new FormData();
    fd.append("kind", kind); fd.append("file", file); if (estate) fd.append("estate_id", estate); fd.append("dry_run", String(dry));
    try { const r = await vmPost<{ counts: Record<string, number | string[]> }>("/inventory/import", fd); if (dry) setCheck(r.counts); else { setCheck(null); setFile(null); onDone(); } } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <Card title="Import or replace an inventory">
      <ErrorBox error={err} />
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
        <select aria-label="Inventory type" value={kind} onChange={e => { setKind(e.target.value); setCheck(null); }} style={input}>
          <option value="master">Master Server List (xlsx)</option><option value="azure">Azure VM inventory (csv)</option>
        </select>
        <select aria-label="Inventory estate" value={estate} onChange={e => { setEstate(e.target.value); setCheck(null); }} style={input}>
          <option value="">Organisation-wide inventory</option>
          {me.estates.map(e => <option key={e.id} value={e.id}>{e.name}</option>)}
        </select>
        <input type="file" aria-label="Inventory file" accept=".xlsx,.csv" onChange={e => { setFile(e.target.files?.[0] || null); setCheck(null); }} />
        <button style={btn()} disabled={!file} onClick={() => send(true)}>Check</button>
        <button style={btn("primary")} disabled={!file || !check} onClick={() => send(false)}>Save</button>
      </div>
      {check && <div style={{ fontSize: 13, marginTop: 8 }}>Found: {Object.entries(check).map(([k, v]) => `${k} ${Array.isArray(v) ? v.join(", ") : v}`).join("; ")}</div>}
    </Card>
  );
}

export default function ServersPage() {
  const { me, params, estateColor } = useVm();
  const sources = useVmData<InventorySourceRow[]>("/inventory/sources");
  const ex = useVmData<ExclusionRow[]>(`/exclusions${qs({ estates: params.estates })}`);
  const rules = useVmData<RuleRow[]>(`/rules${qs({ estates: params.estates })}`);
  const writable = me.estates.filter(e => e.writable);
  const [form, setForm] = useState({ estate_id: writable[0]?.id || "", kind: "decommissioned", device: "", plugin_ids: "", effective_on: new Date().toISOString().slice(0, 10), reason: "" });
  // Opened from the guide's "Marked fixed by hand": start the form on that kind.
  useEffect(() => {
    const pick = () => {
      if (window.location.hash === "#marked-fixed") setForm(f => ({ ...f, kind: "manual_fix" }));
      // Server Lookup's "Keep out of <estate>" link (reference §1 data-texq) pre-fills the form.
      const sp = new URLSearchParams(window.location.search);
      const dev = sp.get("keep"), est = writable.find(e => e.code === sp.get("estate"));
      if (dev) setForm(f => ({ ...f, kind: "keep_out", device: dev, estate_id: est?.id || f.estate_id }));
    };
    const t = [setTimeout(pick, 0), setTimeout(pick, 400)];
    window.addEventListener("hashchange", pick);
    return () => { t.forEach(clearTimeout); window.removeEventListener("hashchange", pick); };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const [rule, setRule] = useState({ estate_id: writable[0]?.id || "", rule_type: "accepted_risk", plugin_pattern: "", host_pattern: "", note: "" });
  const [err, setErr] = useState<string | null>(null);
  const addEx = async () => {
    setErr(null);
    try { await vmPost("/exclusions", { ...form, plugin_ids: form.plugin_ids.split(",").map(s => s.trim()).filter(Boolean) }); setForm({ ...form, device: "", plugin_ids: "", reason: "" }); ex.reload(); } catch (e) { setErr(errMsg(e)); }
  };
  const addRule = async () => {
    setErr(null);
    try { await vmPost("/rules", rule); setRule({ ...rule, plugin_pattern: "", host_pattern: "", note: "" }); rules.reload(); } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Servers and decommissioned devices</h1>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}><DownloadButton label="Download decommissioned and exclusions (Excel)" run={() => vmDownload(`/exports/exclusions${qs({ estates: params.estates })}`)} /></div>
      <ErrorBox error={err || sources.error || ex.error} />
      {me.is_admin && <Importer onDone={sources.reload} />}
      <Card title="Current inventories" pad={false}>
        <TableWrap><table style={table}><thead><tr>{["Type", "Label", "File", "Imported", "Contents", ""].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
          {(sources.data || []).map(s => <tr key={s.id}><td style={td}>{s.kind}</td><td style={td}>{s.label}</td><td style={td}>{s.file_name}</td><td style={td}>{fmtDate(s.imported_at)}</td><td style={td}>{Object.entries(s.counts || {}).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.length + " sheets" : v}`).join(", ")}</td>
            <td style={td}>{me.is_admin && <ConfirmButton label="Delete" confirmLabel="Click again to remove this list" onConfirm={async () => { try { await vmDelete(`/inventory/sources/${s.id}`); sources.reload(); } catch (e) { setErr(errMsg(e)); } }} />}</td></tr>)}
        </tbody></table></TableWrap>
      </Card>
      <Card id="decommissioned" title="Decommissioned, marked fixed by hand, kept out of an estate" pad={false}>
        <span id="marked-fixed" aria-hidden="true" />
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", padding: 12, alignItems: "center" }}>
          <select aria-label="Estate" value={form.estate_id} onChange={e => setForm({ ...form, estate_id: e.target.value })} style={input}>{writable.map(e => <option key={e.id} value={e.id}>{e.code}</option>)}</select>
          <select aria-label="Kind" value={form.kind} onChange={e => setForm({ ...form, kind: e.target.value })} style={input}><option value="decommissioned">Decommissioned</option><option value="manual_fix">Marked fixed by hand</option><option value="keep_out">Kept out of this estate</option></select>
          <input aria-label="Device" placeholder="Device name, FQDN or IP" value={form.device} onChange={e => setForm({ ...form, device: e.target.value })} style={input} />
          {form.kind === "manual_fix" && <input aria-label="Plugin IDs" placeholder="Plugin IDs, comma separated" value={form.plugin_ids} onChange={e => setForm({ ...form, plugin_ids: e.target.value })} style={input} />}
          <input type="date" aria-label="Date" value={form.effective_on} onChange={e => setForm({ ...form, effective_on: e.target.value })} style={input} />
          <input aria-label="Reason" placeholder="Reason" value={form.reason} onChange={e => setForm({ ...form, reason: e.target.value })} style={input} />
          <button style={btn("primary")} disabled={!form.device || !form.estate_id} onClick={addEx}>Add</button>
        </div>
        <TableWrap><table style={table}><thead><tr>{["Estate", "Kind", "Device", "Plugins", "From", "Until", "Reason", "Findings cleared", ""].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
          {(ex.data || []).map(x => <tr key={x.id}><td style={td}><EstateChip code={x.estate_code} color={estateColor(x.estate_code)} /></td><td style={td}>{x.kind.replace("_", " ")}</td><td style={td}>{x.match_text || x.device_key}</td>
            <td style={td}>{(x.plugin_ids || []).join(", ") || "-"}</td><td style={td}>{fmtDate(x.effective_on)}</td><td style={td}>{x.until_week ? `next upload after ${fmtDate(x.until_week)}` : "-"}</td>
            <td style={td}>{x.reason || "-"}</td><td style={td}>{x.findings_cleared}</td><td style={td}><ConfirmButton label="Remove" onConfirm={async () => { await vmDelete(`/exclusions/${x.id}`); ex.reload(); }} /></td></tr>)}
        </tbody></table></TableWrap>
      </Card>
      <AssetCorrections />
      <Card title="Estate rules (accepted risks and scheduled exclusions)" pad={false}>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", padding: 12 }}>
          <select aria-label="Rule estate" value={rule.estate_id} onChange={e => setRule({ ...rule, estate_id: e.target.value })} style={input}>{writable.map(e => <option key={e.id} value={e.id}>{e.code}</option>)}</select>
          <select aria-label="Rule type" value={rule.rule_type} onChange={e => setRule({ ...rule, rule_type: e.target.value })} style={input}><option value="accepted_risk">Accepted risk</option><option value="scheduled_exclusion">Scheduled exclusion</option></select>
          <input aria-label="Plugin name pattern" placeholder="Plugin name contains / pattern" value={rule.plugin_pattern} onChange={e => setRule({ ...rule, plugin_pattern: e.target.value })} style={input} />
          <input aria-label="Host pattern" placeholder="Host pattern (e.g. lab-*)" value={rule.host_pattern} onChange={e => setRule({ ...rule, host_pattern: e.target.value })} style={input} />
          <input aria-label="Note" placeholder="Note" value={rule.note} onChange={e => setRule({ ...rule, note: e.target.value })} style={input} />
          <button style={btn("primary")} onClick={addRule}>Add rule</button>
        </div>
        <TableWrap><table style={table}><thead><tr>{["Estate", "Type", "Plugin pattern", "Host pattern", "Note", ""].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
          {(rules.data || []).map(r => <tr key={r.id}><td style={td}>{r.estate_code}</td><td style={td}>{r.rule_type.replace("_", " ")}</td><td style={td}>{r.plugin_pattern || "-"}</td><td style={td}>{r.host_pattern || "-"}</td><td style={td}>{r.note || "-"}</td>
            <td style={td}><ConfirmButton label="Remove" onConfirm={async () => { await vmDelete(`/rules/${r.id}`); rules.reload(); }} /></td></tr>)}
        </tbody></table></TableWrap>
      </Card>
    </>
  );
}
