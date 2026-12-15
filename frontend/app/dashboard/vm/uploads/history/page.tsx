"use client";
import { Upload, errMsg } from "@/lib/vmTypes";
import { useState } from "react";
import { qs, vmGet, vmPost, vmDownload } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import { useVm } from "@/components/vm/VmContext";
import { Card, ConfirmButton, ErrorBox, Loading, btn, input, table, th, td, TableWrap, EstateChip, fmtDate, DownloadButton } from "@/components/vm/ui";

export default function HistoryPage() {
  const { me, params, estateColor } = useVm();
  const [kind, setKind] = useState("weekly");
  const { data, error, loading, reload } = useVmData<Upload[]>(`/uploads${qs({ estates: params.estates, kind })}`);
  const [ticked, setTicked] = useState<Set<string>>(new Set());
  const [report, setReport] = useState<{ estate_code: string; week_ending: string; file_name: string }[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const toggle = (id: string) => { const n = new Set(ticked); if (n.has(id)) n.delete(id); else n.add(id); setTicked(n); };
  const tickRetention = async () => {
    try { const r = await vmGet<{ ids: string[] }>(`/uploads/retention-candidates${qs({ estates: params.estates, kind })}`); setTicked(new Set(r.ids)); } catch (e) { setErr(errMsg(e)); }
  };
  // Two steps: preview (what goes, what is blocked, which fix events are preserved), then delete with its token.
  type Preview = { uploads: { id: string; estate_code: string; week_ending: string; file_name: string }[]; blocked: string[];
    impact: Record<string, { uploads: number; fix_events: number; fix_events_to_pin: number; explicit_unchanged: number }>;
    kept: string[]; confirm_token?: string };
  const [preview, setPreview] = useState<{ ids: string[]; p: Preview } | null>(null);
  const [pinned, setPinned] = useState<number | null>(null);
  const del = async (ids: string[]) => {
    setErr(null); setReport(null);
    try { setPreview({ ids, p: await vmPost<Preview>("/uploads/retention/preview", { ids }) }); } catch (e) { setErr(errMsg(e)); }
  };
  const confirmDelete = async () => {
    if (!preview?.p.confirm_token) return;
    try {
      const r = await vmPost<{ deleted: { estate_code: string; week_ending: string; file_name: string }[]; fix_events_preserved: number }>("/uploads/delete", { ids: preview.ids, confirm_token: preview.p.confirm_token });
      setReport(r.deleted); setPinned(r.fix_events_preserved); setTicked(new Set()); setPreview(null); reload();
    } catch (e) { setErr(errMsg(e)); setPreview(null); }
  };
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Upload history</h1>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}><DownloadButton label="Download history (CSV)" run={() => vmDownload(`/exports/history.csv${qs({ estates: params.estates, host_type: params.host_type })}`)} /></div>
      <ErrorBox error={error || err} />
      <Card pad={false} actions={<>
        <select aria-label="Kind" value={kind} onChange={e => { setKind(e.target.value); setTicked(new Set()); }} style={input}><option value="weekly">Weekly scans</option><option value="scan_health">Scan health</option></select>
        <button style={btn()} onClick={tickRetention}>Tick all but each week&apos;s latest</button>
        {me.is_admin && <button style={btn()} disabled={!ticked.size} onClick={() => del(Array.from(ticked))}>Preview deleting {ticked.size} ticked</button>}
      </>} title="Saved uploads">
        {loading && !data && <Loading />}
        {data && <TableWrap><table style={table}><thead><tr>
          {["", "Estate", "File name", "Week ending", "Uploaded", "Total open", "High priority", "Fixed since previous", "New", "Accepted", ""].map((h, i) => <th key={i} style={th}>{h}</th>)}
        </tr></thead><tbody>
          {data.map(u => <tr key={u.id}>
            <td style={td}><input type="checkbox" aria-label="Tick" checked={ticked.has(u.id)} onChange={() => toggle(u.id)} /></td>
            <td style={td}><EstateChip code={u.estate_code} color={estateColor(u.estate_code)} /></td>
            <td style={td}>{u.file_name}</td><td style={td}>{fmtDate(u.week_ending)}</td><td style={td}>{fmtDate(u.uploaded_at)}</td>
            <td style={td}>{u.metrics?.open ?? u.counts?.open ?? "-"}</td><td style={td}>{u.metrics?.high_priority ?? "-"}</td>
            <td style={td}>{u.metrics?.fixed ?? "-"}</td>
            <td style={td}>{u.metrics?.new ?? "-"}</td><td style={td}>{u.metrics?.accepted ?? "-"}</td>
            <td style={td}>{me.is_admin && <button style={btn()} onClick={() => del([u.id])}>Delete...</button>}</td>
          </tr>)}
        </tbody></table></TableWrap>}
      </Card>
      {preview && <Card title="Review before deleting" actions={<button style={btn()} onClick={() => setPreview(null)}>Cancel</button>}>
        <div style={{ fontSize: 13, display: "grid", gap: 6 }}>
          <div>{preview.p.uploads.length} upload(s): {preview.p.uploads.map(u => `${u.estate_code} ${fmtDate(u.week_ending)}`).join(", ")}</div>
          {preview.p.blocked.map((b, i) => <div key={i} role="alert" style={{ color: "var(--danger)" }}>{b}</div>)}
          {Object.entries(preview.p.impact).map(([code, i]) => <div key={code}>{code}: {i.fix_events_to_pin} fix event(s) would change date or disappear and will be preserved exactly; {i.explicit_unchanged} Tenable FIXED dates are unaffected.</div>)}
          <div style={{ color: "var(--color-text-quaternary)" }}>Kept regardless: {preview.p.kept.join(", ")}. The deleted uploads&apos; own weekly figures go with them.</div>
          {preview.p.confirm_token && <div><ConfirmButton label="Delete these uploads" confirmLabel="Click again to delete permanently" onConfirm={confirmDelete} /></div>}
        </div>
      </Card>}
      {report && pinned !== null && <div style={{ fontSize: 12, marginBottom: 6 }}>{pinned} fix event(s) preserved.</div>}
      {report && <Card title="Deleted">{report.length ? report.map((d, i) => <div key={i} style={{ fontSize: 13 }}>{d.estate_code} {fmtDate(d.week_ending)} ({d.file_name})</div>) : <div style={{ fontSize: 13 }}>Nothing deleted.</div>}</Card>}
    </>
  );
}
