"use client";
import { Batch, BatchItem, SavedUpload, Upload, errMsg } from "@/lib/vmTypes";
import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import ImportedUploads from "@/components/legacy/ImportedUploads";
import { useVmData } from "@/lib/useVmData";
import { UploadCloud } from "lucide-react";
import { qs, vmDelete, vmGet, vmPatch, vmPost } from "@/lib/vmApi";
import { Pending, loadPending, savePending, uploadFileChunked } from "@/lib/vmUpload";
import { useVm } from "@/components/vm/VmContext";
import { Card, ConfirmButton, ErrorBox, Loading, btn, input, table, th, td, TableWrap, EstateChip, fmtDate } from "@/components/vm/ui";

const METHOD: Record<string, string> = {
  assets: "Matched by its assets", "assets-not-name": "Assets match, file name disagrees", name: "Matched by file name", none: "Not recognised: choose the estate", provider: "Mapped Tenable API connection",
};

function todayIso() { return new Date().toISOString().slice(0, 10); }

export default function UploadsPage() {
  const { me, estateColor, params, filters } = useVm();
  // Upload modes (NEXT_UI_UX 3): weekly Tenable exports, scan-health exports and
  // the finding definition imports.
  const sp = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const requestedMode = sp.get("mode");
  const mode = requestedMode === "definitions" || requestedMode === "scripts" ? "definitions"
    : requestedMode === "scan_health" ? "scan_health" : "weekly";
  const [kind, setKind] = useState<"weekly" | "scan_health">(mode === "scan_health" ? "scan_health" : "weekly");
  const setMode = (m: "weekly" | "scan_health" | "definitions") => {
    const p = new URLSearchParams(sp.toString());
    if (m === "weekly") p.delete("mode"); else p.set("mode", m);
    if (m !== "definitions") setKind(m);
    router.replace(`${pathname}${p.toString() ? `?${p}` : ""}`);
  };
  const latest = useVmData<{ latest: { estate_id: string; estate_code: string; week_ending: string }[] }>(`/nav-counts${qs({ estates: params.estates })}`).data?.latest;
  const [week, setWeek] = useState(todayIso());
  const [files, setFiles] = useState<File[]>([]);
  const [batch, setBatch] = useState<Batch | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState<SavedUpload[] | null>(null);
  const [recent, setRecent] = useState<Upload[]>([]);
  const fileRef = useRef<HTMLInputElement>(null);

  const loadRecent = useCallback(() => vmGet<Upload[]>(`/uploads?kind=${kind}`).then(r => setRecent(r.slice(0, 15))).catch(() => {}), [kind]);
  useEffect(() => { const t = setTimeout(loadRecent, 0); return () => clearTimeout(t); }, [loadRecent]);

  const remoteBatch = sp.get("batch");
  useEffect(() => {
    if (!remoteBatch) return;
    let active = true;
    vmGet<Batch>(`/uploads/batches/${encodeURIComponent(remoteBatch)}`).then(value => {
      if (active && value.status === "preview") setBatch(value);
    }).catch(error => { if (active) setErr(errMsg(error)); });
    return () => { active = false; };
  }, [remoteBatch]);

  const pollId = batch && batch.status === "parsing" ? batch.id : null;
  useEffect(() => {
    if (!pollId) return;
    const t = setInterval(async () => {
      try { setBatch(await vmGet<Batch>(`/uploads/batches/${pollId}`)); } catch (e) { setErr(errMsg(e)); }
    }, 1500);
    return () => clearInterval(t);
  }, [pollId]);

  // Files go up in 16 MiB chunks (each one request), so a single export larger than the
  // proxy's 100 MB request limit still uploads. Interrupted uploads can be resumed.
  const [progress, setProgress] = useState("");
  const [pct, setPct] = useState<number | null>(null);
  const [pending, setPending] = useState<Pending | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  useEffect(() => {
    const p = loadPending();
    if (!p) return;
    vmGet<Batch>(`/uploads/batches/${p.batchId}`)
      .then(b => { if (b.status === "receiving") { setPending(p); setKind(p.kind as "weekly" | "scan_health"); } else savePending(null); })
      .catch(() => savePending(null));
  }, []);
  const remember = (p: Pending | null) => { savePending(p); setPending(p); };
  const start = async () => {
    setErr(null); setSaved(null); setBusy(true);
    const ctl = new AbortController(); abortRef.current = ctl;
    let p: Pending | null = pending;
    try {
      if (p) {
        const want = p.files.map(f => `${f.name}|${f.size}`).sort().join();
        if (files.map(f => `${f.name}|${f.size}`).sort().join() !== want) throw new Error(`Choose the same ${p.files.length} file(s) to resume: ${p.files.map(f => f.name).join(", ")}`);
      } else {
        const fd = new FormData();
        fd.append("week_ending", week);
        fd.append("kind", kind);
        const opened = await vmPost<Batch>("/uploads/batches/open", fd);
        p = { batchId: opened.id, week, kind, files: files.map(f => ({ name: f.name, size: f.size })) };
        remember(p);
      }
      const total = files.reduce((a, f) => a + f.size, 0);
      let before = 0;
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        const entry = p.files.find(x => x.name === f.name && x.size === f.size)!;
        if (!entry.done) {
          setProgress(`Uploading ${i + 1} of ${files.length}: ${f.name}`);
          entry.index = await uploadFileChunked(p.batchId, f, (sent) => setPct(Math.round(((before + sent) / total) * 100)), ctl.signal, entry.index);
          entry.done = true;
          remember({ ...p });
        }
        before += f.size;
        setPct(Math.round((before / total) * 100));
      }
      setProgress("Reading the files"); setPct(null);
      setBatch(await vmPost<Batch>(`/uploads/batches/${p.batchId}/parse`));
      remember(null);
    } catch (e) {
      setErr(ctl.signal.aborted ? "Upload cancelled." : `${errMsg(e)} ${p ? "The files received so far are kept: choose Resume to continue." : ""}`);
    } finally { setBusy(false); setProgress(""); setPct(null); abortRef.current = null; }
  };
  const discardPending = async () => {
    abortRef.current?.abort();
    if (pending) await vmDelete(`/uploads/batches/${pending.batchId}`).catch(() => {});
    remember(null); setFiles([]); setErr(null);
  };
  const patch = async (idx: number, body: Partial<BatchItem>) => {
    if (!batch) return;
    try { setBatch(await vmPatch<Batch>(`/uploads/batches/${batch.id}/items/${idx}`, body)); } catch (e) { setErr(errMsg(e)); }
  };
  const commit = async () => {
    if (!batch) return;
    setBusy(true); setErr(null);
    try {
      // Saving runs in the background; poll until it finishes.
      let r = await vmPost<{ status: string; saved?: SavedUpload[]; error?: string }>(`/uploads/batches/${batch.id}/commit`);
      for (let i = 0; r.status === "saving" && i < 600; i++) {
        await new Promise(res => setTimeout(res, 2000));
        const b = await vmGet<Batch>(`/uploads/batches/${batch.id}`);
        r = { status: b.status, ...(b.result || {}) };
      }
      if (r.status !== "saved") throw new Error(r.error || "Saving did not finish");
      setSaved(r.saved || []); setBatch(null); setFiles([]); loadRecent();
    } catch (e) { setErr(errMsg(e)); setBatch(await vmGet<Batch>(`/uploads/batches/${batch.id}`)); } finally { setBusy(false); }
  };
  const cancel = async () => { if (batch) await vmDelete(`/uploads/batches/${batch.id}`).catch(() => {}); setBatch(null); setFiles([]); };
  const undoAll = async () => {
    try {
      const r = await vmPost<{ undone: string[] }>("/uploads/undo-latest", { estates: params.estates, kind });
      setSaved(r.undone.length ? r.undone.map(m => ({ message: m })) : [{ message: "Nothing to undo for the selected estates." }]); loadRecent();
    } catch (e) { setErr(errMsg(e)); }
  };
  const undo = async (id: string) => {
    try { const r = await vmPost<{ message: string }>(`/uploads/${id}/undo`); setSaved([{ message: r.message }]); loadRecent(); } catch (e) { setErr(errMsg(e)); }
  };

  const items = (batch?.items || []).filter((i) => i.kind !== "summary");
  const summary = (batch?.items || []).find((i) => i.kind === "summary");
  const ready = items.filter((i) => i.status === "ready" && !i.skip).length;
  const writable = me.estates.filter(e => e.writable);
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Upload this week&apos;s scans</h1>
      <div className="vmx-uphead">
        <span className="vmx-seg" role="group" aria-label="Upload type">
          {([["weekly", "Weekly Tenable exports"], ["scan_health", "Scan health exports"], ["definitions", "Finding definitions"]] as const).map(([v, l]) =>
            <button key={v} type="button" aria-pressed={mode === v} disabled={!!batch && v !== mode} onClick={() => setMode(v)}>{l}</button>)}
        </span>
        {mode !== "definitions" && <span className="vmx-latest" aria-label="Latest saved weekly upload per estate">
          <b>Latest</b>
          {me.estates.filter(e => !params.estates || params.estates.split(",").includes(e.code)).map(e => {
            const l = latest?.find(x => x.estate_id === e.id);
            return <span key={e.id} className={`vmx-latest-chip${l ? "" : " none"}`} style={{ ["--tc" as string]: estateColor(e.code) }}>
              <i />{e.code} {l ? fmtDate(l.week_ending) : "none yet"}</span>;
          })}
        </span>}
      </div>
      <ErrorBox error={err} />
      {mode === "definitions" && <Card><ImportedUploads embedded /></Card>}
      {mode !== "definitions" && !batch && (
        <Card>
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center", marginBottom: 12 }}>
            <span style={{ fontSize: 13, color: "var(--color-text-secondary)" }}>{kind === "weekly" ? "One Tenable vulnerability CSV per estate; each file is matched to its estate." : "Scan health exports (credential-check plugins) for every estate."}</span>
            <label style={{ fontSize: 13, marginLeft: "auto" }}>Week ending <input type="date" value={week} onChange={e => setWeek(e.target.value)} style={input} /></label>
          </div>
          <div onDragOver={e => e.preventDefault()} onDrop={e => { e.preventDefault(); setFiles(Array.from(e.dataTransfer.files)); }}
            onClick={() => fileRef.current?.click()} role="button" tabIndex={0} onKeyDown={e => { if (e.key === "Enter" || e.key === " ") fileRef.current?.click(); }}
            style={{ border: "2px dashed var(--color-border-primary)", borderRadius: 12, padding: 24, textAlign: "center", cursor: "pointer", color: "var(--color-text-tertiary)" }}>
            <UploadCloud size={28} />
            <div style={{ fontSize: 13, marginTop: 6 }}>{files.length ? files.map(f => f.name).join(", ") : "Drop the Tenable CSV exports here, or click to choose"}</div>
            <input ref={fileRef} type="file" multiple accept=".csv" hidden onChange={e => setFiles(Array.from(e.target.files || []))} />
          </div>
          {pending && !busy && <div role="status" style={{ marginTop: 12, fontSize: 13, padding: 10, borderRadius: 8, background: "var(--sev-high-bg)" }}>
            An upload for week ending {fmtDate(pending.week)} was interrupted ({pending.files.filter(f => f.done).length} of {pending.files.length} file(s) complete). Choose the same files ({pending.files.map(f => f.name).join(", ")}) and press Resume, or discard it.
          </div>}
          <div style={{ marginTop: 12, display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button style={btn("primary")} disabled={!files.length || busy} onClick={start}>{busy ? "Uploading..." : pending ? "Resume upload" : `Read ${files.length || ""} file${files.length === 1 ? "" : "s"}`}</button>
            {busy && <button style={btn()} onClick={() => abortRef.current?.abort()}>Stop</button>}
            {pending && !busy && <ConfirmButton label="Discard interrupted upload" onConfirm={discardPending} />}
          </div>
          {progress && <div style={{ fontSize: 13, marginTop: 8 }}>{progress}...</div>}
          {pct !== null && <div role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label="Upload progress"
            style={{ marginTop: 6, height: 8, borderRadius: 4, background: "var(--color-border-tertiary)", overflow: "hidden" }}>
            <div style={{ width: `${pct}%`, height: "100%", background: "var(--accent-primary)", transition: "width 0.2s" }} /></div>}
          {kind === "weekly" && <p style={{ fontSize: 12, color: "var(--color-text-quaternary)", marginTop: 10 }}>Export filter: Severity Critical to Low; State Active, New, Resurfaced, Fixed; Date: Last Seen within the last 70 days (never Last Fixed).</p>}
        </Card>
      )}
      {mode !== "definitions" && batch && (
        <Card title={`${kind === "weekly" ? "Weekly scans" : "Scan health"} for week ending ${fmtDate(batch.week_ending)}`} actions={<>
          <button style={btn()} onClick={cancel}>Cancel and clear</button>
          {batch.status === "preview" && (kind === "weekly"
            ? <button style={btn("primary")} disabled={!ready || busy} onClick={commit}>{busy ? "Saving (large files can take a few minutes)..." : `Save ${ready} file${ready === 1 ? "" : "s"}`}</button>
            : <button style={btn("primary")} disabled={!summary?.estates?.length || busy} onClick={commit}>{busy ? "Saving..." : "Save scan health"}</button>)}
        </>} pad={false}>
          {batch.status === "parsing" && <Loading text="Reading the files" />}
          {batch.status === "error" && <ErrorBox error="Reading the files failed. Cancel and try again." />}
          <TableWrap><table style={table}><thead><tr>{(kind === "weekly" ? ["File", "Estate", "How it was matched", "Open", "New", "Fixed kept", "Assets", "Warnings and blockers"] : ["File", "Status", "Rows", "Devices"]).map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
            {items.map((it) => kind === "weekly" ? (
              <tr key={it.index} style={{ opacity: it.skip ? 0.5 : 1 }}>
                <td style={{ ...td, paddingLeft: it.by_tag ? 24 : undefined }}>{it.by_tag ? <span style={{ fontSize: 12, color: "var(--color-text-quaternary)" }}>Rows from the file above</span> : it.file_name}<div style={{ fontSize: 11 }}>{it.status === "error" ? <span style={{ color: "var(--danger)" }}>Error</span> : it.status === "blocked" ? <span style={{ color: "var(--danger)" }}>Paused</span> : it.status === "ready" ? "Ready" : it.status === "saved" ? "Saved" : it.status === "split" ? "Split" : it.status === "merged" ? "Merged" : "Waiting"}</div>
                  {it.message && <div style={{ fontSize: 11, color: "var(--color-text-secondary)", maxWidth: 260 }}>{it.message}</div>}</td>
                <td style={td}>{it.status === "error" ? "-" : it.status === "split" ? <span style={{ fontSize: 12 }}>Several estates: split below</span> : <select aria-label="Estate" disabled={!!it.by_tag} value={it.chosen_estate_id || ""} onChange={e => patch(it.index, { chosen_estate_id: e.target.value })} style={input}>
                  <option value="">Choose...</option>{writable.map(e => <option key={e.id} value={e.id}>{e.code} {e.name}</option>)}</select>}</td>
                <td style={td}>{it.error ? <span style={{ color: "var(--danger)" }}>{it.error}</span> : it.detection?.how ? <span style={{ fontSize: 12 }}>{it.detection.how}</span> : <>{METHOD[it.detection?.method || ""] || "-"}{it.detection?.overlap ? <div style={{ fontSize: 11, color: "var(--color-text-quaternary)" }}>{Math.round(it.detection.overlap * 100)}% of assets match {it.detection.content_estate_code}</div> : null}</>}</td>
                <td style={td}>{it.counts?.open ?? "-"}</td><td style={td}>{it.counts?.new ?? "-"}</td><td style={td}>{it.counts?.fixed_kept ?? "-"}</td><td style={td}>{it.counts?.assets ?? "-"}</td>
                <td style={{ ...td, fontSize: 12, maxWidth: 360 }}>
                  {(it.blockers || []).map((b: string, i: number) => <div key={`b${i}`} style={{ color: "var(--danger)" }}>{b}</div>)}
                  {(it.warnings || []).map((w: string, i: number) => <div key={`w${i}`} style={{ color: "var(--sev-high-text)" }}>{w}</div>)}
                  {(it.blockers || []).some((b: string) => b.includes("content match")) && <label style={{ display: "block" }}><input type="checkbox" checked={!!it.confirm_override} onChange={e => patch(it.index, { confirm_override: e.target.checked })} /> Yes, save it under the chosen estate</label>}
                  {(it.blockers || []).some((b: string) => b.includes("Last Fixed")) && <label style={{ display: "block" }}><input type="checkbox" checked={!!it.confirm_no_open} onChange={e => patch(it.index, { confirm_no_open: e.target.checked })} /> This estate really has no open findings; save it anyway</label>}
                  {it.status !== "error" && !it.by_tag && it.status !== "merged" && <label style={{ display: "block", color: "var(--color-text-quaternary)" }}><input type="checkbox" checked={!!it.skip} onChange={e => patch(it.index, { skip: e.target.checked })} /> Skip this file</label>}
                </td>
              </tr>
            ) : (
              <tr key={it.index}><td style={td}>{it.file_name}</td><td style={td}>{it.error ? <span style={{ color: "var(--danger)" }}>{it.error}</span> : it.status}</td><td style={td}>{it.rows ?? "-"}</td><td style={td}>{it.devices ?? "-"}</td></tr>
            ))}
          </tbody></table></TableWrap>
          {summary && (
            <div style={{ padding: 16 }}>
              <b style={{ fontSize: 13 }}>Preview per estate</b>
              <TableWrap><table style={table}><thead><tr>{["Estate", "Devices", "Healthy", "Partly scanned", "Credentials failing", "No credentials", "Not scanned recently"].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
                {(summary.estates || []).map((e) => <tr key={e.estate_id}><td style={td}><EstateChip code={e.estate_code} color={estateColor(e.estate_code)} /></td><td style={td}>{e.devices}</td>
                  {["Healthy", "Partly scanned", "Credentials failing", "No credentials", "Not scanned recently"].map(s => <td key={s} style={td}>{e.statuses[s] || 0}</td>)}</tr>)}
              </tbody></table></TableWrap>
              {(summary.unmatched || 0) > 0 && <div style={{ fontSize: 12, color: "var(--sev-high-text)", marginTop: 8 }}>{summary.unmatched} device(s) matched no estate (by fingerprint or AssetOwner tag) and will be left out, for example: {(summary.unmatched_sample || []).join(", ")}</div>}
            </div>
          )}
        </Card>
      )}
      {mode !== "definitions" && saved && <Card title="Done">{saved.map((s, i) => <div key={i} style={{ fontSize: 13 }}>{s.message || `Saved ${s.estate_code}${s.file_name ? ` from ${s.file_name}` : ""}${s.replaced ? " (replaced the previous version of this date; undo available)" : ""}.`}</div>)}</Card>}
      {mode !== "definitions" && <Card title="Undo an upload" pad={false} actions={<>
        <ConfirmButton label={filters.estates.length ? "Undo selected estates to last week" : "Undo all estates to last week"} confirmLabel="Click again: undo each estate's latest upload" onConfirm={undoAll} />
        <Link href="/dashboard/vm/uploads/history" style={{ fontSize: 13, alignSelf: "center" }}>Upload history</Link></>}>
        {!recent.length ? <div style={{ padding: 16, fontSize: 13, color: "var(--color-text-quaternary)" }}>No uploads yet.</div> : (
          <TableWrap><table style={table}><thead><tr>{["Estate", "Week ending", "File", "Uploaded", ""].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
            {recent.map(u => <tr key={u.id}><td style={td}><EstateChip code={u.estate_code} color={estateColor(u.estate_code)} /></td><td style={td}>{fmtDate(u.week_ending)}</td><td style={td}>{u.file_name}</td><td style={td}>{fmtDate(u.uploaded_at)}</td>
              <td style={td}><ConfirmButton label="Undo" confirmLabel={u.replaces_upload_id ? "Click again to restore previous" : "Click again to remove"} onConfirm={() => undo(u.id)} /></td></tr>)}
          </tbody></table></TableWrap>
        )}
      </Card>}
    </>
  );
}
