"use client";
import type { FixedResponse, WeekDetail } from "@/lib/vmTypes";
import { useEffect, useRef, useState } from "react";
import { localPref, qs, setLocalPref, vmDownload } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import { useVm } from "@/components/vm/VmContext";
import { TrendChart } from "@/components/vm/charts";
import { Card, ErrorBox, Loading, Stat, input, table, th, td, TableWrap, fmtDate, DownloadButton, UpdatingNote } from "@/components/vm/ui";

const COLUMNS: [string, string][] = [["total", "Total"], ["Critical", "Critical"], ["High", "High"],
  ["Medium", "Medium"], ["Low", "Low"], ["Info", "Info"]];

function FixedDetails({ path, heading, onClose }: { path: string; heading: string; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const { data, error, loading } = useVmData<Pick<WeekDetail, "fixes" | "findings">>(path);
  useEffect(() => { dialog.current?.showModal(); }, []);
  return <dialog ref={dialog} onClose={onClose} className="vmx-detail-dialog" aria-labelledby="vm-fixed-detail">
    <button onClick={() => dialog.current?.close()} type="button">Close</button>
    <h2 id="vm-fixed-detail">{heading}</h2>
    <ErrorBox error={error} />
    {loading && <Loading />}
    {data && <>
      {data.findings?.length ? <TableWrap><table style={table}>
        <thead><tr>{["Estate", "Asset", "Vulnerability", "Severity", "Fixed", "Source"].map(label => <th key={label} style={th}>{label}</th>)}</tr></thead>
        <tbody>{data.findings.map((item, index) => <tr key={index}>
          {[item.estate_code, item.host, item.plugin_name || item.plugin_id, item.severity, fmtDate(item.fixed_on), item.kind]
            .map((value, i) => <td key={i} style={td}>{value}</td>)}
        </tr>)}</tbody>
      </table></TableWrap> : <p>No matching fixes.</p>}
      {data.fixes > 100 && <p>Showing the first 100 fixes.</p>}
    </>}
  </dialog>;
}

export default function FixedPage() {
  const { params } = useVm();
  const [by, setByState] = useState("week");
  useEffect(() => { const t = setTimeout(() => setByState(localPref("vulnops-remmode", "week")), 0); return () => clearTimeout(t); }, []);
  const setBy = (v: string) => { setByState(v); setLocalPref("vulnops-remmode", v); };
  const [count, setCountState] = useState("findings");
  useEffect(() => { const t = setTimeout(() => setCountState(localPref("vulnops-remcount", "findings")), 0); return () => clearTimeout(t); }, []);
  const setCount = (v: string) => { setCountState(v); setLocalPref("vulnops-remcount", v); };
  const [selected, setSelected] = useState<{ bucket: string; column: string }>();
  const { data, error, loading } = useVmData<FixedResponse>(`/fixed${qs({ ...params, by, count })}`);
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Fixed vulnerabilities</h1>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}><DownloadButton label="Download progress review (Excel)" run={() => vmDownload(`/exports/progress-review${qs(params)}`)} /></div>
      <UpdatingNote on={data?.updating} />
      <ErrorBox error={error} />
      {loading && !data && <Loading />}
      {data && <>
        <Card title={data.period ? `${fmtDate(data.period.start)} to ${fmtDate(data.period.end)}` : "No uploads yet"} actions={
          <><select aria-label="Count by" value={count} onChange={e => setCount(e.target.value)} style={input}><option value="findings">Count findings</option><option value="assets">Count assets</option><option value="plugins">Count plugins</option></select>
          <select aria-label="Group" value={by} onChange={e => setBy(e.target.value)} style={input}><option value="week">By week</option><option value="month">By month</option></select></>}>
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginBottom: 12 }}>
            <Stat label="Fixed" value={data.total} />
          </div>
          <TrendChart points={data.buckets.map((b) => ({ label: fmtDate(b.start), ...b }))} onBarSelect={(i, column) => setSelected({ bucket: data.buckets[i].start, column })} series={[
            { key: "total", label: "Fixed", color: "var(--success)", type: "bar" }]} />
        </Card>
        <Card pad={false}><TableWrap><table style={table}>
          <thead><tr><th style={th}>From</th>{COLUMNS.map(([key, label]) => <th key={key} style={th}>{label}</th>)}</tr></thead>
          <tbody>{data.buckets.map(bucket => <tr key={bucket.start}><td style={td}>{fmtDate(bucket.start)}</td>
            {COLUMNS.map(([key, label]) => <td key={key} style={td}>{Number(bucket[key]) > 0
              ? <button type="button" aria-label={`${label} fixes for ${fmtDate(bucket.start)}`}
                onClick={() => setSelected({ bucket: bucket.start, column: key })}>{Number(bucket[key])}</button> : 0}</td>)}
          </tr>)}</tbody>
        </table></TableWrap></Card>
        {selected && <FixedDetails path={`/fixed${qs({ ...params, by, ...selected })}`}
          heading={`${COLUMNS.find(([key]) => key === selected.column)?.[1]} fixes for ${fmtDate(selected.bucket)}`}
          onClose={() => setSelected(undefined)} />}
      </>}
    </>
  );
}
