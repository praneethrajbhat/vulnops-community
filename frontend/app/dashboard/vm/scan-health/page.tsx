"use client";
import { ScanDevice, ScanHealthResponse } from "@/lib/vmTypes";
import { useState } from "react";
import Link from "next/link";
import { qs, vmDownload } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import { useVm } from "@/components/vm/VmContext";
import { Ring, StackedBar, TrendChart } from "@/components/vm/charts";
import { Card, ErrorBox, Loading, btn, input, table, th, td, TableWrap, EstateChip, fmtDate, DownloadButton } from "@/components/vm/ui";

const COLORS: Record<string, string> = { "Healthy": "#10b981", "Partly scanned": "#f59e0b", "Credentials failing": "#ef4444", "No credentials": "#a855f7", "Not scanned recently": "#64748b", "No result": "#94a3b8" };
const EXPLAIN: Record<string, string> = {
  "Healthy": "Authenticated scan within 14 days and no credential problems.",
  "Partly scanned": "Authenticated recently, but some logins were rejected or intermittent.",
  "Credentials failing": "No authenticated scan in 14 days and the login was rejected.",
  "No credentials": "No authenticated scan in 14 days; the scan ran without credentials.",
  "Not scanned recently": "No authenticated scan in 14 days and no credential check result.",
  "No result": "In the weekly upload but not in the Scan health export.",
};

type IntuneResult = { id: string; estate: string; name: string; compared_at: string;
  tenable_snapshot: string | null; managed_devices: number; tenable_desktops: number; total_issues: number;
  counts: Record<string, number>; devices: { name: string; os: string | null; compliance: string | null;
    last_sync: string | null; issues: string[] }[] };

function IntuneComparison({ estates }: { estates: string | undefined }) {
  const { data, error } = useVmData<{ comparisons: IntuneResult[] }>(`/scan-health/intune${qs({ estates })}`);
  if (error) return <ErrorBox error={error} />;
  if (!data?.comparisons.length) return null;
  return <Card title="Intune desktop comparison" collapsible>
    {data.comparisons.map(result => <section key={result.id}>
      <h3>{result.estate} · {result.name}</h3>
      <p>{result.managed_devices} managed desktops · {result.tenable_desktops} Tenable desktops · Compared {fmtDate(result.compared_at)}</p>
      {result.tenable_snapshot ? <p>Tenable snapshot {fmtDate(result.tenable_snapshot)}</p> : <p>No Tenable snapshot available for comparison.</p>}
      {Object.entries(result.counts).map(([label, count]) => <p key={label}>{label}: {count}</p>)}
      {result.devices.length > 0 && <TableWrap><table style={table}>
        <thead><tr>{["Device", "OS", "Last sync", "Compliance", "Issues"].map(label => <th key={label} style={th}>{label}</th>)}</tr></thead>
        <tbody>{result.devices.map((row, index) => <tr key={index}>
          {[row.name, row.os, fmtDate(row.last_sync), row.compliance, row.issues.join(", ")].map((value, col) =>
            <td key={col} style={td}>{value || "—"}</td>)}
        </tr>)}</tbody>
      </table></TableWrap>}
      {result.total_issues > result.devices.length && <p>Showing the first 500 devices with issues.</p>}
    </section>)}
  </Card>;
}

export default function ScanHealthPage() {
  const { params, estateColor } = useVm();
  const [selection, setHt] = useState<{ global: string | undefined; type: string }>();
  const ht = selection?.global === params.host_type && selection ? selection.type : params.host_type ?? "";
  const [status, setStatus] = useState("");
  const [only, setOnly] = useState("");    // estate picked from a card (reference §8 data-shopen)
  const selectedEstate = only && (!params.estates || params.estates.split(",").includes(only)) ? only : "";
  const devEstates = selectedEstate || params.estates;
  const [q, setQ] = useState("");
  const { data, error, loading } = useVmData<ScanHealthResponse>(`/scan-health${qs({ estates: params.estates, host_type: ht })}`);
  const [limit, setLimit] = useState(300);
  // The device list is fetched only when some estate has scan health data.
  const hasData = !!data?.cards.some(c => c.as_at);
  const devs = useVmData<{ devices: ScanDevice[] }>(hasData ? `/scan-health/devices${qs({ estates: devEstates, host_type: ht, status, q })}` : null);
  const label = ht === "S" ? "servers" : ht === "D" ? "desktops" : "devices";
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Scan health</h1>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}><DownloadButton label="Download device list (CSV)" run={() => vmDownload(`/exports/scan-health.csv${qs({ estates: devEstates, host_type: ht, status, q })}`)} /></div>
      <ErrorBox error={error} />
      {loading && !data && <Loading />}
      {data && !hasData && <Card title="No scan health data yet">
        <div style={{ fontSize: 13, display: "grid", gap: 6 }}>
          <div>Scan health needs a separate Tenable export of the credential-check plugins (for example 19506, 21745, 104410, 110385, 117887, 141118). The weekly vulnerability exports do not contain them, so nothing is shown here rather than guessed.</div>
          <div>Export those plugins for the estates and load them on <Link href="/dashboard/vm/uploads">Upload this week&apos;s scans</Link> with &quot;Scan health exports&quot; selected.</div>
        </div>
      </Card>}
      {data && hasData && <>
        <Card title={`${data.not_properly_scanned} ${label} not scanned properly`} actions={
          <select aria-label="Device type" value={ht} onChange={e => setHt({ global: params.host_type, type: e.target.value })} style={input}><option value="">All</option><option value="S">Servers</option><option value="D">Desktops</option><option value="O">Others</option></select>}>
          <TrendChart points={data.trend.map((w) => ({ label: fmtDate(w.week), ...w }))} series={[
            { key: "not_properly", label: "Not scanned properly", color: "var(--danger)", type: "bar" }, { key: "pct_healthy", label: "% healthy", color: "var(--success)" }]} />
          {!data.trend.length && <div style={{ fontSize: 13 }}>No scan health data yet. <Link href="/dashboard/vm/uploads">Load the credential-check exports</Link>.</div>}
        </Card>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: 12, marginBottom: 16 }}>
          {data.cards.map((c) => <Card key={c.code} title={<><EstateChip code={c.code} color={estateColor(c.code)} /> {c.name}</>}>
            {!c.as_at ? <div style={{ fontSize: 13, color: "var(--color-text-quaternary)" }}>No scan health upload</div> : <>
              <div style={{ display: "flex", gap: 12, alignItems: "center", marginBottom: 8 }}>
                <Ring pct={c.pct_healthy} />
                <div style={{ fontSize: 13 }}>{c.devices} {label}<br />as at {fmtDate(c.as_at)}<br />
                  <span style={{ fontSize: 11, padding: "1px 6px", borderRadius: 999, background: "var(--surface-muted)" }}>{c.first_week ? "First week" : `+${c.newly_failing} failing, ${c.recovered} recovered`}</span></div>
              </div>
              <StackedBar parts={Object.entries(c.counts).map(([k, v]) => ({ label: k, value: v as number, color: COLORS[k] }))} />
              <div style={{ display: "grid", gap: 2, marginTop: 8 }}>
                {Object.entries(c.counts).map(([k, v]) => <button key={k} type="button" onClick={() => { setStatus(k); setOnly(c.code); }} style={{ display: "flex", justifyContent: "space-between", border: "none", background: "none", cursor: "pointer", fontSize: 12, padding: 0, color: "var(--color-text-secondary)" }}><span>{k}</span><b>{v as number}</b></button>)}
              </div>
            </>}
          </Card>)}
        </div>
      </>}
      {hasData && <Card title={selectedEstate ? `Devices in ${selectedEstate}` : "Devices"} pad={false} actions={<>
        {selectedEstate && <button type="button" style={btn()} onClick={() => setOnly("")}>Every estate</button>}
        <select aria-label="Status" value={status} onChange={e => setStatus(e.target.value)} style={input}><option value="">All statuses</option>{Object.keys(COLORS).map(s => <option key={s}>{s}</option>)}</select>
        <input aria-label="Filter devices" placeholder="Filter by name or IP" value={q} onChange={e => setQ(e.target.value)} style={input} />
      </>}>
        <ErrorBox error={devs.error} />
        {devs.data && <TableWrap><table style={table}><thead><tr>{["Device", "IP", "FQDN", "Estate", "Type", "Status", "Why", "Last authenticated scan", "Last seen by credential checks", "OS", "MSL role / service / owner", "Source"].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
          {devs.data.devices.slice(0, limit).map((d, i) => <tr key={i}><td style={td}>{d.host}</td><td style={td}>{d.ipv4 || "-"}</td><td style={td}>{d.fqdn || "-"}</td>
            <td style={td}><EstateChip code={d.estate_code} color={estateColor(d.estate_code)} /></td><td style={td}>{d.host_type}</td>
            <td style={{ ...td, color: COLORS[d.status] }} title={EXPLAIN[d.status]}>{d.status}</td><td style={{ ...td, maxWidth: 360 }}>{d.why}</td>
            <td style={td}>{fmtDate(d.last_auth)}</td><td style={td}>{fmtDate(d.last_cred_seen)}</td><td style={td}>{d.os || "-"}</td>
            <td style={td}>{[d.msl_role, d.msl_service, d.msl_owner].filter(Boolean).join(" / ") || "-"}</td><td style={td}>{d.source}</td></tr>)}
        </tbody></table></TableWrap>}
        {devs.data && devs.data.devices.length > limit && <div style={{ padding: 12 }}><button type="button" style={btn()} onClick={() => setLimit(limit + 500)}>Show more ({devs.data.devices.length - limit} not shown; the CSV has all)</button></div>}
      </Card>}
      {(!ht || ht === "D") && <IntuneComparison estates={params.estates} />}
      <Card title="What the statuses mean">{Object.entries(EXPLAIN).map(([k, v]) => <div key={k} style={{ fontSize: 13 }}><b style={{ color: COLORS[k] }}>{k}</b>: {v}</div>)}</Card>
    </>
  );
}
