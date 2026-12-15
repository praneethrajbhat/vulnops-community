"use client";
import { TopFixes } from "@/lib/vmTypes";
import Link from "next/link";
import { qs, searchHref, vmDownload } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import { useVm } from "@/components/vm/VmContext";
import { Card, ErrorBox, Loading, table, th, td, TableWrap, EstateChip, SeverityBadge, DownloadButton } from "@/components/vm/ui";

export default function TopFixesPage() {
  const { params, estateColor } = useVm();
  const { data, error, loading } = useVmData<TopFixes>(`/top-fixes${qs(params)}`);
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Top fixes to do next</h1>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}><DownloadButton label="Download remediation plan (Excel)" run={() => vmDownload(`/exports/remediation-plan${qs(params)}`)} /></div>
      <p style={{ fontSize: 13, color: "var(--color-text-tertiary)" }}>The patches that clear the most open findings in each estate. Versions of one patch are merged (for example every Chrome update).</p>
      <ErrorBox error={error} />
      {loading && !data && <Loading />}
      {data?.estates.map((e) => <Card key={e.code} title={<><EstateChip code={e.code} color={estateColor(e.code)} /> {e.patches.length ? "" : "No open findings"}</>} pad={false} actions={e.patches.length > 0 && <DownloadButton label="Remediation plan" run={() => vmDownload(`/exports/remediation-plan${qs({ estates: e.code, host_type: params.host_type })}`)} />}>
        {e.patches.length > 0 && <TableWrap><table style={table}><thead><tr>{["Patch", "Worst severity", "Findings cleared", "Assets", "High priority"].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
          {e.patches.map((p) => <tr key={p.key}><td style={td}><Link href={searchHref([{ field: "estate", op: "eq", value: e.code }, { field: "patch", op: "eq", value: p.key }])} title="Open the devices this fix clears">{p.label}</Link></td><td style={td}><SeverityBadge severity={p.worst_severity} /></td><td style={td}>{p.findings}</td><td style={td}>{p.asset_count}</td><td style={td}>{p.high_priority}</td></tr>)}
        </tbody></table></TableWrap>}
      </Card>)}
    </>
  );
}
