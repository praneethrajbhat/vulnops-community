"use client";
import { CompareRow } from "@/lib/vmTypes";
import Link from "next/link";
import { qs, searchHref, vmDownload } from "@/lib/vmApi";

// KPI drill (reference §13 data-kpi): each figure opens the findings behind it.
const kpi = (code: string, n: number | undefined, extra: { field: string; op: string; value: string }[] = [], status = "open") =>
  n ? <Link href={searchHref([{ field: "estate", op: "eq", value: code }, ...extra], { status })}>{n}</Link> : (n ?? 0);
import { useVmData } from "@/lib/useVmData";
import { useVm } from "@/components/vm/VmContext";
import { Card, ErrorBox, Loading, table, th, td, TableWrap, EstateChip, fmtDate, DownloadButton } from "@/components/vm/ui";

export default function ComparePage() {
  const { params, estateColor } = useVm();
  const { data, error, loading } = useVmData<{ rows: CompareRow[] }>(`/compare${qs(params)}`);
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Compare estates</h1>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}><DownloadButton label="Download progress review (Excel)" run={() => vmDownload(`/exports/progress-review${qs(params)}`)} /></div>
      <ErrorBox error={error} />
      {loading && !data && <Loading />}
      {data && <Card pad={false}><TableWrap><table style={table}><thead><tr>
        {["Estate", "As at", "Open", "High priority", "High priority %", "Critical", "Fixed in period", "Avg days to fix", "Accepted"].map(h => <th key={h} style={th}>{h}</th>)}
      </tr></thead><tbody>
        {data.rows.map((r) => <tr key={r.code}><td style={td}><EstateChip code={r.code} color={estateColor(r.code)} /> {r.name}</td><td style={td}>{fmtDate(r.as_at)}</td>
          {r.as_at ? <><td style={td}>{kpi(r.code, r.open)}</td><td style={td}>{kpi(r.code, r.high_priority, [{ field: "high_priority", op: "eq", value: "true" }])}</td><td style={td}>{r.high_priority_pct}%</td><td style={td}>{kpi(r.code, r.critical, [{ field: "severity", op: "eq", value: "Critical" }])}</td>
            <td style={td}>{r.fixed_in_period}</td><td style={td}>{r.avg_days_to_fix ?? "-"}</td><td style={td}>{kpi(r.code, r.accepted, [], "accepted")}</td></>
            : <td style={td} colSpan={7}>No uploads yet</td>}</tr>)}
      </tbody></table></TableWrap></Card>}
    </>
  );
}
