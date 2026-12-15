"use client";
import { TrendResponse, WeekDetail } from "@/lib/vmTypes";
import { useState } from "react";
import Link from "next/link";
import { qs, searchHref, vmDownload } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import { useVm } from "@/components/vm/VmContext";
import { TrendChart } from "@/components/vm/charts";
import { Card, ErrorBox, Loading, table, th, td, TableWrap, fmtDate, DownloadButton, UpdatingNote } from "@/components/vm/ui";

export default function TrendPage() {
  const { params } = useVm();
  const { data, error, loading } = useVmData<TrendResponse>(`/trend${qs(params)}`);
  const [selectedWeek, setSelectedWeek] = useState<string>();
  const detail = useVmData<WeekDetail>(selectedWeek ? `/trend/week${qs({ ...params, week: selectedWeek })}` : null);
  const week = detail.data;
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Weekly trend: fixed vs new</h1>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}><DownloadButton label="Download progress review (Excel)" run={() => vmDownload(`/exports/progress-review${qs(params)}`)} /></div>
      <UpdatingNote on={data?.updating} />
      <ErrorBox error={error || detail.error} />
      {loading && !data && <Loading />}
      {data && <>
        <Card title="Each week">
          <TrendChart points={data.weeks.map((w) => ({ label: fmtDate(w.week), ...w }))} series={[
            { key: "fixed", label: "Fixed", color: "var(--success)", type: "bar" }, { key: "new", label: "New", color: "var(--danger)", type: "bar" },
            { key: "open", label: "Open", color: "var(--accent-primary)" }]} />
        </Card>
        <Card pad={false}><TableWrap><table style={table}><thead><tr>{["Week of", "Fixed", "Critical", "High", "Medium", "Low", "New", "On new assets", "Left with assets", "Re-rated", "Open", ""].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
          {data.weeks.map((w) => <tr key={w.week}><td style={td}>{fmtDate(w.week)}</td><td style={td}>{w.fixed || 0}</td>
            {["Critical", "High", "Medium", "Low"].map(s => <td key={s} style={td}>{Number(w[`fixed_${s}`] || 0)}</td>)}
            <td style={td}>{w.new || 0}</td><td style={td}>{Number(w.new_with_asset || 0)}</td><td style={td}>{Number(w.left_with_asset || 0)}</td><td style={td}>{Number(w.rerated || 0)}</td><td style={td}>{w.open || 0}</td>
            <td style={td}><button type="button" onClick={() => setSelectedWeek(w.week)} style={{ border: "none", background: "none", color: "var(--accent-primary)", cursor: "pointer" }}>Biggest wins</button></td></tr>)}
        </tbody></table></TableWrap></Card>
      </>}
      {week && <Card title={`Week of ${fmtDate(week.week)}: ${week.fixes} fixes`}>
        <div style={{ fontSize: 13, marginBottom: 8 }}>{Object.entries(week.per_estate).map(([k, v]) => `${k}: ${v}`).join(", ") || "No fixes"}</div>
        {week.top.map((t) => <div key={t.plugin_id} style={{ fontSize: 13 }}><Link href={searchHref([{ field: "plugin_id", op: "eq", value: t.plugin_id }], { status: "all" })}>{t.plugin_name}</Link> ({t.plugin_id}): {t.devices} device(s) cleared</div>)}
      </Card>}
    </>
  );
}
