"use client";

import { useState } from "react";
import { useVm } from "./VmContext";
import { Card, ErrorBox, Loading, UpdatingNote, fmtDate, table, td, th, TableWrap } from "./ui";
import { qs } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import type { TrendResponse, WeekDetail } from "@/lib/vmTypes";

function TrendCard({ hostType, label }: { hostType: "D" | "S"; label: string }) {
  const { params } = useVm();
  const [hovered, setHovered] = useState<string>();
  const [selected, setSelected] = useState<string>();
  const { data, error } = useVmData<TrendResponse>(`/trend${qs({ ...params, host_type: hostType, minimum_weeks: "true" })}`);
  const weeks = data?.weeks ?? [];
  const active = weeks.find(w => w.week === hovered);
  const week = weeks.find(w => w.week === selected);
  const details = useVmData<WeekDetail>(week ? `/trend/week${qs({ ...params, host_type: hostType, week: week.week, details: "true" })}` : null);
  const totals = weeks.reduce((sum, w) => ({
    fixed: sum.fixed + (w.fixed ?? 0), added: sum.added + (w.new ?? 0), net: sum.net + Number(w.open_change || 0),
    keptUp: sum.keptUp + Number((w.fixed ?? 0) >= (w.new ?? 0) && (w.fixed ?? 0) + (w.new ?? 0) > 0),
  }), { fixed: 0, added: 0, net: 0, keptUp: 0 });
  const scale = Math.max(1, ...weeks.flatMap(w => [w.fixed ?? 0, w.new ?? 0]));
  const net = active ? Number(active.open_change || 0) : totals.net;
  return <Card title={label}>
    <ErrorBox error={error} />
    <UpdatingNote on={data?.updating} />
    {!data && !error && <Loading />}
    {data && !weeks.length && <p>No uploads in this period.</p>}
    {weeks.length > 0 && <>
      <div className="vmx-remediation-kpis">
        <div><span className={totals.net > 0 ? "vmx-trend-growing" : "vmx-trend-down"}>{totals.net > 0 ? "Backlog growing" : "Burning down"}</span>
          <div><strong>{net > 0 ? "+" : ""}{net.toLocaleString()}</strong> open {active ? `in week of ${fmtDate(active.week)}` : "over these weeks"}</div></div>
        <div className="vmx-remediation-chart" aria-label={`${label} fixed and new findings per week`}>
          {weeks.map((w, i) => <button type="button" key={w.week}
            aria-label={`${fmtDate(w.week)} · ${w.fixed} fixed, ${w.new} new`}
            title={`${fmtDate(w.week)}: ${w.fixed} fixed, ${w.new} new`}
            aria-pressed={selected === w.week}
            className={i === weeks.length - 1 || hovered === w.week ? "current" : undefined}
            onPointerEnter={() => setHovered(w.week)} onPointerLeave={() => setHovered(undefined)}
            onFocus={() => setHovered(w.week)} onBlur={() => setHovered(undefined)}
            onClick={() => setSelected(selected === w.week ? undefined : w.week)}>
            <span style={{ height: `${(w.fixed ?? 0) / scale * 28}px` }} />
            <span style={{ height: `${(w.new ?? 0) / scale * 28}px` }} />
          </button>)}
        </div>
      </div>
      <p className="vmx-trend-caption">{totals.fixed} fixed · {totals.added} new · {totals.keptUp} weeks kept up · {weeks.at(-1)?.open ?? 0} open now</p>
      {week && <>
        <ErrorBox error={details.error} />
        {details.data && <><h3>Findings fixed in the week of {fmtDate(week.week)}</h3>
          {details.data.findings?.length ? <TableWrap><table style={table}>
            <thead><tr>{["Estate", "Asset", "Vulnerability", "Severity", "Fixed", "Source"].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead>
            <tbody>{details.data.findings.map((f, i) => <tr key={i}>
              {[f.estate_code, f.host, f.plugin_name || f.plugin_id, f.severity, fmtDate(f.fixed_on), f.kind]
                .map((v, j) => <td key={j} style={td}>{v}</td>)}
            </tr>)}</tbody>
          </table></TableWrap> : <p>No fix records for this week.</p>}
          {(details.data.findings?.length ?? 0) < details.data.fixes && <p>Showing the first 100 fixes.</p>}
        </>}
      </>}
    </>}
  </Card>;
}

export default function RemediationTrend() {
  const { lite, filters } = useVm();
  if (lite || filters.host_type === "O") return null;
  return <section aria-label="Remediation trend" className="vmx-remediation-trend">
    {(!filters.host_type || filters.host_type === "D") && <TrendCard hostType="D" label="Desktops" />}
    {(!filters.host_type || filters.host_type === "S") && <TrendCard hostType="S" label="Servers" />}
  </section>;
}
