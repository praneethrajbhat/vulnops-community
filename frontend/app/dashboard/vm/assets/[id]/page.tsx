"use client";
import { AssetResponse } from "@/lib/vmTypes";
import { use } from "react";
import { useVmData } from "@/lib/useVmData";
import { useVm } from "@/components/vm/VmContext";
import FindingsTable from "@/components/vm/FindingsTable";
import { Card, EstateChip, ErrorBox, Loading, Stat, fmtDate } from "@/components/vm/ui";

export default function AssetPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const { estateColor } = useVm();
  const { data, error, setData, reload } = useVmData<AssetResponse>(`/assets/${encodeURIComponent(id)}`);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const a = data.asset;
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>{a.name} <EstateChip code={a.estate_code} color={estateColor(a.estate_code)} /></h1>
      <Card>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 8, fontSize: 13, marginBottom: 12 }}>
          <div><b>Type</b><br />{a.host_type === "S" ? "Server" : a.host_type === "D" ? "Desktop" : "Other"}</div>
          <div><b>IP</b><br />{a.ipv4 || "-"}</div><div><b>FQDN</b><br />{a.fqdn || "-"}</div>
          <div><b>OS</b><br />{a.os || "-"}</div><div><b>Last authenticated scan</b><br />{fmtDate(a.last_auth_scan)}</div>
          <div><b>Aliases</b><br />{a.aliases || "-"}</div>
        </div>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <Stat label="Open" value={data.summary.open} /><Stat label="High priority" value={data.summary.high_priority} tone="danger" />
          <Stat label="Accepted" value={data.summary.accepted} />
        </div>
      </Card>
      <Card title="Findings in the latest upload" pad={false}>
        <FindingsTable items={data.findings} onReload={reload} onChip={(i, s) => setData({ ...data, findings: data.findings.map((r, j) => j === i ? { ...r, chip: s } : r) })} />
      </Card>
    </>
  );
}
