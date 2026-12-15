"use client";
import { HomeResponse, MatrixResponse } from "@/lib/vmTypes";
import Link from "next/link";
import { useRouter } from "next/navigation";
import RemediationTrend from "@/components/vm/RemediationTrend";
import AgeMatrix, { MatrixLegend } from "@/components/vm/AgeMatrix";
import { qs } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import { useVm } from "@/components/vm/VmContext";
import { Card, EstateChip, ErrorBox, Loading, Stat, fmtDate, UpdatingNote } from "@/components/vm/ui";
import HowToUse from "@/components/vm/HowToUse";
import { useEffect, useState } from "react";

const GUIDE_KEY = "vm.home.guide.hidden";

export default function VmHome() {
  const { params, estateColor, filters, me, lite } = useVm();
  // The guide is shown until hidden; the choice is remembered in this browser.
  const [guideHidden, setGuideHidden] = useState(false);
  useEffect(() => {
    let v = false;
    try { v = window.localStorage.getItem(GUIDE_KEY) === "1"; } catch { /* storage unavailable */ }
    const t = setTimeout(() => setGuideHidden(v), 0);
    return () => clearTimeout(t);
  }, []);
  const hideGuide = (v: boolean) => { setGuideHidden(v); try { window.localStorage.setItem(GUIDE_KEY, v ? "1" : "0"); } catch { /* storage unavailable */ } };
  const epss = me.settings.exploitable_epss ?? 0.1;
  const router = useRouter();
  const { data, error, loading } = useVmData<HomeResponse>(`/summary${qs({ ...params, lite: lite ? "true" : undefined })}`);
  const hts = filters.host_type ? [filters.host_type] : ["D", "S"];
  const mD = useVmData<MatrixResponse>(hts.includes("D") ? `/matrix${qs({ ...params, host_type: "D" })}` : null);
  const mS = useVmData<MatrixResponse>(hts.includes("S") ? `/matrix${qs({ ...params, host_type: "S" })}` : null);
  const mO = useVmData<MatrixResponse>(hts.includes("O") ? `/matrix${qs(params)}` : null);
  const openCell = (sev: string, bucket: string, ht: string) => {
    const p = new URLSearchParams(window.location.search);
    p.set("cell", `${sev}|${bucket}|${ht}`);
    router.push(`/dashboard/vm/matrix?${p}`);
  };
  const o = data?.overall;
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Home</h1>
      <UpdatingNote on={data?.updating} />
      <ErrorBox error={error} />
      {loading && !data && <Loading />}
      {data && !data.as_at && <Card title="Welcome">
        <div style={{ fontSize: 13 }}>No weekly upload yet. <Link href="/dashboard/vm/uploads">Upload this week&apos;s scans</Link> to fill the dashboards.</div>
      </Card>}
      {data && data.as_at && o && <>
        <Card title={`What is open, as at ${fmtDate(data.as_at)}`}>
          <div className="vmx-kpis">
            <Stat label="Open" value={o.open.toLocaleString()} sub="Active, new and resurfaced" />
            <Stat label="High priority" value={o.high_priority.toLocaleString()} tone="danger" sub={o.open ? `${Math.round(100 * o.high_priority / o.open)}% of open` : undefined} />
            <Stat label="Exploitable" value={o.exploitable == null ? "…" : o.exploitable.toLocaleString()} tone="danger"
              sub={`Open findings on CISA KEV or with EPSS ≥ ${epss}`} />
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))", gap: 10, marginTop: 12 }}>
            {data.estates.map(e => (
              <Link key={e.estate_id} href={`/dashboard/vm/search?estates=${e.code}`} className="vmx-kpi vmx-ten"
                style={{ ["--tc" as string]: estateColor(e.code), textDecoration: "none", color: "inherit" }} aria-label={`${e.name}: ${e.open} open`}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <EstateChip code={e.code} color={estateColor(e.code)} /><span className="s">{e.as_at ? `as at ${fmtDate(e.as_at)}` : "no upload"}</span>
                </div>
                <div style={{ fontSize: 12, fontWeight: 600, marginTop: 4 }}>{e.name}</div>
                <div style={{ display: "flex", gap: 14, marginTop: 6, fontSize: 12, fontVariantNumeric: "tabular-nums" }}>
                  <span><b style={{ fontSize: 18 }}>{e.open.toLocaleString()}</b> open</span>
                  <span style={{ color: e.high_priority ? "var(--danger)" : undefined }}><b style={{ fontSize: 18 }}>{e.high_priority.toLocaleString()}</b> high priority</span>
                </div>
                <div className="s" style={{ marginTop: 4 }}>{e.by_class.Critical} critical{e.fixed_in_period != null && ` · ${e.fixed_in_period} fixed in period`}</div>
              </Link>
            ))}
          </div>
        </Card>
        <RemediationTrend />
        <Card title="Open vulnerabilities by severity and age" actions={<Link href={`/dashboard/vm/matrix${typeof window !== "undefined" ? window.location.search : ""}`} style={{ fontSize: 12, fontWeight: 700 }}>Open the matrix</Link>}>
          <div className="vmx-mx-pair">
            {hts.includes("D") && (mD.data ? <AgeMatrix data={mD.data} label="Desktops" onCell={(s, b) => openCell(s, b, "D")} /> : <Loading />)}
            {hts.includes("O") && (mO.data ? <AgeMatrix data={mO.data} label="Others" onCell={(s, b) => openCell(s, b, "O")} /> : <Loading />)}
            {hts.includes("S") && (mS.data ? <AgeMatrix data={mS.data} label="Servers" onCell={(s, b) => openCell(s, b, "S")} /> : <Loading />)}
          </div>
          <MatrixLegend />
        </Card>
      </>}
      {data && (guideHidden
        ? <section className="vmx-card vmx-guide" aria-label="How to use"><header className="vmx-card-h" style={{ borderBottom: "none" }}>
            <h2 className="vmx-card-t">How to use</h2><button type="button" className="vmx-linkbtn" onClick={() => hideGuide(false)}>Show</button></header></section>
        : <HowToUse onHide={() => hideGuide(true)} />)}
    </>
  );
}
