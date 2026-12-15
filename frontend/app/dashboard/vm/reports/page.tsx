"use client";
// Client meeting decks and progress review (spec 8.2). Everything follows the filter bar.
import { useState } from "react";
import WeekInReview from "@/components/vm/WeekInReview";
import { vmDownload, qs } from "@/lib/vmApi";
import { useVm } from "@/components/vm/VmContext";
import { Card, DownloadButton, input } from "@/components/vm/ui";

export default function ReportsPage() {
  const { params, filters, me } = useVm();
  const [combined, setCombined] = useState(true);
  const [picked, setPicked] = useState<string[] | null>(null);
  const [format, setFormat] = useState("quick");
  const [quickType, setQuickType] = useState("");
  const [severity, setSeverity] = useState("");
  const [age, setAge] = useState("0");
  const allowed = me.estates.filter(e => !filters.estates.length || filters.estates.includes(e.code));
  const selected = allowed.filter(e => picked === null || picked.includes(e.code)).map(e => e.code);
  const download = (path: string, extra: Record<string, string | boolean> = {}) =>
    selected.length ? vmDownload(`/exports/${path}${q(extra)}`) : Promise.reject(new Error("Select at least one estate"));
  const chosen = filters.estates.length ? filters.estates.join(", ") : `all ${me.estates.length} estates`;
  const q = (extra: Record<string, string | boolean>) => qs({ ...params, estates: selected.join(","), ...extra });
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Client meeting decks</h1>
      <p style={{ fontSize: 13, color: "var(--color-text-tertiary)", marginTop: 0 }}>
        Files use the filter bar: {chosen}, {filters.host_type === "S" ? "servers" : filters.host_type === "D" ? "desktops" : "servers and desktops"}, period {filters.period === "custom" ? `${filters.start} to ${filters.end}` : filters.period}. Every figure comes from the saved uploads.
      </p>
      <WeekInReview params={{ ...params, estates: selected.join(",") }} download={download} />
      <Card id="decks" title="PowerPoint">
        <fieldset className="vmx-worklist-filters">
          <legend>Files for</legend>{allowed.map(e => <label key={e.id}>
            <input type="checkbox" checked={selected.includes(e.code)} onChange={ev =>
              setPicked(ev.target.checked ? [...selected, e.code] : selected.filter(code => code !== e.code))} /> {e.code}
          </label>)}
        </fieldset>
        <div style={{ display: "grid", gap: 14 }}>
          <div>
            <b style={{ fontSize: 13 }}>Weekly meeting</b>
            <div style={{ fontSize: 12, color: "var(--color-text-quaternary)", margin: "2px 0 6px" }}>An overview, then one slide per estate for desktops and one for servers: what was done (the vulnerabilities that cleared the most devices in the latest upload) and what is being done (open tracker items with engineer, ticket and IT team status).</div>
            <DownloadButton primary label="Download weekly meeting deck" run={() => download("deck", { kind: "weekly" })} />
          </div>
          <div id="service-review">
            <b style={{ fontSize: 13 }}>Service review</b>
            <div style={{ fontSize: 12, color: "var(--color-text-quaternary)", margin: "2px 0 6px" }}>Open and high priority by week, fixed versus new, remediation progress per estate and the top remediation opportunities.</div>
            <label style={{ fontSize: 13, display: "block", marginBottom: 6 }}>
              <select aria-label="Service review layout" value={combined ? "combined" : "per"} onChange={e => setCombined(e.target.value === "combined")} style={input}>
                <option value="combined">Combined across the selected estates</option><option value="per">One review per estate</option>
              </select>
            </label>
            <DownloadButton label="Download service review deck" run={() => download("deck", { kind: "service", combined })} />
          </div>
          <div>
            <b style={{ fontSize: 13 }}>Both in one deck</b>
            <div style={{ marginTop: 6 }}><DownloadButton label="Download weekly meeting and service review" run={() => download("deck", { kind: "both", combined })} /></div>
          </div>
          <div className="vmx-worklist-filters">
            <label>Deck <select aria-label="Additional deck" style={input} value={format} onChange={e => setFormat(e.target.value)}>
              <option value="quick">Quick view</option><option value="week_change">Week-on-week change</option>
              <option value="executive">Combined executive</option><option value="matrix">Vulnerability matrix explained</option>
            </select></label>
            {format === "quick" && <>
              <select aria-label="Quick view asset type" style={input} value={quickType} onChange={e => setQuickType(e.target.value)}>
                <option value="">Use global Assets filter</option>{[["S", "Servers"], ["D", "Desktops"], ["O", "Others"]]
                  .filter(([id]) => !params.host_type || params.host_type === id)
                  .map(([id, name]) => <option key={id} value={id}>{name}</option>)}
              </select>
              <select aria-label="Quick view severity" style={input} value={severity} onChange={e => setSeverity(e.target.value)}>
                <option value="">All severities</option>{["Critical", "High", "Medium", "Low", "Info"].map(value => <option key={value}>{value}</option>)}
              </select>
              <select aria-label="Quick view minimum age" style={input} value={age} onChange={e => setAge(e.target.value)}>
                <option value="0">Any age</option>{[15, 31, 61, 90].map(days => <option key={days} value={days}>{days}+ days</option>)}
              </select>
            </>}
            <DownloadButton label="Download selected deck" run={() => download("deck", format === "quick" ? {
              kind: format, host_type: params.host_type || quickType, severity, min_age: age,
            } : { kind: format })} />
            {format === "matrix" && <DownloadButton label="Download matrix Excel" run={() => download("matrix.xlsx")} />}
          </div>
        </div>
      </Card>
      <Card title="Excel">
        <div style={{ display: "grid", gap: 12 }}>
          <div><b style={{ fontSize: 13 }}>Progress review</b><div style={{ fontSize: 12, color: "var(--color-text-quaternary)", margin: "2px 0 6px" }}>Estate comparison, weekly trend, fixed by week, then each estate&apos;s open vulnerabilities on its own sheet.</div>
            <DownloadButton label="Download progress review" run={() => download("progress-review")} /></div>
          <div><b style={{ fontSize: 13 }}>Upload history (CSV)</b><div style={{ fontSize: 12, color: "var(--color-text-quaternary)", margin: "2px 0 6px" }}>Every saved upload with all its figures.</div>
            <DownloadButton label="Download history CSV" run={() => vmDownload(`/exports/history.csv${qs({ ...params })}`)} /></div>
          <div><b style={{ fontSize: 13 }}>All open vulnerabilities</b><div style={{ fontSize: 12, color: "var(--color-text-quaternary)", margin: "2px 0 6px" }}>One row per asset with every plugin to remediate; one file per estate (a zip when several are selected).</div>
            <DownloadButton label="Download vulnerability lists" run={() => vmDownload(`/exports/vulnerabilities${qs({ subdivision: params.subdivision })}`, { estates: params.estates, host_type: params.host_type })} /></div>
        </div>
      </Card>
    </>
  );
}
