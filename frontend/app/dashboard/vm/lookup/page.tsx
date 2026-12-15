"use client";
import { LookupResult } from "@/lib/vmTypes";
import { useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { qs, searchHref, vmDownload, vmPut } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import { useVm } from "@/components/vm/VmContext";
import { Card, DownloadButton, ErrorBox, Loading, btn, input, EstateChip, fmtDate, table, th, td, TableWrap } from "@/components/vm/ui";

const MSL_FIELDS: [string, string][] = [["role", "Role"], ["service", "Service"], ["owner", "Owner"], ["business", "Business"], ["division", "Division"], ["domain", "Domain"], ["location", "Location"], ["pv", "Physical / virtual"], ["os", "OS"], ["ip", "IP"], ["patch", "Patch group"], ["backup", "Backup"], ["subscription", "Subscription"]];

function Notes({ device, initial }: { device: string; initial?: Record<string, string> }) {
  const [f, setF] = useState<Record<string, string>>(initial || {});
  const [msg, setMsg] = useState("");
  return (
    <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
      {["owner", "ip", "notes"].map(k => <input key={k} aria-label={k} placeholder={k} value={f[k] || ""} onChange={e => setF({ ...f, [k]: e.target.value })} style={input} />)}
      <button style={btn()} onClick={async () => { await vmPut(`/notes/${encodeURIComponent(device)}`, { fields: f }); setMsg("Saved"); }}>Save team notes</button> <span style={{ fontSize: 12 }}>{msg}</span>
    </div>
  );
}

type Dev = { key: string; name: string; estates: string[]; host_type: string | null; ip: string | null; fqdn: string | null; os: string | null; role: string | null; service: string | null; owner: string | null; sources: string[]; matched_on: string[]; asset_ids: Record<string, string> };
type Search = { query: string; total: number; exact: string | null; truncated: boolean; devices: Dev[] };

// Multi-field device search (Addendum 1): AND across words, OR across fields;
// an exact host name, IP or FQDN opens the full device card.
export default function LookupPage() {
  const sp = useSearchParams();
  const q = sp.get("q") || "";
  const { estateColor, params, me } = useVm();
  const [card, setCard] = useState<string | null>(null);
  const search = useVmData<{ searches: Search[] }>(q ? `/lookup/search${qs({ q, host_type: params.host_type })}` : null);
  const exact = search.data?.searches.filter(s => s.exact).map(s => s.exact as string) || [];
  const cardQ = card || (exact.length ? exact.join(",") : null);
  const { data, error, loading } = useVmData<{ results: LookupResult[] }>(cardQ ? `/lookup${qs({ q: cardQ })}` : null);
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Server lookup: {q}</h1>
      <ErrorBox error={search.error} />
      {search.loading && !search.data && <Loading text="Searching" />}
      {search.data && <div style={{ marginBottom: 12 }}><DownloadButton label="Download results (Excel)" run={() => vmDownload(`/exports/lookup${qs({ q, host_type: params.host_type })}`)} /></div>}
      {search.data?.searches.map(s => (
        <Card key={s.query} title={`"${s.query}": ${s.total} device${s.total === 1 ? "" : "s"}${s.truncated ? " (first 5,000 shown)" : ""}`} pad={false}>
          {!s.total ? <div style={{ padding: 16, fontSize: 13 }}>Nothing matches. Try fewer words, a shorter word, or * inside a word (for example gateway*).</div> : (
            <TableWrap><table style={table}><thead><tr>{["Device", "Tenant", "Type", "IP", "OS", "Role", "Service", "Owner", "Sources", "Matched on"].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
              {s.devices.slice(0, 500).map(d => <tr key={d.key} style={{ background: d.key === s.exact ? "var(--accent-primary-bg)" : undefined }}>
                <td style={td}><button type="button" onClick={() => setCard(d.name)} style={{ border: "none", background: "none", padding: 0, cursor: "pointer", color: "var(--accent-primary)", fontWeight: 600 }}>{d.name}</button>{d.fqdn && <div style={{ fontSize: 11, color: "var(--color-text-quaternary)" }}>{d.fqdn}</div>}</td>
                <td style={td}>{d.estates.map(c => <span key={c} style={{ marginRight: 4 }}>{d.asset_ids[c] ? <Link href={`/dashboard/vm/assets/${d.asset_ids[c]}`}><EstateChip code={c} color={estateColor(c)} /></Link> : <EstateChip code={c} color={estateColor(c)} />}</span>)}</td>
                <td style={td}>{d.host_type || "-"}</td><td style={td}>{d.ip || "-"}</td><td style={td}>{d.os || "-"}</td>
                <td style={td}>{d.role || "-"}</td><td style={td}>{d.service || "-"}</td><td style={td}>{d.owner || "-"}</td>
                <td style={{ ...td, fontSize: 12 }}>{d.sources.join(", ")}</td>
                <td style={{ ...td, fontSize: 12 }}>{d.matched_on.join(", ")}</td>
              </tr>)}
              {s.devices.length > 500 && <tr><td style={td} colSpan={10}>Showing 500 of {s.total}; download the Excel for all of them.</td></tr>}
            </tbody></table></TableWrap>
          )}
        </Card>
      ))}
      {cardQ && <h2 style={{ fontSize: 16, margin: "16px 0 8px" }}>Device card{exact.length && !card ? " (exact match)" : ""}</h2>}
      <ErrorBox error={error} />
      {loading && <Loading />}
      {data?.results.map((r) => <Card key={r.term} title={`${r.term}${r.match === "wildcard" ? " (no exact match; partial matches)" : ""}`}>
        {!r.servers.length && !r.aws.length && !r.tenable.length && <div style={{ fontSize: 13 }}>Nothing found.</div>}
        {r.servers.map((s, i) => <div key={i} style={{ marginBottom: 10 }}><b>Master Server List: {s.name}</b>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))", gap: 4, fontSize: 13 }}>{MSL_FIELDS.filter(([k]) => s[k]).map(([k, l]) => <div key={k}><span style={{ color: "var(--color-text-quaternary)" }}>{l}:</span> {s[k]}</div>)}</div></div>)}
        {r.aws.map((a, i) => <div key={i} style={{ fontSize: 13, marginBottom: 8 }}><b>AWS instance {a.name}</b>: {a.instance_id} - {a.state} - {a.instance_type} - {a.private_ip} - account {a.account} - {a.region} - launched {a.launch_time}</div>)}
        {r.client_decommissioned.length > 0 && <div style={{ fontSize: 13, color: "var(--sev-high-text)" }}>Listed as decommissioned by the client.</div>}
        {r.tenable.map((t) => <div key={t.asset_id} style={{ fontSize: 13, padding: "6px 0", borderTop: "1px solid var(--color-border-tertiary)" }}>
          <EstateChip code={t.estate_code} color={estateColor(t.estate_code)} /> <Link href={`/dashboard/vm/assets/${t.asset_id}`}>{t.name}</Link> {t.host_type} - {t.ipv4} - last upload {fmtDate(t.last_upload)}:
          {" "}{t.open} open ({Object.entries(t.open_by_class).filter(([, v]) => v).map(([k, v]) => `${k} ${v}`).join(", ") || "none"}), {t.high_priority} high priority
          {Object.keys(t.who_fixes).length > 0 && <> - fixed by {Object.entries(t.who_fixes).map(([k, v]) => `${k} (${v})`).join(", ")}</>}
          {t.exclusion && <span style={{ color: "var(--sev-high-text)" }}> - {t.exclusion.kind.replace("_", " ")} {fmtDate(t.exclusion.on)}</span>}
          <div style={{ display: "flex", gap: 12, marginTop: 2 }}>
            {t.open > 0 && <Link href={searchHref([{ field: "estate", op: "eq", value: t.estate_code }, { field: "asset", op: "contains", value: t.name }])}>Open findings ({t.open})</Link>}
            {!t.exclusion && me.estates.some(e => e.code === t.estate_code && e.writable) && <Link href={`/dashboard/vm/servers${qs({ keep: t.name, estate: t.estate_code })}#keep-out`}>Keep out of {t.estate_code}</Link>}
          </div>
        </div>)}
        <div style={{ marginTop: 10 }}><Notes device={r.term} initial={Object.values(r.notes)[0]} /></div>
      </Card>)}
    </>
  );
}
