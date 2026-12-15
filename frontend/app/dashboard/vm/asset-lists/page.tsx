"use client";
// Asset remediation lists (spec 8.2, Addendum 2 §8): per estate, severities, Tenable ages, list tick boxes.
import { useState } from "react";
import { qs, vmDownload } from "@/lib/vmApi";
import { useVm } from "@/components/vm/VmContext";
import { Card, DownloadButton } from "@/components/vm/ui";

const LISTS: [string, string, string][] = [
  ["high_priority", "High Priority", "The 20 assets with the most findings high priority."],
  ["high_impact", "High Impact", "The 30 assets with more than 5 open findings (in the ticked ages), most first."],
  ["it_team", "Sent to IT team", "Assets with open findings of vulnerabilities handed to the client IT team (ignores age). Downloads as its own file."],
];
const SEVS = ["Critical", "High", "Medium", "Low"];
const AGES = ["90+ Days", "61-90", "31-60", "15-30", "8-14", "0-7"];
const flip = (v: string[], s: string) => v.includes(s) ? v.filter(x => x !== s) : [...v, s];
const box = { border: "none", padding: 0, margin: 0, fontSize: 13 } as const;

export default function AssetListsPage() {
  const { params, filters, me } = useVm();
  const [lists, setLists] = useState<string[]>(["high_priority", "high_impact"]);
  const [sevs, setSevs] = useState<string[]>(["Critical", "High"]);
  const [ages, setAges] = useState<string[]>(AGES);
  const [picked, setPicked] = useState<string[] | null>(null);
  const [selectedTypes, setSelectedTypes] = useState(["S", "D", "O"]);
  const available = me.estates.filter(e => !filters.estates.length || filters.estates.includes(e.code));
  const chosen = available.filter(e => picked === null || picked.includes(e.code)).map(e => e.code);
  const types = [["S", "Servers"], ["D", "Desktops"], ["O", "Others"]].filter(([id]) => !params.host_type || params.host_type === id);
  const activeTypes = types.map(([id]) => id).filter(id => selectedTypes.includes(id));
  const n = chosen.length;
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Asset remediation lists</h1>
      <Card title="Excel lists for the client">
        <div style={{ display: "grid", gap: 12, maxWidth: 640 }}>
          <fieldset style={box}><legend>Files for</legend>{available.map(e => <label key={e.code} style={{ marginRight: 12 }}>
            <input type="checkbox" checked={chosen.includes(e.code)} onChange={() => setPicked(flip(chosen, e.code))} /> {e.code}
          </label>)}</fieldset>
          <fieldset style={box}><legend>Asset type</legend>{types.map(([id, name]) => <label key={id} style={{ marginRight: 12 }}>
            <input type="checkbox" checked={activeTypes.includes(id)} onChange={() => setSelectedTypes(value => flip(value, id))} /> {name}
          </label>)}</fieldset>
          <fieldset style={box}><legend style={{ marginBottom: 4 }}>List</legend>
            {LISTS.map(([v, l, d]) => <label key={v} title={d} style={{ display: "block", marginBottom: 4 }}>
              <input type="checkbox" checked={lists.includes(v)} onChange={() => setLists(x => flip(x, v))} /> {l}
              <span style={{ fontSize: 12, color: "var(--color-text-quaternary)" }}> · {d}</span></label>)}
          </fieldset>
          <fieldset style={box}><legend style={{ marginBottom: 4 }}>Severities</legend>
            {SEVS.map(s => <label key={s} style={{ marginRight: 12 }}><input type="checkbox" checked={sevs.includes(s)} onChange={() => setSevs(v => flip(v, s))} /> {s}</label>)}
          </fieldset>
          <fieldset style={box}><legend style={{ marginBottom: 4 }}>Age (days since first seen; High Priority and High Impact only)</legend>
            {AGES.map(a => <label key={a} style={{ marginRight: 12 }}><input type="checkbox" checked={ages.includes(a)} onChange={() => setAges(v => flip(v, a))} /> {a.endsWith("Days") ? a : `${a} Days`}</label>)}
          </fieldset>
          <div style={{ fontSize: 12, color: "var(--color-text-quaternary)" }}>Uses the estates and asset type in the filter bar: one workbook per estate{n > 1 ? `, ${n} estates in one zip` : ""}. High Priority and High Impact share one file (a sheet each); Sent to IT team is its own file.</div>
          <div><DownloadButton primary label="Download" run={() => {
            if (!chosen.length || !activeTypes.length) return Promise.reject(new Error("Select an estate and asset type"));
            if (!lists.length) return Promise.reject(new Error("Tick at least one list"));
            if (!sevs.length) return Promise.reject(new Error("Choose at least one severity"));
            if (!ages.length) return Promise.reject(new Error("Tick at least one age"));
            return vmDownload(`/exports/asset-lists${qs({ subdivision: params.subdivision, estates: chosen.join(","), host_type: params.host_type, asset_types: activeTypes.join(","), lists: lists.join(","),
              severity: sevs.join(","), ages: ages.length === AGES.length ? undefined : ages.join(",") })}`);
          }} /></div>
        </div>
      </Card>
    </>
  );
}
