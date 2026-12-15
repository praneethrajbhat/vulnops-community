"use client";

import { useState } from "react";
import { useVm } from "./VmContext";
import { Card, ErrorBox, btn, input } from "./ui";
import { qs, vmGet, vmPost, vmPut } from "@/lib/vmApi";
import { errMsg } from "@/lib/vmTypes";

type Draft = { subdivisions: { id: string; name: string; enabled: boolean }[];
  rules: { subdivision: string; kind: string; value: string }[] };

export default function SubdivisionSettings() {
  const { me } = useVm();
  const [estate, setEstate] = useState("");
  const [draft, setDraft] = useState<Draft>({ subdivisions: [], rules: [] });
  const [reviewed, setReviewed] = useState("");
  const [preview, setPreview] = useState("");
  const [inventorySearch, setInventorySearch] = useState("");
  const [inventory, setInventory] = useState<{ id: string; name: string; ip: string | null }[]>([]);
  const [error, setError] = useState("");
  const path = `/subdivisions/${encodeURIComponent(estate)}`;
  const snapshot = JSON.stringify(draft);

  async function load(value: string) {
    setEstate(""); setError(""); setPreview(""); setReviewed(""); setInventory([]); setInventorySearch("");
    if (!value) return;
    try {
      setDraft(await vmGet<Draft>(`/subdivisions/${encodeURIComponent(value)}`));
      setEstate(value);
    } catch (err) { setError(errMsg(err)); }
  }

  async function run(save: boolean) {
    setError("");
    try {
      if (save) {
        await vmPut(path, draft);
        setPreview("Subdivision configuration saved.");
        setReviewed("");
      } else {
        const result = await vmPost<unknown>(path + "/preview", draft);
        setPreview(JSON.stringify(result, null, 2));
        setReviewed(snapshot);
      }
    } catch (err) { setError(errMsg(err)); }
  }

  return <Card title="Reporting subdivisions">
    <ErrorBox error={error} />
    <select aria-label="Subdivision estate" value={estate} style={input} onChange={e => void load(e.target.value)}>
      <option value="">Choose an estate</option>
      {me.estates.map(e => <option key={e.id} value={e.id}>{e.name}</option>)}
    </select>
    {estate && <>
      {draft.subdivisions.map((division, i) => <div key={division.id}>
        <input aria-label={`Subdivision ${i + 1} name`} style={input} value={division.name} maxLength={100}
          onChange={e => setDraft({ ...draft, subdivisions: draft.subdivisions.map(d => d.id === division.id ? { ...d, name: e.target.value } : d) })} />
        <label><input type="checkbox" checked={division.enabled}
          onChange={e => setDraft({ ...draft, subdivisions: draft.subdivisions.map(d => d.id === division.id ? { ...d, enabled: e.target.checked } : d) })} /> Enabled</label>
      </div>)}
      <button type="button" style={btn()} onClick={() => setDraft({ ...draft, subdivisions: [...draft.subdivisions,
        { id: crypto.randomUUID(), name: "", enabled: true }] })}>Add subdivision</button>
      <div>
        <input value={inventorySearch} onChange={event => setInventorySearch(event.target.value)}
          style={input} aria-label="Inventory device name" />
        <button type="button" style={btn()} onClick={async () => {
          try { setInventory((await vmGet<{ items: typeof inventory }>(path + "/inventory" + qs({ q: inventorySearch }))).items); }
          catch (err) { setError(errMsg(err)); }
        }}>Find inventory entries</button>
        {inventory.length > 0 && <ul>{inventory.map(entry => <li key={entry.id}>
          {entry.name || entry.ip || entry.id}{entry.ip && entry.name ? ` · ${entry.ip}` : ""}
          <button type="button" disabled={!draft.subdivisions.length} style={btn()} onClick={() => setDraft({
            ...draft, rules: [...draft.rules, { subdivision: draft.subdivisions[0].id, kind: "inventory", value: entry.id }],
          })}>Add inventory rule</button>
        </li>)}</ul>}
      </div>
      {draft.rules.map((rule, i) => {
        const change = (patch: Partial<typeof rule>) => setDraft({ ...draft, rules: draft.rules.map((r, j) => j === i ? { ...r, ...patch } : r) });
        return <div key={i}>
          <select aria-label={`Rule ${i + 1} subdivision`} value={rule.subdivision} onChange={e => change({ subdivision: e.target.value })} style={input}>
            {draft.subdivisions.map(d => <option key={d.id} value={d.id}>{d.name}</option>)}
          </select>
          <select aria-label={`Rule ${i + 1} type`} value={rule.kind} onChange={e => change({ kind: e.target.value })} style={input}>
            {["exception", "asset", "inventory", "cidr", "dns", "hostname"].map(kind => <option key={kind}>{kind}</option>)}
          </select>
          <input aria-label={`Rule ${i + 1} value`} value={rule.value} onChange={e => change({ value: e.target.value })} maxLength={255} style={input} />
          <button type="button" style={btn()} onClick={() => setDraft({ ...draft, rules: draft.rules.filter((_, j) => j !== i) })}>Remove rule</button>
        </div>;
      })}
      <button type="button" disabled={!draft.subdivisions.length} style={btn()} onClick={() => setDraft({ ...draft, rules: [...draft.rules,
        { subdivision: draft.subdivisions[0].id, kind: "exception", value: "" }] })}>Add rule</button>
      <button type="button" style={btn()} onClick={() => void run(false)}>Preview classification</button>
      <button type="button" style={btn("primary")} disabled={snapshot !== reviewed} onClick={() => void run(true)}>Save subdivision rules</button>
      {preview && <pre style={{ overflow: "auto", maxHeight: 320 }}>{preview}</pre>}
    </>}
  </Card>;
}
