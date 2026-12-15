"use client";

import { useState } from "react";
import { useVm } from "./VmContext";
import { Card, ConfirmButton, ErrorBox, btn, input, table, td, th, TableWrap } from "./ui";
import { useVmData } from "@/lib/useVmData";
import { vmDelete, vmPut } from "@/lib/vmApi";
import { errMsg } from "@/lib/vmTypes";

type Correction = { asset_id: string; estate: string; original_name: string; ip: string | null;
  display_name: string | null; host_type: string | null; reason: string | null; writable: boolean };
const TYPES: Record<string, string> = { S: "Server", D: "Desktop", O: "Other" };

export default function AssetCorrections() {
  const { me } = useVm();
  const estates = me.estates.filter(estate => estate.writable);
  const { data, error, reload } = useVmData<{ corrections: Correction[] }>("/asset-corrections");
  const [failure, setFailure] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function apply(run: () => Promise<unknown>) {
    setBusy(true); setFailure(null);
    try { await run(); reload(); } catch (err) { setFailure(errMsg(err)); }
    finally { setBusy(false); }
  }

  return <Card title="Asset type corrections and names">
    <ErrorBox error={error || failure} />
    {estates.length > 0 && <form className="vmx-worklist-filters" onSubmit={event => {
      event.preventDefault();
      const fields = new FormData(event.currentTarget);
      void apply(() => vmPut("/asset-corrections", {
        estate_id: fields.get("estate_id"), device: fields.get("device"),
        display_name: fields.get("display_name") || undefined, host_type: fields.get("host_type") || undefined,
        reason: fields.get("reason") || undefined,
      }));
    }}>
      <label>Estate <select aria-label="Correction estate" name="estate_id" style={input}>
        {estates.map(estate => <option key={estate.id} value={estate.id}>{estate.code}</option>)}
      </select></label>
      <label>Device name or IP <input name="device" style={input} maxLength={255} required /></label>
      <label>Count as <select aria-label="Corrected asset type" name="host_type" style={input}>
        <option value="">Keep current type</option>{Object.entries(TYPES).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select></label>
      <label>Display name <input name="display_name" style={input} maxLength={255} /></label>
      <label>Reason <input name="reason" style={input} maxLength={500} /></label>
      <button type="submit" style={btn("primary")} disabled={busy}>Save correction</button>
    </form>}
    {data && <TableWrap><table style={table}>
      <thead><tr>{["Estate", "Scanner name", "IP", "Display name", "Corrected type", "Reason", "Actions"].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead>
      <tbody>{data.corrections.map(change => <tr key={change.asset_id}>
        {[change.estate, change.original_name, change.ip, change.display_name, TYPES[change.host_type || ""], change.reason]
          .map((value, i) => <td key={i} style={td}>{value || "—"}</td>)}
        <td style={td}>{change.writable && <>
          {change.display_name && <ConfirmButton label="Remove name" confirmLabel="Click again to remove name"
            onConfirm={() => apply(() => vmDelete(`/asset-corrections/${encodeURIComponent(change.asset_id)}/name`))} />}
          {change.host_type && <ConfirmButton label="Remove type" confirmLabel="Click again to remove type"
            onConfirm={() => apply(() => vmDelete(`/asset-corrections/${encodeURIComponent(change.asset_id)}/type`))} />}
        </>}</td>
      </tr>)}</tbody>
    </table></TableWrap>}
  </Card>;
}
