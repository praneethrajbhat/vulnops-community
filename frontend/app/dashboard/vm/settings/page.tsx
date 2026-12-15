"use client";
import SubdivisionSettings from "@/components/vm/SubdivisionSettings";
import BrandingSettings from "@/components/vm/BrandingSettings";
import { AppUser, errMsg } from "@/lib/vmTypes";
import { useEffect, useState } from "react";
import { vmGet, vmPatch, vmPut } from "@/lib/vmApi";
import { useVm, Estate } from "@/components/vm/VmContext";
import { Card, ErrorBox, btn, input, table, th, td, TableWrap, EstateChip } from "@/components/vm/ui";

export default function VmSettingsPage() {
  const { me } = useVm();
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [users, setUsers] = useState<Pick<AppUser, "id" | "email" | "full_name" | "role">[]>([]);
  const [userId, setUserId] = useState("");
  const [grants, setGrants] = useState<Record<string, string>>({});
  useEffect(() => {
    if (me.is_admin) vmGet<typeof users>("/access").then(setUsers).catch(e => setErr(errMsg(e)));
  }, [me.is_admin]);
  useEffect(() => {
    if (!userId) return;
    vmGet<{ grants: { estate_id: string; access: string }[] }>(`/access/${userId}`).then(r => setGrants(Object.fromEntries(r.grants.map((g) => [g.estate_id, g.access])))).catch(e => setErr(errMsg(e)));
  }, [userId]);
  if (!me.is_admin) return <ErrorBox error="Admin access required" />;
  const saveGrants = async () => {
    try { await vmPut(`/access/${userId}`, { grants: Object.entries(grants).filter(([, a]) => a).map(([estate_id, access]) => ({ estate_id, access })) }); setMsg("Access saved"); } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Estates and settings</h1>
      <ErrorBox error={err} />{msg && <div style={{ fontSize: 13, marginBottom: 8 }}>{msg}</div>}
      <Card title="Estates" pad={false}>
        <TableWrap><table style={table}><thead><tr>{["Code", "Name", "AssetOwner tags", "File name hints"].map(h => <th key={h} style={th}>{h}</th>)}</tr></thead><tbody>
          {me.estates.map(e => <EstateRow key={e.id} e={e} onErr={setErr} />)}
        </tbody></table></TableWrap>
      </Card>
      <BrandingSettings />
      <SubdivisionSettings />
      <Card title="Estate access per user">
        <p style={{ fontSize: 12, color: "var(--color-text-quaternary)", marginTop: 0 }}>A user with no grants sees every estate. Admins always see every estate.</p>
        <select aria-label="User" value={userId} onChange={e => setUserId(e.target.value)} style={input}><option value="">Choose a user...</option>{users.map(u => <option key={u.id} value={u.id}>{u.full_name || u.email} ({u.role})</option>)}</select>
        {userId && <div style={{ display: "grid", gap: 6, marginTop: 10 }}>
          {me.estates.map(e => <label key={e.id} style={{ fontSize: 13, display: "flex", gap: 8, alignItems: "center" }}><EstateChip code={e.code} color={e.color} />
            <select value={grants[e.id] || ""} onChange={ev => setGrants({ ...grants, [e.id]: ev.target.value })} style={input}><option value="">No grant</option><option value="read">Read</option><option value="write">Write</option></select></label>)}
          <button style={btn("primary")} onClick={saveGrants}>Save access</button>
        </div>}
      </Card>
    </>
  );
}

function EstateRow({ e, onErr }: { e: Estate & { asset_owner_tags?: string[]; filename_hints?: string[] }; onErr: (s: string) => void }) {
  const [tags, setTags] = useState((e.asset_owner_tags || []).join(", "));
  const [hints, setHints] = useState((e.filename_hints || []).join(", "));
  const save = async () => {
    try { await vmPatch(`/estates/${e.id}`, { asset_owner_tags: tags.split(",").map((s: string) => s.trim()).filter(Boolean), filename_hints: hints.split(",").map((s: string) => s.trim()).filter(Boolean) }); } catch (er) { onErr(errMsg(er)); }
  };
  return <tr><td style={td}><EstateChip code={e.code} color={e.color} /></td><td style={td}>{e.name}</td>
    <td style={td}><input aria-label={`${e.code} tags`} value={tags} onChange={ev => setTags(ev.target.value)} onBlur={save} style={input} /></td>
    <td style={td}><input aria-label={`${e.code} hints`} value={hints} onChange={ev => setHints(ev.target.value)} onBlur={save} style={input} /></td></tr>;
}
