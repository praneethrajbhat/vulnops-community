"use client";
// Settings -> Organisation & Client Management (superadmins only; the API enforces it).
// Organisations expand to their client estates; each row has a checkbox and its own
// actions. Archive / Restore are reversible. Delete permanently is two stages:
// 1) impact preview (counts, blockers), 2) typed confirmation, after which the
// server takes and verifies a backup before deleting anything.
import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, Archive, ChevronDown, ChevronRight, RefreshCw, RotateCcw, Trash2 } from "lucide-react";

type Estate = { id: string; code: string; name: string; color: string; is_active: boolean; archived_at: string | null; uploads: number; memberships: number };
type Org = { id: string; name: string; slug: string; is_active: boolean; archived_at: string | null; users: number; vm: boolean; is_current: boolean; estates: Estate[] };
type Listing = { current_tenant_id: string | null; organisations: Org[] };
type Counts = { tables: Record<string, number>; categories: Record<string, { label: string; count: number }>; users: number; memberships: number; files: number };
type Preview = { targets: { tenants: { id: string; name: string; estates: string[] }[]; estates: { id: string; code: string; name: string; tenant_name: string }[] };
  counts: Counts; confirm_text: string; includes_own_organisation: boolean; blockers: string[]; token: string; expires_at: number; warning: string };
type AuditRow = { id: string; at: string; actor_email: string; action: string; outcome: string; targets: Preview["targets"]; counts: Record<string, number>; detail: Record<string, unknown> };
type Sel = { tenant_ids: string[]; estates: { id: string; tenant_id: string }[] };

const API = "/api/platform/organisations";
async function call<T>(path: string, body?: unknown): Promise<T> {
  const t = localStorage.getItem("vulnops_token");
  const r = await fetch(`${API}${path}`, { method: body === undefined ? "GET" : "POST",
    headers: { Authorization: `Bearer ${t}`, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof d.detail === "string" ? d.detail : `Request failed (${r.status})`);
  return d as T;
}
const fmt = (d?: string | null) => (d ? new Date(d).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "");

function Status({ archived, active, current }: { archived: string | null; active?: boolean; current?: boolean }) {
  return <span style={{ display: "inline-flex", gap: 6, flexWrap: "wrap" }}>
    {archived ? <span className="om-pill om-arch">Archived {fmt(archived).split(",")[0]}</span>
      : active === false ? <span className="om-pill">Inactive</span> : <span className="om-pill om-ok">Active</span>}
    {current && <span className="om-pill om-cur">Your organisation</span>}
  </span>;
}

export default function OrgManagement() {
  const [data, setData] = useState<Listing | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [tick, setTick] = useState<{ orgs: Set<string>; estates: Set<string> }>({ orgs: new Set(), estates: new Set() });
  const [audit, setAudit] = useState<AuditRow[] | null>(null);
  const [dialog, setDialog] = useState<null | { kind: "archive" | "delete"; sel: Sel }>(null);

  const load = useCallback(async () => {
    try { setData(await call<Listing>("")); setErr(null); } catch (e) { setErr((e as Error).message); }
    call<AuditRow[]>("/audit").then(setAudit).catch(() => {});
  }, []);
  useEffect(() => { const t = setTimeout(load, 0); return () => clearTimeout(t); }, [load]);

  const estateOrg = useMemo(() => {
    const m: Record<string, string> = {};
    for (const o of data?.organisations || []) for (const e of o.estates) m[e.id] = o.id;
    return m;
  }, [data]);
  const selection = (orgs: Set<string>, estates: Set<string>): Sel => ({
    tenant_ids: Array.from(orgs), estates: Array.from(estates).filter(id => !orgs.has(estateOrg[id])).map(id => ({ id, tenant_id: estateOrg[id] })) });
  const ticked = selection(tick.orgs, tick.estates);
  const nTicked = ticked.tenant_ids.length + ticked.estates.length;
  const flip = (kind: "orgs" | "estates", id: string) => setTick(t => { const s = new Set(t[kind]); if (s.has(id)) s.delete(id); else s.add(id); return { ...t, [kind]: s }; });
  const allOrgs = data?.organisations || [];
  const allTicked = allOrgs.length > 0 && allOrgs.every(o => tick.orgs.has(o.id));

  const restore = async (sel: Sel) => {
    setMsg(null); setErr(null);
    try { const r = await call<{ changed: { tenants: number; estates: number } }>("/restore", sel);
      setMsg(`Restored ${r.changed.tenants} organisation(s) and ${r.changed.estates} client estate(s).`); clear(); await load(); }
    catch (e) { setErr((e as Error).message); }
  };
  const clear = () => setTick({ orgs: new Set(), estates: new Set() });
  const done = async (text: string) => { setDialog(null); setMsg(text); clear(); await load(); };

  return (
    <div className="om">
      <style>{CSS}</style>
      <div className="card" style={{ marginBottom: "1.25rem" }}>
        <div style={{ display: "flex", justifyContent: "space-between", gap: 12, flexWrap: "wrap", alignItems: "flex-start", marginBottom: 12 }}>
          <div>
            <h2 className="om-h2">Organisation &amp; Client Management</h2>
            <p className="om-sub">Organisations (tenants) and the client estates inside them. Archive is reversible; permanent deletion previews its impact, needs typed confirmation and takes a verified backup first.</p>
          </div>
          <button type="button" className="om-btn" onClick={load} aria-label="Refresh"><RefreshCw size={13} /> Refresh</button>
        </div>
        {err && <div role="alert" className="om-alert om-danger"><AlertTriangle size={14} /> {err}</div>}
        {msg && <div role="status" className="om-alert om-success">{msg}</div>}
        <div className="om-bar" role="toolbar" aria-label="Bulk actions">
          <b>{nTicked ? `${nTicked} selected` : "Nothing selected"}</b>
          <button type="button" className="om-btn" disabled={!nTicked} onClick={() => setDialog({ kind: "archive", sel: ticked })}><Archive size={13} /> Archive</button>
          <button type="button" className="om-btn" disabled={!nTicked} onClick={() => restore(ticked)}><RotateCcw size={13} /> Restore archived</button>
          <button type="button" className="om-btn om-btn-danger" disabled={!nTicked} onClick={() => setDialog({ kind: "delete", sel: ticked })}><Trash2 size={13} /> Delete permanently…</button>
          {nTicked > 0 && <button type="button" className="om-link" onClick={clear}>Clear selection</button>}
        </div>
        {!data ? <div className="om-sub" style={{ padding: 12 }}>Loading...</div> : (
          <div style={{ overflowX: "auto" }}>
            <table className="om-table" aria-label="Organisations and client estates">
              <thead><tr>
                <th style={{ width: 34 }}><input type="checkbox" aria-label="Select every organisation" checked={allTicked}
                  onChange={() => setTick(t => ({ ...t, orgs: allTicked ? new Set() : new Set(allOrgs.map(o => o.id)) }))} /></th>
                <th>Organisation / client estate</th><th>Status</th><th>Users</th><th>Client estates</th><th>Saved uploads</th><th style={{ textAlign: "right" }}>Actions</th>
              </tr></thead>
              <tbody>
                {allOrgs.map(o => {
                  const isOpen = open.has(o.id);
                  const one: Sel = { tenant_ids: [o.id], estates: [] };
                  return (
                    <Fragment key={o.id}>
                      <tr className="om-org">
                        <td><input type="checkbox" aria-label={`Select organisation ${o.name}`} checked={tick.orgs.has(o.id)} onChange={() => flip("orgs", o.id)} /></td>
                        <td>
                          <button type="button" className="om-exp" aria-expanded={isOpen} aria-label={`${isOpen ? "Collapse" : "Expand"} ${o.name}`}
                            onClick={() => setOpen(s => { const n = new Set(s); if (n.has(o.id)) n.delete(o.id); else n.add(o.id); return n; })}>
                            {isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</button>
                          <b>{o.name}</b> <span className="om-muted">{o.slug}</span>
                        </td>
                        <td><Status archived={o.archived_at} active={o.is_active} current={o.is_current} /></td>
                        <td>{o.users}</td><td>{o.estates.length}</td><td>{o.estates.reduce((a, e) => a + e.uploads, 0)}</td>
                        <td className="om-acts">
                          {o.archived_at ? <button type="button" className="om-btn" onClick={() => restore(one)}>Restore</button>
                            : <button type="button" className="om-btn" onClick={() => setDialog({ kind: "archive", sel: one })}>Archive</button>}
                          <button type="button" className="om-btn om-btn-danger" onClick={() => setDialog({ kind: "delete", sel: one })} aria-label={`Delete ${o.name} permanently`}>Delete…</button>
                        </td>
                      </tr>
                      {isOpen && (o.estates.length ? o.estates.map(e => {
                        const es: Sel = { tenant_ids: [], estates: [{ id: e.id, tenant_id: o.id }] };
                        return (
                          <tr key={e.id} className="om-est">
                            <td><input type="checkbox" aria-label={`Select client estate ${e.code} ${e.name}`} checked={tick.orgs.has(o.id) || tick.estates.has(e.id)}
                              disabled={tick.orgs.has(o.id)} onChange={() => flip("estates", e.id)} /></td>
                            <td style={{ paddingLeft: 42 }}><span className="om-code" style={{ ["--c" as string]: e.color }}>{e.code}</span> {e.name}</td>
                            <td><Status archived={e.archived_at} active={e.is_active} /></td>
                            <td className="om-muted">{e.memberships ? `${e.memberships} access` : ""}</td><td /><td>{e.uploads}</td>
                            <td className="om-acts">
                              {e.archived_at ? <button type="button" className="om-btn" onClick={() => restore(es)}>Restore</button>
                                : <button type="button" className="om-btn" onClick={() => setDialog({ kind: "archive", sel: es })}>Archive</button>}
                              <button type="button" className="om-btn om-btn-danger" onClick={() => setDialog({ kind: "delete", sel: es })} aria-label={`Delete ${e.code} permanently`}>Delete…</button>
                            </td>
                          </tr>);
                      }) : <tr className="om-est"><td /><td colSpan={6} className="om-muted" style={{ paddingLeft: 42 }}>No client estates.</td></tr>)}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <details className="card om-audit">
        <summary>Recent administration activity</summary>
        {!audit?.length ? <p className="om-sub">Nothing recorded yet.</p> : (
          <div style={{ overflowX: "auto" }}><table className="om-table"><thead><tr><th>When</th><th>Who</th><th>Action</th><th>Outcome</th><th>Targets</th><th>Rows</th></tr></thead><tbody>
            {audit.map(a => <tr key={a.id}><td>{fmt(a.at)}</td><td>{a.actor_email}</td><td>{a.action}</td><td>{a.outcome}</td>
              <td>{[...(a.targets?.tenants || []).map(t => t.name), ...(a.targets?.estates || []).map(e => `${e.code} (${e.tenant_name})`)].join(", ")}</td>
              <td>{Object.values(a.counts || {}).reduce((x: number, y) => x + (typeof y === "number" ? y : 0), 0).toLocaleString()}</td></tr>)}
          </tbody></table></div>)}
      </details>
      {dialog?.kind === "archive" && <ArchiveDialog sel={dialog.sel} current={data?.current_tenant_id || null} orgs={allOrgs}
        onClose={() => setDialog(null)} onDone={done} />}
      {dialog?.kind === "delete" && <DeleteDialog sel={dialog.sel} onClose={() => setDialog(null)} onDone={done} />}
    </div>
  );
}

function Modal({ title, onClose, children, danger }: { title: string; onClose: () => void; children: React.ReactNode; danger?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.querySelector<HTMLElement>("input, button")?.focus();
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <div className="om-overlay" onMouseDown={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div ref={ref} role="dialog" aria-modal="true" aria-label={title} className={`om-modal${danger ? " danger" : ""}`}>
        <h3 className="om-h3">{title}</h3>
        {children}
      </div>
    </div>
  );
}

function Targets({ t }: { t: Preview["targets"] }) {
  return <ul className="om-list">
    {t.tenants.map(x => <li key={x.id}>Organisation <b>{x.name}</b>{x.estates.length ? ` with its client estates ${x.estates.join(", ")}` : ""}</li>)}
    {t.estates.map(x => <li key={x.id}>Client estate <b>{x.code}</b> {x.name} <span className="om-muted">in {x.tenant_name}</span></li>)}
  </ul>;
}

function ArchiveDialog({ sel, current, orgs, onClose, onDone }: { sel: Sel; current: string | null; orgs: Org[]; onClose: () => void; onDone: (m: string) => void }) {
  const own = !!current && sel.tenant_ids.includes(current);
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const names = [...sel.tenant_ids.map(id => orgs.find(o => o.id === id)?.name),
    ...sel.estates.map(e => { const o = orgs.find(x => x.id === e.tenant_id); const es = o?.estates.find(x => x.id === e.id); return es ? `${es.code} (${o?.name})` : ""; })];
  const go = async () => {
    setBusy(true); setErr(null);
    try { const r = await call<{ changed: { tenants: number; estates: number } }>("/archive", { ...sel, confirm_own_organisation: ack });
      onDone(`Archived ${r.changed.tenants} organisation(s) and ${r.changed.estates} client estate(s). Restore brings them back unchanged.`); }
    catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };
  return (
    <Modal title="Archive the selection" onClose={onClose}>
      <p className="om-sub">Archiving keeps every record. Archived client estates disappear from the Vulnerability Manager; users of an archived organisation cannot sign in. Restore reverses it.</p>
      <ul className="om-list">{names.map((n, i) => <li key={i}>{n}</li>)}</ul>
      {own && <label className="om-ack"><input type="checkbox" checked={ack} onChange={e => setAck(e.target.checked)} /> I understand this archives my own organisation, and its users (including me) will be signed out.</label>}
      {err && <div role="alert" className="om-alert om-danger">{err}</div>}
      <div className="om-actions">
        <button type="button" className="om-btn" onClick={onClose}>Cancel</button>
        <button type="button" className="om-btn om-btn-primary" disabled={busy || (own && !ack)} onClick={go}>{busy ? "Archiving..." : "Archive"}</button>
      </div>
    </Modal>
  );
}

function DeleteDialog({ sel, onClose, onDone }: { sel: Sel; onClose: () => void; onDone: (m: string) => void }) {
  const [stage, setStage] = useState<1 | 2>(1);
  const [ack, setAck] = useState(false);
  const [p, setP] = useState<Preview | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const fetchPreview = useCallback(async (own: boolean) => {
    setErr(null); setP(null);
    try { setP(await call<Preview>("/preview", { ...sel, confirm_own_organisation: own })); } catch (e) { setErr((e as Error).message); }
  }, [sel]);
  useEffect(() => { const t = setTimeout(() => fetchPreview(false), 0); return () => clearTimeout(t); }, [fetchPreview]);
  const del = async () => {
    if (!p) return;
    setBusy(true); setErr(null);
    try {
      const r = await call<{ deleted: Record<string, number>; files_removed: number; file_errors: { path: string; error: string }[]; backup: { path: string } }>(
        "/delete", { ...sel, confirm_own_organisation: ack, token: p.token, confirm_text: typed });
      const rows = Object.values(r.deleted).reduce((a, b) => a + b, 0);
      onDone(`Deleted permanently: ${rows.toLocaleString()} database rows, ${r.files_removed} file(s).` +
        (r.file_errors.length ? ` ${r.file_errors.length} file(s) could not be removed and are listed in the activity log.` : "") +
        ` Backup taken first: ${r.backup.path}.`);
    } catch (e) { setErr((e as Error).message); setBusy(false); }
  };
  const cats = p ? Object.entries(p.counts.categories).filter(([k]) => k !== "users") : [];
  return (
    <Modal title={stage === 1 ? "Delete permanently: step 1 of 2, impact" : "Delete permanently: step 2 of 2, confirm"} onClose={onClose} danger>
      {err && <div role="alert" className="om-alert om-danger"><AlertTriangle size={14} /> {err}</div>}
      {!p ? !err && <p className="om-sub">Counting the affected records...</p> : <>
        <Targets t={p.targets} />
        {stage === 1 && <>
          <table className="om-table om-impact" aria-label="Affected data"><tbody>
            <tr><td>Users</td><td>{p.counts.users.toLocaleString()}</td></tr>
            <tr><td>Estate access memberships</td><td>{p.counts.memberships.toLocaleString()}</td></tr>
            {cats.map(([k, c]) => <tr key={k}><td>{c.label}</td><td>{c.count.toLocaleString()}</td></tr>)}
            <tr><td>Files on the server (scripts, note images, upload files, staging)</td><td>{p.counts.files.toLocaleString()}</td></tr>
          </tbody></table>
          <details className="om-sub"><summary>Breakdown by table</summary>
            <ul className="om-list">{Object.entries(p.counts.tables).map(([t, n]) => <li key={t}><code>{t}</code>: {n.toLocaleString()}</li>)}</ul></details>
          {p.includes_own_organisation && <label className="om-ack"><input type="checkbox" checked={ack}
            onChange={e => { setAck(e.target.checked); fetchPreview(e.target.checked); }} /> I understand this deletes my own organisation.</label>}
          {p.blockers.length > 0 && <div role="alert" className="om-alert om-danger"><div>{p.blockers.map((b, i) => <div key={i}>{b}</div>)}</div></div>}
          <div className="om-actions">
            <button type="button" className="om-btn" onClick={onClose}>Cancel</button>
            <button type="button" className="om-btn om-btn-danger" disabled={p.blockers.length > 0} onClick={() => setStage(2)}>Continue</button>
          </div>
        </>}
        {stage === 2 && <>
          <div className="om-alert om-danger om-big" role="alert"><AlertTriangle size={18} />
            <div><b>{p.warning}</b><div>A full database backup is taken and verified before anything is deleted; if that fails, nothing is deleted.</div></div></div>
          <label className="om-type"><span>Type <code>{p.confirm_text}</code> to confirm</span>
            <input value={typed} onChange={e => setTyped(e.target.value)} autoComplete="off" spellCheck={false} aria-label="Confirmation text" />
          </label>
          <div className="om-actions">
            <button type="button" className="om-btn" onClick={() => setStage(1)} disabled={busy}>Back</button>
            <button type="button" className="om-btn" onClick={onClose} disabled={busy}>Cancel</button>
            <button type="button" className="om-btn om-btn-danger om-solid" disabled={busy || typed !== p.confirm_text} onClick={del}>
              {busy ? "Backing up, then deleting..." : "Delete permanently"}</button>
          </div>
        </>}
      </>}
    </Modal>
  );
}

const CSS = `
.om, .om-overlay { font-family: var(--font-body), "IBM Plex Sans", system-ui, -apple-system, "Segoe UI", sans-serif; }
.om code, .om-overlay code { font-family: var(--font-mono), ui-monospace, monospace; padding: 1px 5px; border-radius: 4px; background: var(--surface-muted); }
.om-h2 { font-family: var(--font-display); font-size: 1rem; font-weight: 600; color: var(--text-primary); margin: 0; }
.om-h3 { font-size: 1rem; font-weight: 700; color: var(--text-primary); margin: 0 0 0.75rem; }
.om-sub { font-size: 0.78rem; color: var(--text-muted); margin: 0.25rem 0 0; }
.om-muted { color: var(--text-muted); font-size: 0.75rem; }
.om-bar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; padding: 8px 10px; margin-bottom: 10px; border-radius: 8px; background: var(--surface-muted); font-size: 0.8rem; }
.om-btn { display: inline-flex; align-items: center; gap: 5px; padding: 5px 10px; border-radius: 6px; font-size: 0.78rem; font-weight: 600; cursor: pointer;
  background: var(--surface-card); color: var(--text-primary); border: 1px solid var(--border-2); white-space: nowrap; }
.om-btn:disabled { opacity: 0.45; cursor: not-allowed; }
.om-btn:not(:disabled):hover { border-color: var(--accent-primary); }
.om-btn-primary { background: var(--accent-primary); color: #fff; border-color: var(--accent-primary); }
.om-btn-danger { color: var(--danger); border-color: color-mix(in srgb, var(--danger) 45%, transparent); }
.om-btn-danger.om-solid:not(:disabled) { background: var(--danger); color: #fff; }
.om-link { border: none; background: none; color: var(--accent-primary); cursor: pointer; font-size: 0.78rem; }
.om-table { width: 100%; border-collapse: collapse; font-size: 0.8rem; }
.om-table th { text-align: left; font-size: 0.66rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-muted); padding: 6px 8px; border-bottom: 1px solid var(--border-2); white-space: nowrap; }
.om-table td { padding: 7px 8px; border-bottom: 1px solid var(--border-1, var(--border-2)); vertical-align: middle; color: var(--text-primary); }
.om-org td { background: var(--surface-card); }
.om-est td { background: var(--surface-muted); }
.om-acts { text-align: right; white-space: nowrap; } .om-acts .om-btn { margin-left: 6px; }
.om-exp { border: none; background: none; cursor: pointer; color: var(--text-muted); vertical-align: middle; padding: 2px 4px 2px 0; }
.om-pill { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 0.68rem; font-weight: 700; background: var(--surface-muted); color: var(--text-secondary); border: 1px solid var(--border-2); }
.om-ok { color: var(--success); } .om-arch { color: var(--warning); } .om-cur { color: var(--accent-primary); }
.om-code { display: inline-block; padding: 0 6px; border-radius: 4px; font-size: 0.7rem; font-weight: 700; color: #fff; background: var(--c, #64748b); }
.om-alert { display: flex; gap: 8px; align-items: flex-start; padding: 8px 12px; border-radius: 8px; font-size: 0.8rem; margin: 8px 0; }
.om-danger { background: rgba(220,38,38,0.08); border: 1px solid rgba(220,38,38,0.35); color: var(--danger); }
.om-success { background: rgba(45,212,160,0.1); border: 1px solid rgba(45,212,160,0.35); color: var(--success); }
.om-big { font-size: 0.85rem; padding: 12px 14px; }
.om-overlay { position: fixed; inset: 0; background: rgba(0,0,0,0.55); z-index: 300; display: flex; align-items: flex-start; justify-content: center; padding: 6vh 16px; overflow-y: auto; }
.om-modal { width: min(640px, 100%); background: var(--surface-card); border: 1px solid var(--border-2); border-radius: 12px; padding: 18px 20px; box-shadow: 0 25px 50px rgba(0,0,0,0.35); }
.om-modal.danger { border-top: 4px solid var(--danger); }
.om-list { margin: 6px 0 10px; padding-left: 18px; font-size: 0.82rem; color: var(--text-primary); display: grid; gap: 3px; }
.om-impact td:last-child { text-align: right; font-variant-numeric: tabular-nums; font-weight: 700; }
.om-ack { display: flex; gap: 8px; align-items: flex-start; font-size: 0.8rem; color: var(--text-primary); margin: 8px 0; }
.om-type { display: grid; gap: 6px; font-size: 0.82rem; color: var(--text-primary); margin: 10px 0; }
.om-type input { padding: 8px 10px; border-radius: 6px; border: 1px solid var(--border-2); background: var(--surface-app); color: var(--text-primary); font-family: var(--font-mono); }
.om-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 12px; flex-wrap: wrap; }
.om-audit > summary { cursor: pointer; font-weight: 600; font-size: 0.85rem; color: var(--text-primary); }
`;
