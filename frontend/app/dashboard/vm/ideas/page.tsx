"use client";
// Shared ideas board (spec 8.2): add, edit, status, owner; every change logged.
import { useState } from "react";
import { errMsg } from "@/lib/vmTypes";
import { vmDelete, vmGet, vmPatch, vmPost } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import { Card, ConfirmButton, Empty, ErrorBox, Loading, btn, input, fmtDate } from "@/components/vm/ui";

type Idea = { id: string; n: number; title: string; body: string | null; status: string; owner_id: string | null; owner: string | null; created_by: string | null; created_at: string; updated_at: string; can_delete: boolean };
type Board = { items: Idea[]; statuses: string[]; people: { id: string; name: string }[] };

function IdeaCard({ idea, board, onChange }: { idea: Idea; board: Board; onChange: () => void }) {
  const [edit, setEdit] = useState(false);
  const [title, setTitle] = useState(idea.title);
  const [body, setBody] = useState(idea.body || "");
  const [log, setLog] = useState<{ at: string; by: string | null; what: string }[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const patch = async (data: Record<string, unknown>) => {
    setErr(null);
    try { await vmPatch(`/ideas/${idea.id}`, data); setEdit(false); setLog(null); onChange(); } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <div style={{ border: "1px solid var(--color-border-secondary)", borderRadius: 10, padding: 12, marginBottom: 10 }}>
      <ErrorBox error={err} />
      {edit ? (
        <form onSubmit={e => { e.preventDefault(); patch({ title, body }); }} style={{ display: "grid", gap: 6 }}>
          <input aria-label="Title" value={title} onChange={e => setTitle(e.target.value)} style={input} maxLength={200} required />
          <textarea aria-label="Details" value={body} onChange={e => setBody(e.target.value)} style={{ ...input, minHeight: 70 }} maxLength={5000} />
          <div style={{ display: "flex", gap: 6 }}><button type="submit" style={btn("primary")}>Save</button><button type="button" style={btn()} onClick={() => setEdit(false)}>Cancel</button></div>
        </form>
      ) : (
        <>
          <div style={{ display: "flex", gap: 8, alignItems: "baseline", flexWrap: "wrap" }}>
            <b style={{ fontSize: 14 }}>#{idea.n} {idea.title}</b>
            <span style={{ fontSize: 12, color: "var(--color-text-quaternary)" }}>by {idea.created_by || "unknown"}, {fmtDate(idea.created_at)}</span>
          </div>
          {idea.body && <p style={{ fontSize: 13, margin: "6px 0", whiteSpace: "pre-wrap" }}>{idea.body}</p>}
        </>
      )}
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", marginTop: 6 }}>
        <select aria-label="Status" value={idea.status} onChange={e => patch({ status: e.target.value })} style={input}>{board.statuses.map(s => <option key={s}>{s}</option>)}</select>
        <select aria-label="Owner" value={idea.owner_id || ""} onChange={e => patch({ owner_id: e.target.value || null })} style={input}>
          <option value="">No owner</option>{board.people.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
        {!edit && <button type="button" style={btn()} onClick={() => setEdit(true)}>Edit</button>}
        <button type="button" style={btn()} onClick={async () => { if (log) { setLog(null); return; } try { setLog((await vmGet<{ log: { at: string; by: string | null; what: string }[] }>(`/ideas/${idea.id}/history`)).log); } catch (e) { setErr(errMsg(e)); } }}>{log ? "Hide history" : "History"}</button>
        {idea.can_delete && <ConfirmButton label="Delete" onConfirm={async () => { try { await vmDelete(`/ideas/${idea.id}`); onChange(); } catch (e) { setErr(errMsg(e)); } }} />}
      </div>
      {log && <div style={{ marginTop: 8 }}>{log.map((l, i) => <div key={i} style={{ fontSize: 12, color: "var(--color-text-tertiary)" }}>{fmtDate(l.at)} {l.by}: {l.what}</div>)}</div>}
    </div>
  );
}

export default function IdeasPage() {
  const { data, error, reload } = useVmData<Board>("/ideas");
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [status, setStatus] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const add = async () => {
    setErr(null);
    try { await vmPost("/ideas", { title, body }); setTitle(""); setBody(""); reload(); } catch (e) { setErr(errMsg(e)); }
  };
  const items = (data?.items || []).filter(i => !status || i.status === status);
  return (
    <>
      <h1 style={{ fontSize: 20, fontWeight: 700, margin: "0 0 12px" }}>Got an idea?</h1>
      <Card title="Add an idea">
        <ErrorBox error={err} />
        <form onSubmit={e => { e.preventDefault(); add(); }} style={{ display: "grid", gap: 8, maxWidth: 680 }}>
          <input aria-label="Idea title" placeholder="A short title" value={title} onChange={e => setTitle(e.target.value)} style={input} maxLength={200} required />
          <textarea aria-label="Idea details" placeholder="What would help, and why (optional)" value={body} onChange={e => setBody(e.target.value)} style={{ ...input, minHeight: 70 }} maxLength={5000} />
          <div><button type="submit" style={btn("primary")} disabled={!title.trim()}>Add idea</button></div>
        </form>
      </Card>
      <ErrorBox error={error} />
      {!data ? <Loading /> : (
        <Card title={`${items.length} idea${items.length === 1 ? "" : "s"}`} actions={
          <select aria-label="Filter by status" value={status} onChange={e => setStatus(e.target.value)} style={input}><option value="">All statuses</option>{data.statuses.map(s => <option key={s}>{s}</option>)}</select>}>
          {!items.length ? <Empty>No ideas yet. Add the first one above; everyone in your organisation can see and comment on the board.</Empty>
            : items.map(i => <IdeaCard key={i.id + i.updated_at} idea={i} board={data} onChange={reload} />)}
        </Card>
      )}
    </>
  );
}
