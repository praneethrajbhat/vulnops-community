"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { useVm } from "@/components/vm/VmContext";
import { Card, ErrorBox, Loading, btn, input, fmtDate } from "@/components/vm/ui";
import { useVmData } from "@/lib/useVmData";
import { vmPatch, vmPost, vmPut } from "@/lib/vmApi";
import { errMsg } from "@/lib/vmTypes";

type Provider = "tenable" | "intune";
type Connection = { id: string; name: string; estate_id: string; provider: Provider; source_account: string;
  enabled: boolean; last_test_at: string | null; last_test_status: string | null;
  schedule_minutes: number | null; sync_supported: boolean; provider_mapping: { asset_owner?: string; device_prefix?: string; dedicated_directory?: boolean } };
const LABELS = { tenable: "Tenable Vulnerability Management", intune: "Microsoft Graph / Intune" };

function CredentialFields({ provider }: { provider: Provider }) {
  return provider === "tenable" ? <>
    <label>Access key <input type="password" name="access_key" style={input} autoComplete="new-password" required /></label>
    <label>Secret key <input type="password" name="secret_key" style={input} autoComplete="new-password" required /></label>
  </> : <>
    <label>Application ID <input name="client_id" style={input} required /></label>
    <label>Client secret <input type="password" name="client_secret" style={input} autoComplete="new-password" required /></label>
  </>;
}

function readCredentials(form: FormData, provider: Provider) {
  const names = provider === "tenable" ? ["access_key", "secret_key"] : ["client_id", "client_secret"];
  return Object.fromEntries(names.map(name => [name, String(form.get(name) || "")]));
}

type Job = { id: string; status: string; source: string; progress: number; attempt: number;
  created_at: string; error: string | null; result: Record<string, unknown> | null };

function ConnectionJobs({ conn, url }: { conn: Connection; url: string }) {
  const { data, error, reload } = useVmData<{ jobs: Job[] }>(`${url}/jobs`);
  const [busy, setBusy] = useState(false);
  const [schedule, setSchedule] = useState(String(conn.schedule_minutes ?? ""));
  const [ownerTag, setOwnerTag] = useState(conn.provider_mapping.asset_owner || "");
  const [devicePrefix, setDevicePrefix] = useState(conn.provider_mapping.device_prefix || "");
  const [dedicated, setDedicated] = useState(!!conn.provider_mapping.dedicated_directory);
  const mapped = conn.provider === "tenable" ? !!conn.provider_mapping.asset_owner :
    !!conn.provider_mapping.device_prefix || !!conn.provider_mapping.dedicated_directory;
  const [failure, setFailure] = useState<string | null>(null);
  const change = async (run: () => Promise<unknown>) => {
    setBusy(true); setFailure(null);
    try { await run(); reload(); }
    catch (err) { setFailure(errMsg(err)); }
    finally { setBusy(false); }
  };
  return <section aria-label={`Synchronization for ${conn.name}`}>
    <div className="vmx-worklist-filters">
      <button type="button" style={btn()} disabled={busy || !conn.enabled || !conn.sync_supported || !mapped} onClick={() =>
        change(() => vmPost(`${url}/sync`, { idempotency_key: crypto.randomUUID() }))}>Sync now</button>
      <button type="button" style={btn()} onClick={reload}>Refresh job history</button>
      {!conn.sync_supported && <span>Sync connector unavailable</span>}
      {conn.sync_supported && <form onSubmit={event => {
        event.preventDefault();
        void change(() => vmPut(`${url}/schedule`, { minutes: schedule ? Number(schedule) : null }));
      }}>
        <label>Sync interval in minutes <input type="number" min={60} max={10080} value={schedule} style={input}
          placeholder="Disabled" onChange={event => setSchedule(event.target.value)} /></label>
        <button style={btn()} disabled={busy}>Save schedule</button>
      </form>}
    </div>
    {conn.provider === "tenable" && <form className="vmx-worklist-filters" onSubmit={event => {
      event.preventDefault();
      void change(() => vmPut(`${url}/tenable-mapping`, { asset_owner: ownerTag }));
    }}>
      <label>Tenable AssetOwner <input style={input} required maxLength={120} value={ownerTag} onChange={event => setOwnerTag(event.target.value)} /></label>
      <button style={btn()} disabled={busy || !ownerTag.trim()}>Save estate mapping</button>
    </form>}
    {conn.provider === "intune" && <form className="vmx-worklist-filters" onSubmit={event => {
      event.preventDefault();
      void change(() => vmPut(`${url}/intune-mapping`, { device_prefix: dedicated ? "" : devicePrefix,
        dedicated_directory: dedicated }));
    }}>
      <label>Device name prefix <input style={input} disabled={dedicated} required={!dedicated}
        pattern="[A-Za-z0-9_.-]+" maxLength={120} value={devicePrefix} onChange={event => setDevicePrefix(event.target.value)} /></label>
      <label><input type="checkbox" checked={dedicated} onChange={event => setDedicated(event.target.checked)} />
        This Entra directory is dedicated to this estate</label>
      <button style={btn()} disabled={busy || (!dedicated && !devicePrefix)}>Save estate mapping</button>
    </form>}
    <ErrorBox error={error || failure} />
    {data?.jobs.length ? <ul>{data.jobs.map(job => <li key={job.id}>
      {fmtDate(job.created_at)} · {job.source} · {job.status} · {job.progress}%
      {job.error && ` · ${job.error}`}
      {typeof job.result?.batch_id === "string" && <> · <Link href={`/dashboard/vm/uploads?batch=${encodeURIComponent(job.result.batch_id)}`}>Review upload</Link></>}
    </li>)}</ul> : <p>No sync jobs</p>}
  </section>;
}

export default function ConnectionsPage() {
  const { me } = useVm();
  const { data, error } = useVmData<{ connections: Connection[] }>(me.is_admin ? "/connections" : null);
  const [provider, setProvider] = useState<Provider>("tenable");
  const [selected, setSelected] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [failure, setFailure] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const estates = me.estates.filter(e => e.writable);

  async function action(run: () => Promise<string>) {
    setBusy(true); setFailure(null); setNotice("");
    try { setNotice(await run()); } catch (e) { setFailure(errMsg(e)); }
    finally { setBusy(false); }
  }

  function add(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fields = new FormData(e.currentTarget);
    e.currentTarget.reset();
    void action(async () => {
      await vmPost("/connections", { provider, estate_id: fields.get("estate_id"),
        name: fields.get("name"), source_account: fields.get("source_account"), credentials: readCredentials(fields, provider) });
      return "Connection created. Test the credentials before enabling it.";
    });
  }

  if (!me.is_admin) return <ErrorBox error="Admin access required" />;
  return <>
    <h1>API connections</h1>
    <ErrorBox error={error || failure} />
    {notice && <p role="status">{notice}</p>}
    {estates.length > 0 && <Card title="Add connection">
      <form onSubmit={add} className="vmx-worklist-filters">
        <label>Provider <select style={input} value={provider} onChange={e => setProvider(e.target.value as Provider)}>
          {Object.entries(LABELS).map(([key, label]) => <option value={key} key={key}>{label}</option>)}
        </select></label>
        <label>Estate <select name="estate_id" style={input} required>{estates.map(e => <option key={e.id} value={e.id}>{e.name}</option>)}</select></label>
        <label>Name <input name="name" style={input} maxLength={120} required /></label>
        <label>{provider === "intune" ? "Entra directory tenant ID" : "Provider account label"}
          <input name="source_account" style={input} maxLength={120} key={provider} required />
        </label>
        <CredentialFields key={provider} provider={provider} />
        <button type="submit" style={btn("primary")} disabled={busy}>Add connection</button>
      </form>
    </Card>}
    {!data && !error && <Loading />}
    {data && <Card title="Connections">
      {!data.connections.length && <p>No API connections configured.</p>}
      {data.connections.map(conn => {
        const url = `/connections/${encodeURIComponent(conn.id)}`;
        return <div key={conn.id} className="vmx-worklist-server">
          <h2>{conn.name}</h2>
          <p>{LABELS[conn.provider]} · {me.estates.find(e => e.id === conn.estate_id)?.name} · {conn.source_account}</p>
          <p>{conn.enabled ? "Enabled" : "Disabled"}{conn.last_test_at && ` · Last test ${fmtDate(conn.last_test_at)}: ${conn.last_test_status}`}</p>
          <div className="vmx-worklist-filters">
            <button type="button" style={btn()} disabled={busy} onClick={() => action(async () => {
              const result = await vmPost<{ status: string }>(`${url}/test`, {});
              return `Connection test: ${result.status}`;
            })}>Test connection</button>
            <button type="button" style={btn()} disabled={busy || (!conn.enabled && conn.last_test_status !== "ok")} onClick={() => action(async () => {
              await vmPatch(url, { enabled: !conn.enabled }); return conn.enabled ? "Connection disabled" : "Connection enabled";
            })}>{conn.enabled ? "Disable" : "Enable"}</button>
            <button type="button" style={btn()} disabled={busy} onClick={() => setSelected(selected === conn.id ? null : conn.id)}>Rotate credentials</button>
          </div>
          <ConnectionJobs conn={conn} url={url} />
          {selected === conn.id && <form className="vmx-worklist-filters" onSubmit={e => {
            e.preventDefault();
            const fields = new FormData(e.currentTarget);
            e.currentTarget.reset();
            void action(async () => {
              await vmPut(`${url}/credentials`, readCredentials(fields, conn.provider));
              setSelected(null); return "Credentials rotated. Test before re-enabling.";
            });
          }}>
            <CredentialFields provider={conn.provider} />
            <button type="submit" style={btn("primary")} disabled={busy}>Save new credentials</button>
          </form>}
        </div>;
      })}
    </Card>}
  </>;
}
