"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { useAuth } from "@/context/AuthContext";
import VmRedirect from "@/components/legacy/VmRedirect";

type Finding = { id: string; plugin_id: string; plugin_name: string; severity: string; plugin_family: string };
type Result = { items: Finding[]; total: number; pages: number };

function ImportedFindings() {
  const { token } = useAuth();
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [page, setPage] = useState(1);
  const [result, setResult] = useState<Result>();
  const [error, setError] = useState("");

  useEffect(() => {
    if (!token) return;
    const controller = new AbortController();
    const query = new URLSearchParams({ search, severity, page: String(page) });
    fetch(`/api/vulnerabilities?${query}`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: controller.signal,
    }).then(async response => {
      if (!response.ok) throw new Error("Findings could not be loaded.");
      setResult(await response.json());
      setError("");
    }).catch(error => {
      if (error.name !== "AbortError") setError(error.message);
    });
    return () => controller.abort();
  }, [token, search, severity, page]);

  return <main>
    <h1>Imported findings</h1>
    <label>Search <input className="input" value={search} onChange={event => { setSearch(event.target.value); setPage(1); }} /></label>
    <label>Severity <select className="input" value={severity} onChange={event => { setSeverity(event.target.value); setPage(1); }}>
      {["", "Critical", "High", "Medium", "Low", "Info"].map(value => <option key={value} value={value}>{value || "All"}</option>)}
    </select></label>
    {error && <p role="alert">{error}</p>}
    {result && <>
      <p>{result.total} findings</p>
      <table><thead><tr><th>Plugin</th><th>Severity</th><th>Family</th></tr></thead>
        <tbody>{result.items.map(finding => <tr key={finding.id}>
          <td><Link href={`/dashboard/vulnerabilities/${finding.id}`}>{finding.plugin_id} · {finding.plugin_name}</Link></td>
          <td>{finding.severity}</td><td>{finding.plugin_family}</td>
        </tr>)}</tbody>
      </table>
      <button className="btn btn-ghost" disabled={page === 1} onClick={() => setPage(page - 1)}>Previous</button>
      <button className="btn btn-ghost" disabled={page >= result.pages} onClick={() => setPage(page + 1)}>Next</button>
    </>}
  </main>;
}

export default function VulnerabilitiesPage() {
  return <VmRedirect to="/dashboard/vm/search"><ImportedFindings /></VmRedirect>;
}
