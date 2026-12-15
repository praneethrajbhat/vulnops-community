"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { useAuth } from "@/context/AuthContext";

type Summary = {
  total_vulnerabilities: number;
  total_uploads: number;
  severity_counts: Record<string, number>;
};

export default function LegacyOverview() {
  const { token, user } = useAuth();
  const [summary, setSummary] = useState<Summary>();
  const [error, setError] = useState("");

  useEffect(() => {
    if (!token || !user?.tenant_id) return;
    const controller = new AbortController();
    fetch("/api/dashboard/summary", {
      headers: { Authorization: `Bearer ${token}` },
      signal: controller.signal,
    }).then(async response => {
      if (!response.ok) throw new Error("Dashboard could not be loaded.");
      setSummary(await response.json());
    }).catch(error => {
      if (error.name !== "AbortError") setError(error.message);
    });
    return () => controller.abort();
  }, [token, user?.tenant_id]);

  if (!user?.tenant_id) {
    return <main><h1>Platform administration</h1><Link href="/dashboard/settings?tab=organisations">Manage organisations</Link></main>;
  }

  return <main>
    <h1>Vulnerability overview</h1>
    {error && <p role="alert">{error}</p>}
    {summary && <dl>
      <dt>Findings</dt><dd>{summary.total_vulnerabilities}</dd>
      <dt>Uploaded scans</dt><dd>{summary.total_uploads}</dd>
      {Object.entries(summary.severity_counts).map(([severity, count]) =>
        <div key={severity}><dt>{severity}</dt><dd>{count}</dd></div>)}
    </dl>}
    <Link href="/dashboard/vulnerabilities">Browse findings</Link>
  </main>;
}
