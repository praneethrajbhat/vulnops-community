"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import DeploymentNotesEditor from "@/components/DeploymentNotesEditor";
import { useAuth } from "@/context/AuthContext";

type Finding = {
  id: string;
  plugin_id: string;
  plugin_name: string;
  severity: string;
  description: string | null;
  solution: string | null;
  plugin_output: string | null;
};

export default function FindingPage() {
  const { id } = useParams<{ id: string }>();
  const { token, user } = useAuth();
  const [finding, setFinding] = useState<Finding>();
  const [error, setError] = useState("");

  useEffect(() => {
    if (!token || !id) return;
    const controller = new AbortController();
    fetch(`/api/vulnerabilities/${encodeURIComponent(id)}`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: controller.signal,
    }).then(async response => {
      if (!response.ok) throw new Error("Finding could not be loaded.");
      setFinding(await response.json());
      setError("");
    }).catch(error => {
      if (error.name !== "AbortError") setError(error.message);
    });
    return () => controller.abort();
  }, [id, token]);

  if (error) return <p role="alert">{error}</p>;
  if (!finding || !token) return <p role="status">Loading finding…</p>;
  const canEdit = user?.role === "superadmin" || user?.role === "tenant_admin";
  return <main>
    <h1>{finding.plugin_name}</h1>
    <p>{finding.severity} · Plugin {finding.plugin_id}</p>
    {finding.description && <section><h2>Description</h2><p>{finding.description}</p></section>}
    {finding.solution && <section><h2>Recommended remediation</h2><p>{finding.solution}</p></section>}
    {finding.plugin_output && <section><h2>Scanner output</h2><pre style={{ whiteSpace: "pre-wrap" }}>{finding.plugin_output}</pre></section>}
    <section><h2>Deployment notes</h2><DeploymentNotesEditor key={finding.id} vulnerabilityId={finding.id} token={token} canEdit={canEdit} /></section>
  </main>;
}
