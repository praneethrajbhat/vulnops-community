"use client";

import React, { useState, useEffect, useCallback } from "react";
import { useAuth } from "@/context/AuthContext";
import OrgManagement from "@/components/admin/OrgManagement";
import { useRouter } from "next/navigation";
interface Tenant {
  id: string;
  name: string;
  slug: string;
  contact_email: string | null;
  is_active: boolean;
}

export default function SettingsPage() {
  const router = useRouter();
  const { user: authUser } = useAuth();

  useEffect(() => {
    if (authUser && authUser.role !== "superadmin") {
      router.replace("/dashboard");
    }
  }, [authUser, router]);

  const { token } = useAuth();
  // Section tab, kept in the address (?tab=organisations) so it can be linked and survives a refresh.
  const [tab, setTab] = useState<"general" | "organisations">("general");
  useEffect(() => {
    const t = new URLSearchParams(window.location.search).get("tab") === "organisations" ? "organisations" : "general";
    const id = setTimeout(() => setTab(t), 0);
    return () => clearTimeout(id);
  }, []);
  const chooseTab = (t: "general" | "organisations") => {
    setTab(t);
    const u = new URL(window.location.href);
    if (t === "general") u.searchParams.delete("tab"); else u.searchParams.set("tab", t);
    window.history.replaceState(null, "", u.toString());
  };
  const [tenant, setTenant] = useState<Tenant | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  // Tenant form
  const [tenantForm, setTenantForm] = useState({ name: "", contact_email: "" });
  const [tenantSubmitting, setTenantSubmitting] = useState(false);

  const fetchData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const tenantRes = await fetch("/api/settings/tenant", { headers: { Authorization: `Bearer ${token}` } });
      if (tenantRes.status === 403) {
        setTenant(null);
        return;
      }
      if (!tenantRes.ok) throw new Error("Failed to load organisation settings");
      const t = await tenantRes.json();
      setTenant(t);
      setTenantForm({ name: t.name, contact_email: t.contact_email || "" });
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load settings");
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => { fetchData(); }, [fetchData]);

  const flash = (msg: string) => {
    setSuccess(msg);
    setTimeout(() => setSuccess(""), 3000);
  };

  const handleSaveTenant = async (e: React.FormEvent) => {
    e.preventDefault();
    setTenantSubmitting(true);
    try {
      const res = await fetch("/api/settings/tenant", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify(tenantForm),
      });
      if (!res.ok) throw new Error("Failed to update tenant");
      flash("Tenant settings updated.");
      fetchData();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to update tenant");
    } finally {
      setTenantSubmitting(false);
    }
  };

  const label = (text: string) => (
    <div style={{
      fontFamily: "var(--font-mono)", fontSize: "0.65rem", fontWeight: 700,
      letterSpacing: "0.1em", textTransform: "uppercase",
      color: "var(--text-muted)", marginBottom: "0.375rem",
    }}>{text}</div>
  );

  if (loading && tab === "general") return (
    <div style={{ display: "flex", alignItems: "center", justifyContent: "center", height: "40vh" }}>
      <div style={{
        width: "28px", height: "28px",
        border: "2px solid var(--border-default)",
        borderTopColor: "var(--royal-bright)",
        borderRadius: "50%",
        animation: "spin 0.6s linear infinite",
      }} />
      <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
    </div>
  );

  return (
    <div className="animate-fade-in" style={{ maxWidth: tab === "organisations" ? "1200px" : "860px", margin: "0 auto" }}>

      {/* Header */}
      <div style={{ marginBottom: "1.75rem" }}>
        <h1 style={{
          fontFamily: "var(--font-display)", fontSize: "1.5rem", fontWeight: 700,
          color: "var(--text-primary)", letterSpacing: "-0.02em",
        }}>Settings</h1>
        <p style={{ color: "var(--text-secondary)", fontSize: "0.8rem", marginTop: "0.2rem" }}>
          Manage organisations and tenant preferences.
        </p>
        <div role="tablist" aria-label="Settings sections" style={{ display: "flex", gap: 6, marginTop: "1rem", borderBottom: "1px solid var(--border-2)" }}>
          {([["general", "General"], ["organisations", "Organisation & Client Management"]] as const).map(([k, l]) => (
            <button key={k} type="button" role="tab" aria-selected={tab === k} onClick={() => chooseTab(k)} style={{
              padding: "0.5rem 0.75rem", border: "none", background: "none", cursor: "pointer", fontSize: "0.82rem",
              fontWeight: tab === k ? 700 : 500, color: tab === k ? "var(--accent-primary)" : "var(--text-secondary)",
              borderBottom: `2px solid ${tab === k ? "var(--accent-primary)" : "transparent"}`, marginBottom: -1,
            }}>{l}</button>))}
        </div>
      </div>
      {tab === "organisations" ? <OrgManagement /> : <>

      {/* Banners */}
      {error && (
        <div style={{
          padding: "0.75rem 1rem", marginBottom: "1rem",
          background: "rgba(232,69,69,0.1)", border: "1px solid rgba(232,69,69,0.3)",
          borderRadius: "var(--radius-md)", color: "var(--danger)",
          fontFamily: "var(--font-mono)", fontSize: "0.8rem",
          display: "flex", justifyContent: "space-between",
        }}>
          <span>✗ {error}</span>
          <button onClick={() => setError("")} style={{ background: "none", border: "none", color: "var(--danger)", cursor: "pointer" }}>✕</button>
        </div>
      )}
      {success && (
        <div style={{
          padding: "0.75rem 1rem", marginBottom: "1rem",
          background: "rgba(45,212,160,0.1)", border: "1px solid rgba(45,212,160,0.3)",
          borderRadius: "var(--radius-md)", color: "var(--success)",
          fontFamily: "var(--font-mono)", fontSize: "0.8rem",
        }}>
          ✓ {success}
        </div>
      )}

      {/* ── Tenant Settings ───────────────────────────────────────────────────── */}
      {!tenant && !error && <p>Use Organisation &amp; Client Management to manage your organisations.</p>}
      {tenant && (
        <div className="card" style={{ marginBottom: "1.25rem" }}>
          <h2 style={{
            fontFamily: "var(--font-display)", fontSize: "1rem", fontWeight: 600,
            color: "var(--text-primary)", marginBottom: "1.25rem",
          }}>Tenant Settings</h2>

          <form onSubmit={handleSaveTenant} style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1rem" }}>
              <div>
                {label("Organisation Name")}
                <input
                  className="input"
                  type="text"
                  value={tenantForm.name}
                  onChange={e => setTenantForm(p => ({ ...p, name: e.target.value }))}
                  disabled={tenantSubmitting}
                />
              </div>
              <div>
                {label("Contact Email")}
                <input
                  className="input"
                  type="email"
                  value={tenantForm.contact_email}
                  onChange={e => setTenantForm(p => ({ ...p, contact_email: e.target.value }))}
                  disabled={tenantSubmitting}
                />
              </div>
            </div>

            <div style={{ display: "flex", gap: "1rem" }}>
              <div style={{ flex: 1 }}>
                {label("Tenant ID")}
                <div className="input input-mono" style={{
                  color: "var(--text-muted)", cursor: "default", userSelect: "all",
                  fontSize: "0.75rem",
                }}>{tenant.id}</div>
              </div>
              <div style={{ width: "120px" }}>
                {label("Slug")}
                <div className="input input-mono" style={{
                  color: "var(--text-muted)", cursor: "default",
                }}>{tenant.slug}</div>
              </div>
            </div>

            <div style={{ display: "flex", justifyContent: "flex-end" }}>
              <button type="submit" className="btn btn-primary" disabled={tenantSubmitting} style={{ fontSize: "0.8rem" }}>
                {tenantSubmitting ? "Saving..." : "Save Changes"}
              </button>
            </div>
          </form>
        </div>
      )}


      <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
      </>}
    </div>
  );
}
