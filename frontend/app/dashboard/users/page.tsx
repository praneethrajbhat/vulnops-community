"use client";

import { useState, useEffect, useCallback } from "react";
import { useAuth } from "@/context/AuthContext";
import { useRouter } from "next/navigation";
import { Lock, ShieldAlert } from "lucide-react";

interface User {
  id: string;
  email: string;
  full_name: string | null;
  role: string;
  is_active: boolean;
  tenant_id: string | null;
  tenant_name: string | null;
  last_login_at: string | null;
  allowed_ips: string | null;
  totp_enabled: boolean;
  totp_required: boolean;
}

interface AuditLog {
  id: string;
  action: string;
  ip_address: string | null;
  country: string | null;
  city: string | null;
  user_agent: string | null;
  detail: string | null;
  actor_id: string | null;
  created_at: string;
}

const ROLE_STYLE: Record<string, { color: string; bg: string; border: string }> = {
  superadmin:   { color: "var(--accent-primary)", bg: "var(--accent-primary-bg)", border: "var(--accent-primary-border)" },
  tenant_admin: { color: "var(--accent-secondary)", bg: "var(--accent-secondary-bg)", border: "var(--accent-secondary-border)" },
  tenant_user:  { color: "var(--fg-3)", bg: "var(--surface-muted)", border: "var(--border-subtle)" },
};

const ACTION_STYLE: Record<string, { icon: string; color: string }> = {
  login_success:      { icon: "✓", color: "var(--success)" },
  login_failed:       { icon: "✗", color: "var(--danger)" },
  password_reset:     { icon: "⟳", color: "var(--warning)" },
  role_changed:       { icon: "ShieldAlert", color: "var(--accent-secondary)" },
  user_created:       { icon: "+", color: "var(--accent-primary)" },
  user_activated:     { icon: "▶", color: "var(--success)" },
  user_deactivated:   { icon: "⏸", color: "var(--fg-3)" },
  user_deleted:       { icon: "×", color: "var(--danger)" },
  totp_enabled:       { icon: "Lock", color: "var(--success)" },
  totp_disabled:      { icon: "🔓", color: "var(--warning)" },
  totp_required_on:   { icon: "Lock", color: "var(--accent-primary)" },
  totp_required_off:  { icon: "🔓", color: "var(--fg-3)" },
  totp_failed:        { icon: "✗", color: "var(--danger)" },
  totp_bypass_remember: { icon: "↩", color: "var(--fg-3)" },
};

function timeAgo(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  const m = Math.floor(diff / 60000);
  if (m < 1) return "just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function formatDate(iso: string): string {
  return new Date(iso).toLocaleString("en-GB", {
    day: "2-digit", month: "short", year: "numeric",
    hour: "2-digit", minute: "2-digit",
  });
}

// ── IP Manager ────────────────────────────────────────────────────────────────
function IpManager({ user, token, onSaved }: {
  user: { id: string; email: string; allowed_ips: string | null };
  token: string | null;
  onSaved: (ip: string | null) => void;
}) {
  const [ip, setIp] = useState(user.allowed_ips || "");
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState("");
  useEffect(() => { setIp(user.allowed_ips || ""); }, [user.allowed_ips, user.id]);

  const save = async () => {
    setSaving(true); setMsg("");
    const res = await fetch(`/api/users/${user.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ allowed_ips: ip.trim() || null }),
    });
    setSaving(false);
    if (res.ok) { setMsg("Saved"); onSaved(ip.trim() || null); setTimeout(() => setMsg(""), 2000); }
    else { const d = await res.json().catch(() => ({})); setMsg(d.detail || "Failed"); }
  };

  return (
    <div style={{ marginTop: "0.75rem", padding: "0.75rem 1rem", background: "var(--surface-muted)", borderRadius: "8px", border: "1px solid var(--border-subtle)" }}>
      <div style={{ fontSize: "0.65rem", fontWeight: 700, letterSpacing: "0.08em", textTransform: "uppercase", color: "var(--fg-3)", marginBottom: "0.5rem" }}>Allowed IP</div>
      <div style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
        <input value={ip} onChange={e => setIp(e.target.value)} placeholder="e.g. 86.9.61.41"
          style={{ flex: 1, padding: "0.4rem 0.6rem", borderRadius: "6px", border: "1px solid var(--border-default)", background: "var(--surface-card)", color: "var(--fg-1)", fontSize: "0.8rem", fontFamily: "var(--font-mono)" }} />
        <button onClick={save} disabled={saving}
          style={{ padding: "0.4rem 0.75rem", borderRadius: "6px", border: "none", background: "var(--accent-primary)", color: "#fff", fontSize: "0.75rem", fontWeight: 600, cursor: saving ? "wait" : "pointer", opacity: saving ? 0.6 : 1 }}>
          {saving ? "..." : "Save"}
        </button>
      </div>
      {msg && <div style={{ fontSize: "0.72rem", marginTop: "0.35rem", color: msg === "Saved" ? "var(--success)" : "var(--danger)" }}>{msg}</div>}
      {!ip && <div style={{ fontSize: "0.7rem", color: "var(--danger)", marginTop: "0.35rem" }}>⚠ No IP set — this user cannot log in</div>}
    </div>
  );
}

// ── 2FA Manager ───────────────────────────────────────────────────────────────
function TwoFaManager({ user, token, currentUserId, onUpdated }: {
  user: User;
  token: string | null;
  currentUserId: string;
  onUpdated: (patch: Partial<User>) => void;
}) {
  const [toggling, setToggling] = useState(false);
  const [disabling, setDisabling] = useState(false);
  const [msg, setMsg] = useState("");
  const [msgColor, setMsgColor] = useState("var(--success)");

  if (user.id === currentUserId) return null;

  const setTotpRequired = async (required: boolean) => {
    setToggling(true); setMsg("");
    const res = await fetch(`/api/users/${user.id}/totp-required`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ totp_required: required }),
    });
    setToggling(false);
    if (res.ok) {
      const data = await res.json();
      onUpdated({ totp_required: data.totp_required, totp_enabled: data.totp_enabled });
      setMsgColor("var(--success)");
      setMsg(required ? "2FA required — user must set up on next login" : "2FA requirement removed");
      setTimeout(() => setMsg(""), 3000);
    } else {
      const d = await res.json().catch(() => ({}));
      setMsgColor("var(--danger)");
      setMsg(d.detail || "Failed");
    }
  };

  const disableTotp = async () => {
    if (!confirm(`Disable 2FA for ${user.email}? This will wipe their authenticator secret and they can log in with password only.`)) return;
    setDisabling(true); setMsg("");
    const res = await fetch(`/api/auth/totp/disable/${user.id}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
    setDisabling(false);
    if (res.ok) {
      onUpdated({ totp_enabled: false, totp_required: false });
      setMsgColor("var(--warning)");
      setMsg("2FA disabled — secret wiped. User can log in with password.");
      setTimeout(() => setMsg(""), 3000);
    } else {
      const d = await res.json().catch(() => ({}));
      setMsgColor("var(--danger)");
      setMsg(d.detail || "Failed");
    }
  };

  return (
    <div style={{ marginTop: "0.75rem", padding: "0.875rem 1rem", background: "var(--surface-muted)", borderRadius: "8px", border: "1px solid var(--border-subtle)" }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "0.625rem" }}>
        <div style={{ fontSize: "0.65rem", fontWeight: 700, letterSpacing: "0.08em", textTransform: "uppercase", color: "var(--fg-3)" }}>
          Two-Factor Auth
        </div>
        {/* Status badges */}
        <div style={{ display: "flex", gap: "0.375rem" }}>
          <span style={{
            padding: "0.15rem 0.5rem", borderRadius: "999px",
            fontSize: "0.6rem", fontFamily: "var(--font-mono)", fontWeight: 700,
            background: user.totp_required ? "rgba(43,179,163,0.12)" : "var(--surface-muted)",
            border: `1px solid ${user.totp_required ? "rgba(43,179,163,0.3)" : "var(--border-subtle)"}`,
            color: user.totp_required ? "var(--accent-primary)" : "var(--fg-3)",
          }}>
            {user.totp_required ? "REQUIRED" : "NOT REQUIRED"}
          </span>
          <span style={{
            padding: "0.15rem 0.5rem", borderRadius: "999px",
            fontSize: "0.6rem", fontFamily: "var(--font-mono)", fontWeight: 700,
            background: user.totp_enabled ? "rgba(34,197,94,0.1)" : "rgba(239,68,68,0.08)",
            border: `1px solid ${user.totp_enabled ? "rgba(34,197,94,0.3)" : "rgba(239,68,68,0.2)"}`,
            color: user.totp_enabled ? "var(--success)" : "var(--danger)",
          }}>
            {user.totp_enabled ? "ACTIVE" : "NOT SET UP"}
          </span>
        </div>
      </div>

      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
        {!user.totp_required && (
          <button
            onClick={() => setTotpRequired(true)}
            disabled={toggling}
            style={{
              padding: "0.4rem 0.75rem", borderRadius: "6px",
              border: "1px solid rgba(43,179,163,0.4)",
              background: "rgba(43,179,163,0.08)", color: "var(--accent-primary)",
              fontSize: "0.72rem", fontWeight: 600, cursor: toggling ? "wait" : "pointer",
              opacity: toggling ? 0.6 : 1,
            }}
          >
            Require 2FA
          </button>
        )}
        {user.totp_required && !user.totp_enabled && (
          <span style={{ fontSize: "0.72rem", color: "var(--warning)", fontFamily: "var(--font-mono)" }}>
            ⏳ Awaiting user setup
          </span>
        )}
        {user.totp_required && user.totp_enabled && (
          <button
            onClick={() => setTotpRequired(false)}
            disabled={toggling}
            style={{
              padding: "0.4rem 0.75rem", borderRadius: "6px",
              border: "1px solid var(--border-default)",
              background: "var(--surface-card)", color: "var(--fg-2)",
              fontSize: "0.72rem", fontWeight: 500, cursor: toggling ? "wait" : "pointer",
              opacity: toggling ? 0.6 : 1,
            }}
          >
            Remove Requirement
          </button>
        )}
        {user.totp_enabled && (
          <button
            onClick={disableTotp}
            disabled={disabling}
            style={{
              padding: "0.4rem 0.75rem", borderRadius: "6px",
              border: "1px solid rgba(239,68,68,0.3)",
              background: "rgba(239,68,68,0.06)", color: "var(--danger)",
              fontSize: "0.72rem", fontWeight: 600, cursor: disabling ? "wait" : "pointer",
              opacity: disabling ? 0.6 : 1,
            }}
          >
            {disabling ? "Disabling..." : "Disable 2FA (Admin Reset)"}
          </button>
        )}
      </div>

      {msg && <div style={{ fontSize: "0.72rem", marginTop: "0.5rem", color: msgColor, fontFamily: "var(--font-mono)" }}>{msg}</div>}
    </div>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────────
export default function UsersPage() {
  const { token, user: currentUser } = useAuth();
  const router = useRouter();

  useEffect(() => {
    if (currentUser && !["superadmin", "tenant_admin"].includes(currentUser.role)) {
      router.replace("/dashboard");
    }
  }, [currentUser, router]);

  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [drawerUser, setDrawerUser] = useState<User | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [showResetModal, setShowResetModal] = useState(false);
  const [resetTarget, setResetTarget] = useState<User | null>(null);
  const [tempPassword, setTempPassword] = useState("");
  const [resetDone, setResetDone] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState("");
  const [actionUserId, setActionUserId] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [form, setForm] = useState({ email: "", password: "", full_name: "", role: "tenant_user", tenant_id: "" });

  const fetchUsers = useCallback(async () => {
    setLoading(true); setError("");
    try {
      const res = await fetch("/api/users", { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) throw new Error("Failed to fetch users");
      setUsers(await res.json());
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load users");
    } finally { setLoading(false); }
  }, [token]);

  useEffect(() => { fetchUsers(); }, [fetchUsers]);

  const openDrawer = async (u: User) => {
    setDrawerUser(u); setAuditLogs([]); setAuditLoading(true);
    try {
      const res = await fetch(`/api/users/${u.id}/audit-logs`, { headers: { Authorization: `Bearer ${token}` } });
      if (res.ok) setAuditLogs(await res.json());
    } finally { setAuditLoading(false); }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.email || !form.password) { setFormError("Email and password required."); return; }
    if (form.password.length < 8) { setFormError("Password must be at least 8 characters."); return; }
    setFormError(""); setSubmitting(true);
    try {
      const body: Record<string, string> = { email: form.email, password: form.password, role: form.role };
      if (form.full_name) body.full_name = form.full_name;
      if (form.tenant_id) body.tenant_id = form.tenant_id;
      const res = await fetch("/api/users", { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: JSON.stringify(body) });
      if (!res.ok) { const err = await res.json(); throw new Error(err.detail || "Failed to create user"); }
      setShowCreateModal(false);
      setForm({ email: "", password: "", full_name: "", role: "tenant_user", tenant_id: "" });
      fetchUsers();
    } catch (e: unknown) { setFormError(e instanceof Error ? e.message : "Failed to create user"); }
    finally { setSubmitting(false); }
  };

  const toggleActive = async (u: User) => {
    setActionUserId(u.id);
    try {
      const res = await fetch(`/api/users/${u.id}`, { method: "PATCH", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: JSON.stringify({ is_active: !u.is_active }) });
      if (!res.ok) { const err = await res.json(); throw new Error(err.detail); }
      fetchUsers();
      if (drawerUser?.id === u.id) openDrawer({ ...u, is_active: !u.is_active });
    } catch (e: unknown) { setError(e instanceof Error ? e.message : "Failed to update user"); }
    finally { setActionUserId(null); }
  };

  const deleteUser = async (u: User) => {
    if (!confirm(`Delete ${u.email}? This cannot be undone.`)) return;
    setActionUserId(u.id);
    try {
      const res = await fetch(`/api/users/${u.id}`, { method: "DELETE", headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) { const err = await res.json(); throw new Error(err.detail); }
      if (drawerUser?.id === u.id) setDrawerUser(null);
      fetchUsers();
    } catch (e: unknown) { setError(e instanceof Error ? e.message : "Failed to delete user"); }
    finally { setActionUserId(null); }
  };

  const initiateReset = (u: User) => { setResetTarget(u); setTempPassword(""); setResetDone(false); setShowResetModal(true); };

  const confirmReset = async () => {
    if (!resetTarget) return;
    setSubmitting(true);
    try {
      const res = await fetch(`/api/users/${resetTarget.id}/reset-password`, { method: "POST", headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) { const err = await res.json(); throw new Error(err.detail); }
      const data = await res.json();
      setTempPassword(data.temp_password); setResetDone(true);
      if (drawerUser?.id === resetTarget.id) openDrawer(drawerUser);
    } catch (e: unknown) { setFormError(e instanceof Error ? e.message : "Reset failed"); }
    finally { setSubmitting(false); }
  };

  const isSuperadmin = currentUser?.role === "superadmin";

  const stats = [
    { label: "Total Users",   value: users.length,                                        color: "var(--fg-1)" },
    { label: "Active",        value: users.filter(u => u.is_active).length,               color: "var(--success)" },
    { label: "Tenant Admins", value: users.filter(u => u.role === "tenant_admin").length, color: "var(--accent-secondary)" },
    { label: "Superadmins",   value: users.filter(u => u.role === "superadmin").length,   color: "var(--accent-primary)" },
    { label: "2FA Active",    value: users.filter(u => u.totp_enabled).length,            color: "var(--accent-primary)" },
    { label: "2FA Required",  value: users.filter(u => u.totp_required).length,           color: "var(--warning)" },
  ];

  return (
    <div className="animate-fade-in" style={{ maxWidth: "1200px", margin: "0 auto" }}>
      {/* Header */}
      <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", marginBottom: "1.75rem", flexWrap: "wrap", gap: "1rem" }}>
        <div>
          <h1 style={{ fontSize: "1.5rem", fontWeight: 700, color: "var(--fg-1)", letterSpacing: "-0.02em" }}>User Management</h1>
          <p style={{ color: "var(--fg-3)", fontSize: "0.8rem", marginTop: "0.2rem" }}>
            {isSuperadmin ? "Platform-wide user access, 2FA, and audit logs." : "Manage users in your tenant."}
          </p>
        </div>
        {isSuperadmin && (
          <button className="btn btn-primary" onClick={() => { setShowCreateModal(true); setFormError(""); }} style={{ fontSize: "0.8rem" }}>
            + Create User
          </button>
        )}
      </div>

      {error && (
        <div style={{ padding: "0.75rem 1rem", marginBottom: "1rem", background: "var(--danger-bg)", border: "1px solid var(--danger-border)", borderRadius: "var(--radius-md)", color: "var(--danger)", fontFamily: "var(--font-mono)", fontSize: "0.8rem" }}>
          ✗ {error}
        </div>
      )}

      {/* Stats — 6 cards for superadmin (includes 2FA stats), 3 for tenant_admin */}
      <div style={{ display: "grid", gridTemplateColumns: `repeat(${isSuperadmin ? 6 : 3}, 1fr)`, gap: "1rem", marginBottom: "1.5rem" }}>
        {stats.slice(0, isSuperadmin ? 6 : 3).map(s => (
          <div key={s.label} className="stat-card" style={{ padding: "1rem 1.25rem" }}>
            <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.55rem", fontWeight: 700, letterSpacing: "0.1em", textTransform: "uppercase", color: "var(--fg-3)", marginBottom: "0.375rem" }}>{s.label}</div>
            <div style={{ fontFamily: "var(--font-display)", fontSize: "1.75rem", fontWeight: 700, color: s.color, lineHeight: 1 }}>{s.value}</div>
          </div>
        ))}
      </div>

      {/* Table */}
      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <div style={{ padding: "1rem 1.25rem", borderBottom: "1px solid var(--border-subtle)" }}>
          <span style={{ fontFamily: "var(--font-mono)", fontSize: "0.65rem", fontWeight: 700, letterSpacing: "0.1em", textTransform: "uppercase", color: "var(--fg-3)" }}>
            {users.length} USER{users.length !== 1 ? "S" : ""}
          </span>
        </div>

        {loading ? (
          <div style={{ padding: "3rem", textAlign: "center" }}>
            <div style={{ width: "24px", height: "24px", border: "2px solid var(--border-default)", borderTopColor: "var(--accent-primary)", borderRadius: "50%", animation: "spin 0.6s linear infinite", margin: "0 auto 0.75rem" }} />
            <p style={{ color: "var(--fg-3)", fontFamily: "var(--font-mono)", fontSize: "0.75rem" }}>Loading users...</p>
          </div>
        ) : (
          <div className="table-wrapper" style={{ border: "none", borderRadius: 0 }}>
            <table>
              <thead>
                <tr>
                  <th>User</th>
                  <th>Role</th>
                  <th>Tenant</th>
                  <th>Last Login</th>
                  <th>2FA</th>
                  <th>Status</th>
                  <th style={{ textAlign: "right" }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map(u => {
                  const rs = ROLE_STYLE[u.role] || ROLE_STYLE.tenant_user;
                  return (
                    <tr key={u.id} style={{ cursor: "pointer" }} onClick={() => openDrawer(u)}>
                      <td onClick={e => e.stopPropagation()}>
                        <div style={{ display: "flex", alignItems: "center", gap: "0.625rem" }}>
                          <div style={{ width: "30px", height: "30px", borderRadius: "50%", background: `linear-gradient(135deg, ${rs.color}, var(--surface-muted))`, display: "flex", alignItems: "center", justifyContent: "center", fontSize: "0.7rem", fontWeight: 700, color: "#fff", flexShrink: 0 }}>
                            {(u.full_name || u.email).charAt(0).toUpperCase()}
                          </div>
                          <div>
                            <div style={{ fontSize: "0.8rem", fontWeight: 500, color: "var(--fg-1)" }}>{u.full_name || "—"}</div>
                            <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.7rem", color: "var(--fg-3)" }}>{u.email}</div>
                          </div>
                        </div>
                      </td>
                      <td>
                        <span style={{ padding: "0.2rem 0.6rem", borderRadius: "999px", fontSize: "0.65rem", fontFamily: "var(--font-mono)", fontWeight: 700, letterSpacing: "0.05em", textTransform: "uppercase", background: rs.bg, color: rs.color, border: `1px solid ${rs.border}` }}>
                          {u.role}
                        </span>
                      </td>
                      <td><span style={{ fontFamily: "var(--font-mono)", fontSize: "0.75rem", color: "var(--fg-2)" }}>{u.tenant_name || "Global"}</span></td>
                      <td><span style={{ fontFamily: "var(--font-mono)", fontSize: "0.72rem", color: "var(--fg-3)" }}>{u.last_login_at ? timeAgo(u.last_login_at) : "Never"}</span></td>
                      <td>
                        <div style={{ display: "flex", gap: "0.3rem" }}>
                          {u.totp_enabled && (
                            <span title="2FA active" style={{ fontSize: "0.65rem", padding: "0.15rem 0.4rem", borderRadius: "4px", background: "rgba(34,197,94,0.1)", border: "1px solid rgba(34,197,94,0.25)", color: "var(--success)", fontFamily: "var(--font-mono)", fontWeight: 700 }}>
                              2FA ✓
                            </span>
                          )}
                          {u.totp_required && !u.totp_enabled && (
                            <span title="2FA required but not yet set up" style={{ fontSize: "0.65rem", padding: "0.15rem 0.4rem", borderRadius: "4px", background: "rgba(234,179,8,0.1)", border: "1px solid rgba(234,179,8,0.25)", color: "var(--warning)", fontFamily: "var(--font-mono)", fontWeight: 700 }}>
                              PENDING
                            </span>
                          )}
                          {!u.totp_required && !u.totp_enabled && (
                            <span style={{ fontSize: "0.65rem", color: "var(--fg-3)", fontFamily: "var(--font-mono)" }}>—</span>
                          )}
                        </div>
                      </td>
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: "0.4rem" }}>
                          <span className={`status-dot ${u.is_active ? "online" : "offline"}`} />
                          <span style={{ fontFamily: "var(--font-mono)", fontSize: "0.65rem", color: u.is_active ? "var(--success)" : "var(--fg-3)", textTransform: "uppercase", letterSpacing: "0.05em" }}>
                            {u.is_active ? "Active" : "Inactive"}
                          </span>
                        </div>
                      </td>
                      <td style={{ textAlign: "right" }} onClick={e => e.stopPropagation()}>
                        <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.4rem" }}>
                          <button onClick={() => initiateReset(u)} className="btn btn-ghost" style={{ padding: "0.3rem 0.6rem", fontSize: "0.7rem" }} disabled={actionUserId === u.id || u.id === currentUser?.id}>Reset PW</button>
                          <button onClick={() => toggleActive(u)} disabled={actionUserId === u.id || u.id === currentUser?.id} className="btn btn-ghost" style={{ padding: "0.3rem 0.6rem", fontSize: "0.7rem" }}>
                            {u.is_active ? "Deactivate" : "Activate"}
                          </button>
                          {isSuperadmin && <button onClick={() => deleteUser(u)} disabled={actionUserId === u.id || u.id === currentUser?.id} className="btn btn-danger" style={{ padding: "0.3rem 0.6rem", fontSize: "0.7rem" }}>Delete</button>}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* ── User Drawer ── */}
      {drawerUser && (
        <div style={{ position: "fixed", inset: 0, zIndex: 90, display: "flex" }} onClick={() => setDrawerUser(null)}>
          <div style={{ flex: 1 }} />
          <div className="animate-fade-in" style={{ width: "440px", height: "100%", background: "var(--surface-card)", borderLeft: "1px solid var(--border-default)", overflowY: "auto", boxShadow: "var(--shadow-lg)" }} onClick={e => e.stopPropagation()}>

            {/* Drawer header */}
            <div style={{ padding: "1.25rem 1.5rem", borderBottom: "1px solid var(--border-subtle)", display: "flex", alignItems: "center", justifyContent: "space-between", position: "sticky", top: 0, background: "var(--surface-card)", zIndex: 1 }}>
              <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
                <div style={{ width: "36px", height: "36px", borderRadius: "50%", background: `linear-gradient(135deg, ${ROLE_STYLE[drawerUser.role]?.color || "var(--fg-3)"}, var(--surface-muted))`, display: "flex", alignItems: "center", justifyContent: "center", fontSize: "0.85rem", fontWeight: 700, color: "#fff" }}>
                  {(drawerUser.full_name || drawerUser.email).charAt(0).toUpperCase()}
                </div>
                <div>
                  <div style={{ fontWeight: 600, color: "var(--fg-1)", fontSize: "0.9rem" }}>{drawerUser.full_name || drawerUser.email}</div>
                  <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.7rem", color: "var(--fg-3)" }}>{drawerUser.email}</div>
                </div>
              </div>
              <button onClick={() => setDrawerUser(null)} style={{ background: "none", border: "none", color: "var(--fg-3)", cursor: "pointer", fontSize: "1.1rem", padding: "0.2rem" }}>✕</button>
            </div>

            {/* User details */}
            <div style={{ padding: "1.25rem 1.5rem", borderBottom: "1px solid var(--border-subtle)" }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1rem" }}>
                {[
                  { label: "Role",       value: drawerUser.role },
                  { label: "Status",     value: drawerUser.is_active ? "Active" : "Inactive" },
                  { label: "Tenant",     value: drawerUser.tenant_name || "Global" },
                  { label: "Last Login", value: drawerUser.last_login_at ? formatDate(drawerUser.last_login_at) : "Never" },
                  { label: "User ID",    value: drawerUser.id.slice(0, 8) + "..." },
                ].map(f => (
                  <div key={f.label}>
                    <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.6rem", fontWeight: 700, letterSpacing: "0.1em", textTransform: "uppercase", color: "var(--fg-3)", marginBottom: "0.2rem" }}>{f.label}</div>
                    <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.75rem", color: "var(--fg-1)" }}>{f.value}</div>
                  </div>
                ))}
              </div>

              <div style={{ display: "flex", gap: "0.5rem", marginTop: "1rem" }}>
                <button onClick={() => initiateReset(drawerUser)} className="btn btn-ghost" style={{ fontSize: "0.75rem", flex: 1 }} disabled={drawerUser.id === currentUser?.id}>Reset Password</button>
                <button onClick={() => toggleActive(drawerUser)} className="btn btn-ghost" style={{ fontSize: "0.75rem", flex: 1 }} disabled={drawerUser.id === currentUser?.id || actionUserId === drawerUser.id}>
                  {drawerUser.is_active ? "Deactivate" : "Activate"}
                </button>
              </div>

              {/* IP Manager — superadmin only */}
              {isSuperadmin && (
                <IpManager user={drawerUser} token={token} onSaved={(ip) => setDrawerUser({ ...drawerUser, allowed_ips: ip })} />
              )}

              {/* 2FA Manager — superadmin only */}
              {isSuperadmin && (
                <TwoFaManager
                  user={drawerUser}
                  token={token}
                  currentUserId={currentUser?.id || ""}
                  onUpdated={(patch) => {
                    const updated = { ...drawerUser, ...patch };
                    setDrawerUser(updated);
                    setUsers(prev => prev.map(u => u.id === updated.id ? updated : u));
                  }}
                />
              )}
            </div>

            {/* Audit log timeline */}
            <div style={{ padding: "1.25rem 1.5rem" }}>
              <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.65rem", fontWeight: 700, letterSpacing: "0.1em", textTransform: "uppercase", color: "var(--fg-3)", marginBottom: "1rem" }}>Audit Log</div>
              {auditLoading ? (
                <div style={{ textAlign: "center", padding: "2rem 0" }}>
                  <div style={{ width: "20px", height: "20px", border: "2px solid var(--border-default)", borderTopColor: "var(--accent-primary)", borderRadius: "50%", animation: "spin 0.6s linear infinite", margin: "0 auto" }} />
                </div>
              ) : auditLogs.length === 0 ? (
                <p style={{ color: "var(--fg-3)", fontSize: "0.8rem", textAlign: "center", padding: "2rem 0" }}>No activity recorded yet.</p>
              ) : (
                <div style={{ display: "flex", flexDirection: "column" }}>
                  {auditLogs.map((log, i) => {
                    const style = ACTION_STYLE[log.action] || { icon: "•", color: "var(--fg-3)" };
                    return (
                      <div key={log.id} style={{ display: "flex", gap: "0.75rem", paddingBottom: "1rem", position: "relative" }}>
                        {i < auditLogs.length - 1 && <div style={{ position: "absolute", left: "11px", top: "24px", bottom: 0, width: "1px", background: "var(--border-subtle)" }} />}
                        <div style={{ width: "24px", height: "24px", borderRadius: "50%", background: "var(--surface-muted)", border: "1px solid var(--border-default)", display: "flex", alignItems: "center", justifyContent: "center", fontSize: "0.65rem", fontWeight: 700, color: style.color, flexShrink: 0, zIndex: 1 }}>
                          {style.icon}
                        </div>
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "0.5rem" }}>
                            <span style={{ fontFamily: "var(--font-mono)", fontSize: "0.72rem", fontWeight: 600, color: style.color, textTransform: "uppercase", letterSpacing: "0.03em" }}>{log.action.replace(/_/g, " ")}</span>
                            <span style={{ fontFamily: "var(--font-mono)", fontSize: "0.65rem", color: "var(--fg-3)", flexShrink: 0 }}>{timeAgo(log.created_at)}</span>
                          </div>
                          <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.68rem", color: "var(--fg-3)", marginTop: "0.15rem" }}>
                            {log.ip_address && <span>{log.ip_address}</span>}
                            {log.country && <span> · {log.city ? `${log.city}, ` : ""}{log.country}</span>}
                          </div>
                          {log.detail && <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.68rem", color: "var(--fg-2)", marginTop: "0.15rem" }}>{log.detail}</div>}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Create User Modal */}
      {showCreateModal && (
        <div style={{ position: "fixed", inset: 0, zIndex: 100, background: "rgba(0,0,0,0.6)", backdropFilter: "blur(4px)", display: "flex", alignItems: "center", justifyContent: "center", padding: "1rem" }} onClick={e => e.target === e.currentTarget && setShowCreateModal(false)}>
          <div className="animate-fade-in" style={{ background: "var(--surface-card)", border: "1px solid var(--border-default)", borderRadius: "var(--radius-lg)", padding: "2rem", width: "100%", maxWidth: "440px", boxShadow: "var(--shadow-lg)" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1.5rem" }}>
              <h2 style={{ fontSize: "1.1rem", fontWeight: 600, color: "var(--fg-1)" }}>Create User</h2>
              <button onClick={() => setShowCreateModal(false)} style={{ background: "none", border: "none", color: "var(--fg-3)", cursor: "pointer", fontSize: "1.1rem" }}>✕</button>
            </div>
            <form onSubmit={handleCreate} style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
              {[
                { label: "Full Name", key: "full_name", type: "text",     placeholder: "Jane Smith" },
                { label: "Email",     key: "email",     type: "email",    placeholder: "operator@example.org" },
                { label: "Password",  key: "password",  type: "password", placeholder: "Min 8 characters" },
                { label: "Tenant ID", key: "tenant_id", type: "text",     placeholder: "UUID (optional)" },
              ].map(f => (
                <div key={f.key}>
                  <label style={{ display: "block", fontFamily: "var(--font-mono)", fontSize: "0.65rem", fontWeight: 700, letterSpacing: "0.1em", textTransform: "uppercase", color: "var(--fg-3)", marginBottom: "0.375rem" }}>{f.label}</label>
                  <input className="input" type={f.type} placeholder={f.placeholder} value={(form as Record<string, string>)[f.key]} onChange={e => setForm(p => ({ ...p, [f.key]: e.target.value }))} disabled={submitting} />
                </div>
              ))}
              <div>
                <label style={{ display: "block", fontFamily: "var(--font-mono)", fontSize: "0.65rem", fontWeight: 700, letterSpacing: "0.1em", textTransform: "uppercase", color: "var(--fg-3)", marginBottom: "0.375rem" }}>Role</label>
                <select className="input" value={form.role} onChange={e => setForm(p => ({ ...p, role: e.target.value }))} disabled={submitting}>
                  <option value="tenant_user">Tenant User</option>
                  <option value="tenant_admin">Tenant Admin</option>
                  <option value="superadmin">Superadmin</option>
                </select>
              </div>
              {formError && <div style={{ padding: "0.625rem", background: "var(--danger-bg)", border: "1px solid var(--danger-border)", borderRadius: "var(--radius-md)", color: "var(--danger)", fontFamily: "var(--font-mono)", fontSize: "0.75rem" }}>✗ {formError}</div>}
              <div style={{ display: "flex", gap: "0.75rem", marginTop: "0.5rem" }}>
                <button type="button" className="btn btn-ghost" onClick={() => setShowCreateModal(false)} style={{ flex: 1 }} disabled={submitting}>Cancel</button>
                <button type="submit" className="btn btn-primary" style={{ flex: 1 }} disabled={submitting}>{submitting ? "Creating..." : "Create User"}</button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Reset Password Modal */}
      {showResetModal && resetTarget && (
        <div style={{ position: "fixed", inset: 0, zIndex: 100, background: "rgba(0,0,0,0.6)", backdropFilter: "blur(4px)", display: "flex", alignItems: "center", justifyContent: "center", padding: "1rem" }} onClick={e => e.target === e.currentTarget && !resetDone && setShowResetModal(false)}>
          <div className="animate-fade-in" style={{ background: "var(--surface-card)", border: "1px solid var(--border-default)", borderRadius: "var(--radius-lg)", padding: "2rem", width: "100%", maxWidth: "420px", boxShadow: "var(--shadow-lg)" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1.25rem" }}>
              <h2 style={{ fontSize: "1.1rem", fontWeight: 600, color: "var(--fg-1)" }}>Reset Password</h2>
              <button onClick={() => setShowResetModal(false)} style={{ background: "none", border: "none", color: "var(--fg-3)", cursor: "pointer", fontSize: "1.1rem" }}>✕</button>
            </div>
            {!resetDone ? (
              <>
                <p style={{ color: "var(--fg-2)", fontSize: "0.85rem", marginBottom: "1.5rem", lineHeight: 1.5 }}>
                  Generate a new temporary password for <strong style={{ color: "var(--fg-1)" }}>{resetTarget.email}</strong>.
                </p>
                {formError && <div style={{ padding: "0.625rem", background: "var(--danger-bg)", border: "1px solid var(--danger-border)", borderRadius: "var(--radius-md)", color: "var(--danger)", fontFamily: "var(--font-mono)", fontSize: "0.75rem", marginBottom: "1rem" }}>✗ {formError}</div>}
                <div style={{ display: "flex", gap: "0.75rem" }}>
                  <button className="btn btn-ghost" onClick={() => setShowResetModal(false)} style={{ flex: 1 }} disabled={submitting}>Cancel</button>
                  <button className="btn btn-danger" onClick={confirmReset} style={{ flex: 1 }} disabled={submitting}>{submitting ? "Resetting..." : "Reset Password"}</button>
                </div>
              </>
            ) : (
              <>
                <div style={{ padding: "0.75rem 1rem", background: "var(--success-bg, rgba(34,197,94,0.1))", border: "1px solid var(--success-border, rgba(34,197,94,0.3))", borderRadius: "var(--radius-md)", marginBottom: "1.25rem" }}>
                  <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.65rem", fontWeight: 700, letterSpacing: "0.1em", textTransform: "uppercase", color: "var(--success)", marginBottom: "0.5rem" }}>Temporary Password</div>
                  <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
                    <code style={{ fontFamily: "var(--font-mono)", fontSize: "1rem", fontWeight: 700, color: "var(--fg-1)", letterSpacing: "0.05em", flex: 1 }}>{tempPassword}</code>
                    <button onClick={() => { navigator.clipboard.writeText(tempPassword); setCopied(true); setTimeout(() => setCopied(false), 2000); }} className="btn btn-ghost" style={{ padding: "0.3rem 0.6rem", fontSize: "0.7rem", flexShrink: 0 }}>
                      {copied ? "Copied!" : "Copy"}
                    </button>
                  </div>
                </div>
                <p style={{ color: "var(--fg-3)", fontSize: "0.78rem", marginBottom: "1.25rem", fontFamily: "var(--font-mono)" }}>⚠ This will not be shown again.</p>
                <button className="btn btn-primary" onClick={() => setShowResetModal(false)} style={{ width: "100%" }}>Done</button>
              </>
            )}
          </div>
        </div>
      )}

      <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
    </div>
  );
}
