"use client";

import React, { useState, useEffect, useCallback, useRef } from "react";
import { useAuth } from "@/context/AuthContext";

const API = process.env.NEXT_PUBLIC_API_URL || "";

const STATUSES = [
  "Open", "In Progress", "Blocked", "Ticket Created",
  "Waiting for 3rd Party",
  "Remediated", "Risk Accepted", "Closed",
];

const STATUS_COLORS: Record<string, string> = {
  "Open": "#FEE2E2",
  "In Progress": "#FEF3C7",
  "Blocked": "#FECACA",
  "Ticket Created": "#DBEAFE",
  "Waiting for 3rd Party": "#F3E8FF",
  "Remediated": "#D1FAE5",
  "Risk Accepted": "#E0E7FF",
  "Closed": "#F1F5F9",
};

interface TrackerTenant { id: string; name: string; }
interface TrackerEntry {
  id: string; tracker_tenant_id: string | null; tracker_tenant_name: string | null;
  plugin_id: string | null; plugin_name: string; solution: string | null;
  count: number | null; assigned_to: string | null; engineer_comment: string | null;
  status: string; blocker_comment: string | null; risk_register: boolean;
  alternative_control: string | null; date_identified: string | null;
  target_fix_date: string | null; date_resolved: string | null;
  created_at: string; updated_at: string;
}
interface Stats { total: number; status_counts: Record<string, number>; tenant_counts: Record<string, number>; risk_register_count: number; }

function getToken() { return localStorage.getItem("vulnops_token"); }
function headers() { return { "Content-Type": "application/json", Authorization: `Bearer ${getToken()}` }; }

export default function ScriptTracker({ embedded = false }: { embedded?: boolean }) {
  const { user } = useAuth();
  const isAdmin = user && (user.role === "superadmin" || user.role === "tenant_admin");

  const [entries, setEntries] = useState<TrackerEntry[]>([]);
  const [trackerTenants, setTrackerTenants] = useState<TrackerTenant[]>([]);
  const [tenantUsers, setTenantUsers] = useState<{id: string; full_name: string; email: string}[]>([]);
  const [colWidths, setColWidths] = useState<Record<string, number>>({
    tenant: 100, plugin_id: 90, plugin_name: 260, count: 60,
    assigned: 140, status: 180, risk: 70, target: 110, expand: 40,
  });
  const resizing = useRef<{col: string; startX: number; startW: number} | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pages, setPages] = useState(1);
  const [loading, setLoading] = useState(true);

  // Filters
  const [filterTenant, setFilterTenant] = useState("");
  const [filterStatus, setFilterStatus] = useState("");
  const [filterRisk, setFilterRisk] = useState<string>("");
  const [filterSearch, setFilterSearch] = useState("");
  const [searchInput, setSearchInput] = useState("");

  // Selection
  const [selected, setSelected] = useState<Set<string>>(new Set());

  // Modals
  const [showAdd, setShowAdd] = useState(false);
  const [showTenantMgr, setShowTenantMgr] = useState(false);
  const [editingEntry, setEditingEntry] = useState<TrackerEntry | null>(null);
  const [expandedRow, setExpandedRow] = useState<string | null>(null);

  // Add form
  const [addForm, setAddForm] = useState<any>({
    tracker_tenant_id: "", plugin_id: "", plugin_name: "", solution: "",
    count: 0, assigned_to: "", status: "Open", risk_register: false,
  });

  // Tenant manager
  const [newTenantName, setNewTenantName] = useState("");

  // CSV Import
  const [showImport, setShowImport] = useState(false);
  const [importTenantId, setImportTenantId] = useState("");
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importStatus, setImportStatus] = useState("");
  const [importing, setImporting] = useState(false);


  const fetchTrackerTenants = useCallback(async () => {
    const res = await fetch(`${API}/api/tracker/tenants`, { headers: headers() });
    if (res.ok) setTrackerTenants(await res.json());
  }, []);

  const fetchTenantUsers = useCallback(async () => {
    const res = await fetch(`${API}/api/users`, { headers: headers() });
    if (res.ok) {
      const data = await res.json();
      setTenantUsers(data.filter((u: any) => u.is_active));
    }
  }, []);

  const fetchStats = useCallback(async () => {
    const res = await fetch(`${API}/api/tracker/stats`, { headers: headers() });
    if (res.ok) setStats(await res.json());
  }, []);

  const fetchEntries = useCallback(async () => {
    setLoading(true);
    const params = new URLSearchParams({ page: String(page), page_size: "25" });
    if (filterTenant) params.set("tracker_tenant_id", filterTenant);
    if (filterStatus) params.set("status", filterStatus);
    if (filterRisk === "yes") params.set("risk_register", "true");
    if (filterRisk === "no") params.set("risk_register", "false");
    if (filterSearch) params.set("search", filterSearch);
    // tenant_user only sees entries assigned to them
    if (!isAdmin && user?.full_name) params.set("assigned_to", user.full_name);
    else if (!isAdmin && user?.email) params.set("assigned_to", user.email);
    const res = await fetch(`${API}/api/tracker?${params}`, { headers: headers() });
    if (res.ok) {
      const data = await res.json();
      setEntries(data.items);
      setTotal(data.total);
      setPages(data.pages);
    }
    setLoading(false);
  }, [page, filterTenant, filterStatus, filterRisk, filterSearch]);

  useEffect(() => { fetchTrackerTenants(); fetchStats(); fetchTenantUsers(); }, []);
  useEffect(() => { fetchEntries(); }, [fetchEntries]);

  const handleSearch = () => { setFilterSearch(searchInput); setPage(1); };

  // ── Inline update ──
  const updateEntry = async (id: string, data: any) => {
    const res = await fetch(`${API}/api/tracker/${id}`, {
      method: "PATCH", headers: headers(), body: JSON.stringify(data),
    });
    if (res.ok) { fetchEntries(); fetchStats(); }
  };

  // ── Add entry ──
  const handleAdd = async () => {
    const body = { ...addForm, count: Number(addForm.count) || 0 };
    if (!body.tracker_tenant_id) delete body.tracker_tenant_id;
    const res = await fetch(`${API}/api/tracker`, {
      method: "POST", headers: headers(), body: JSON.stringify(body),
    });
    if (res.ok) {
      setShowAdd(false);
      setAddForm({ tracker_tenant_id: "", plugin_id: "", plugin_name: "", solution: "", count: 0, assigned_to: "", status: "Open", risk_register: false });
      fetchEntries(); fetchStats();
    }
  };

  // ── Bulk delete ──
  const handleBulkDelete = async () => {
    if (!confirm(`Delete ${selected.size} entries? This cannot be undone.`)) return;
    const res = await fetch(`${API}/api/tracker/bulk`, {
      method: "DELETE", headers: headers(), body: JSON.stringify({ ids: Array.from(selected) }),
    });
    if (res.ok) { setSelected(new Set()); fetchEntries(); fetchStats(); }
  };


  // ── CSV Import ──
  const handleCsvImport = async () => {
    if (!importFile) return;
    setImporting(true);
    setImportStatus("Reading CSV...");

    try {
      // File size limit: 10MB
      if (importFile.size > 10 * 1024 * 1024) { setImportStatus("ERROR: File too large (max 10MB)"); setImporting(false); return; }
      const text = await importFile.text();
      // Remove BOM if present
      const clean = text.replace(/^\uFEFF/, "");
      const lines = clean.split("\n").filter(l => l.trim());
      if (lines.length < 2) { setImportStatus("ERROR: CSV is empty"); setImporting(false); return; }
      if (lines.length > 10001) { setImportStatus("ERROR: Too many rows (max 10,000)"); setImporting(false); return; }

      // Parse header
      const headerLine = lines[0];
      const hCols = headerLine.split(",").map(h => h.trim().replace(/^"|"$/g, "").toLowerCase());

      // Strict column matching — exact Tenable header names only
      const idIdx = hCols.findIndex(h => h === "definition.id");
      const nameIdx = hCols.findIndex(h => h === "definition.name");
      const solIdx = hCols.findIndex(h => h === "definition.solution");
      // Fallback to simplified headers if Tenable format not found
      const idIdxFb = idIdx === -1 ? hCols.findIndex(h => ["plugin_id", "pluginid", "plugin id"].includes(h)) : idIdx;
      const nameIdxFb = nameIdx === -1 ? hCols.findIndex(h => ["plugin_name", "pluginname", "plugin name"].includes(h)) : nameIdx;
      const finalIdIdx = idIdxFb;
      const finalNameIdx = nameIdxFb;
      const finalSolIdx = solIdx; // solution is optional — -1 is fine

      if (finalIdIdx === -1 || finalNameIdx === -1) {
        setImportStatus(`ERROR: Could not find required columns. Need 'definition.id' and 'definition.name'. Found: ${hCols.slice(0,6).join(", ")}...`);
        setImporting(false);
        return;
      }

      // Parse rows — handle quoted CSV fields
      const parseRow = (line: string): string[] => {
        const result: string[] = [];
        let current = "";
        let inQuotes = false;
        for (let i = 0; i < line.length; i++) {
          const ch = line[i];
          if (ch === '"') { inQuotes = !inQuotes; }
          else if (ch === ',' && !inQuotes) { result.push(current.trim()); current = ""; }
          else { current += ch; }
        }
        result.push(current.trim());
        return result;
      };

      // Deduplicate by plugin ID
      const plugins: Record<string, { name: string; solution: string; count: number }> = {};
      for (let i = 1; i < lines.length; i++) {
        const cols = parseRow(lines[i]);
        const pid = cols[finalIdIdx]?.trim();
        const pname = cols[finalNameIdx]?.trim();
        // Skip rows where plugin ID is not numeric (asset IDs, UUIDs etc)
        if (!pid || !pname || !/^\d+$/.test(pid)) continue;

        if (plugins[pid]) {
          plugins[pid].count += 1;
        } else {
          plugins[pid] = {
            name: pname,
            solution: finalSolIdx !== -1 ? (cols[finalSolIdx]?.trim() || "") : "",
            count: 1,
          };
        }
      }

      const uniqueCount = Object.keys(plugins).length;
      const totalRows = Object.values(plugins).reduce((s, p) => s + p.count, 0);
      setImportStatus(`Parsed ${totalRows} rows → ${uniqueCount} unique plugins. Uploading...`);

      // Build bulk payload
      const entries = Object.entries(plugins).map(([pid, data]) => ({
        tracker_tenant_id: importTenantId || undefined,
        plugin_id: pid,
        plugin_name: data.name,
        solution: data.solution || undefined,
        count: data.count,
        status: "Open",
        risk_register: false,
      }));

      const res = await fetch(`${API}/api/tracker/bulk`, {
        method: "POST", headers: headers(), body: JSON.stringify({ entries }),
      });

      if (res.ok) {
        const result = await res.json();
        setImportStatus(`Done! ${result.created} entries imported.`);
        fetchEntries(); fetchStats();
        setTimeout(() => { setShowImport(false); setImportStatus(""); setImportFile(null); setImportTenantId(""); }, 2000);
      } else {
        const err = await res.json().catch(() => ({}));
        setImportStatus(`ERROR: ${err.detail || "Import failed"}`);
      }
    } catch (e: any) {
      setImportStatus(`ERROR: ${e.message}`);
    }
    setImporting(false);
  };

  // ── Tenant CRUD ──
  const addTrackerTenant = async () => {
    if (!newTenantName.trim()) return;
    const res = await fetch(`${API}/api/tracker/tenants`, {
      method: "POST", headers: headers(), body: JSON.stringify({ name: newTenantName.trim() }),
    });
    if (res.ok) { setNewTenantName(""); fetchTrackerTenants(); }
    else { const d = await res.json().catch(() => ({})); alert(d.detail || "Failed"); }
  };

  const deleteTrackerTenant = async (id: string) => {
    if (!confirm("Delete this label? Entries won't be deleted, just unlinked.")) return;
    await fetch(`${API}/api/tracker/tenants/${id}`, { method: "DELETE", headers: headers() });
    fetchTrackerTenants(); fetchEntries();
  };

  // ── Selection ──
  const toggleSelect = (id: string) => {
    setSelected(prev => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  };
  const toggleSelectAll = () => {
    if (selected.size === entries.length) setSelected(new Set());
    else setSelected(new Set(entries.map(e => e.id)));
  };


  const onResizeStart = (col: string, e: React.MouseEvent) => {
    e.preventDefault();
    resizing.current = { col, startX: e.clientX, startW: colWidths[col] };
    const onMove = (ev: MouseEvent) => {
      if (!resizing.current) return;
      const diff = ev.clientX - resizing.current.startX;
      setColWidths(prev => ({
        ...prev,
        [resizing.current!.col]: Math.max(40, resizing.current!.startW + diff),
      }));
    };
    const onUp = () => {
      resizing.current = null;
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const cellStyle: React.CSSProperties = {
    padding: "0.5rem 0.75rem", fontSize: "0.8rem", color: "var(--fg-1)",
    borderBottom: "1px solid var(--border-1)", verticalAlign: "middle",
  };
  const thStyle: React.CSSProperties = {
    ...cellStyle, fontWeight: 600, fontSize: "0.7rem", textTransform: "uppercase",
    letterSpacing: "0.05em", color: "var(--fg-3)", background: "var(--surface-muted)",
    position: "sticky" as const, top: 0, zIndex: 2,
  };

  return (
    <div>
      {/* ── Header ── */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1.25rem" }}>
        <div>
          {embedded ? <h2 style={{ fontSize: "0.95rem", fontWeight: 700, color: "var(--fg-1)", margin: 0 }}>All tracker items</h2>
            : <h1 style={{ fontSize: "1.4rem", fontWeight: 700, color: "var(--fg-1)", margin: 0 }}>
            Vulnerability Tracker
          </h1>}
          <p style={{ fontSize: "0.8rem", color: "var(--fg-3)", margin: "0.25rem 0 0" }}>
            {embedded ? "Every tracker item, including those linked to vulnerability definitions and generated scripts" : "Operational remediation tracking across tenants"}
          </p>
        </div>
        <div style={{ display: "flex", gap: "0.5rem" }}>
          {isAdmin && (
            <>
              <button onClick={() => setShowTenantMgr(true)} style={{
                padding: "0.5rem 1rem", background: "transparent", border: "1px solid var(--border-2)",
                borderRadius: "6px", color: "var(--fg-2)", fontSize: "0.8rem", fontWeight: 600, cursor: "pointer",
              }}>Manage Labels</button>
              <button onClick={() => setShowImport(true)} style={{
                padding: "0.5rem 1rem", background: "transparent", border: "1px solid var(--accent-primary)",
                borderRadius: "6px", color: "var(--accent-primary)", fontSize: "0.8rem", fontWeight: 600, cursor: "pointer",
              }}>↑ Import CSV</button>
              <button onClick={() => setShowAdd(true)} style={{
                padding: "0.5rem 1rem", background: "var(--accent-primary)", border: "none",
                borderRadius: "6px", color: "#fff", fontSize: "0.8rem", fontWeight: 600, cursor: "pointer",
              }}>+ Add Entry</button>
            </>
          )}
        </div>
      </div>

      {/* ── Stat Cards ── */}
      {stats && isAdmin && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))", gap: "0.75rem", marginBottom: "1.25rem" }}>
          {[
            { label: "Total", value: stats.total, color: "var(--accent-primary)" },
            { label: "Open", value: stats.status_counts["Open"] || 0, color: "#dc2626" },
            { label: "In Progress", value: stats.status_counts["In Progress"] || 0, color: "#d97706" },
            { label: "Remediated", value: stats.status_counts["Remediated"] || 0, color: "#16a34a" },
            { label: "Risk Register", value: stats.risk_register_count, color: "#8B5CF6" },
          ].map(c => (
            <div key={c.label} style={{
              background: "var(--surface-card)", border: "1px solid var(--border-1)",
              borderRadius: "8px", padding: "1rem",
            }}>
              <div style={{ fontSize: "0.7rem", color: "var(--fg-3)", fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.05em" }}>{c.label}</div>
              <div style={{ fontSize: "1.5rem", fontWeight: 700, color: c.color, marginTop: "0.25rem" }}>{c.value}</div>
            </div>
          ))}
        </div>
      )}

      {/* ── Filters ── */}
      <div style={{
        display: "flex", flexWrap: "wrap", gap: "0.5rem", marginBottom: "1rem",
        background: "var(--surface-card)", border: "1px solid var(--border-1)",
        borderRadius: "8px", padding: "0.75rem",
      }}>
        <select value={filterTenant} onChange={e => { setFilterTenant(e.target.value); setPage(1); }}
          style={{ padding: "0.4rem 0.6rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.8rem" }}>
          <option value="">All Labels</option>
          {trackerTenants.map(t => <option key={t.id} value={t.id}>{t.name}</option>)}
        </select>
        <select value={filterStatus} onChange={e => { setFilterStatus(e.target.value); setPage(1); }}
          style={{ padding: "0.4rem 0.6rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.8rem" }}>
          <option value="">All Statuses</option>
          {STATUSES.map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <select value={filterRisk} onChange={e => { setFilterRisk(e.target.value); setPage(1); }}
          style={{ padding: "0.4rem 0.6rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.8rem" }}>
          <option value="">Risk Register</option>
          <option value="yes">Yes</option>
          <option value="no">No</option>
        </select>
        <div style={{ display: "flex", gap: "0.25rem", flex: 1, minWidth: "200px" }}>
          <input value={searchInput} onChange={e => setSearchInput(e.target.value)}
            onKeyDown={e => e.key === "Enter" && handleSearch()}
            placeholder="Search plugin name, ID, solution..."
            style={{ flex: 1, padding: "0.4rem 0.6rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.8rem" }} />
          <button onClick={handleSearch} style={{
            padding: "0.4rem 0.75rem", background: "var(--accent-primary)", border: "none",
            borderRadius: "6px", color: "#fff", fontSize: "0.8rem", cursor: "pointer",
          }}>Search</button>
        </div>
        {(filterTenant || filterStatus || filterRisk || filterSearch) && (
          <button onClick={() => { setFilterTenant(""); setFilterStatus(""); setFilterRisk(""); setFilterSearch(""); setSearchInput(""); setPage(1); }}
            style={{ padding: "0.4rem 0.75rem", background: "transparent", border: "1px solid var(--border-2)", borderRadius: "6px", color: "var(--fg-2)", fontSize: "0.8rem", cursor: "pointer" }}>
            Clear
          </button>
        )}
      </div>

      {/* ── Bulk Action Bar ── */}
      {selected.size > 0 && isAdmin && (
        <div style={{
          display: "flex", alignItems: "center", gap: "1rem", padding: "0.6rem 1rem",
          background: "var(--accent-primary-bg)", border: "1px solid var(--accent-primary-border)",
          borderRadius: "8px", marginBottom: "0.75rem",
        }}>
          <span style={{ fontSize: "0.8rem", fontWeight: 600, color: "var(--accent-primary)" }}>{selected.size} selected</span>
          <button onClick={handleBulkDelete} style={{
            padding: "0.35rem 0.75rem", background: "#dc2626", border: "none",
            borderRadius: "6px", color: "#fff", fontSize: "0.75rem", fontWeight: 600, cursor: "pointer",
          }}>Delete Selected</button>
          <button onClick={() => setSelected(new Set())} style={{
            padding: "0.35rem 0.75rem", background: "transparent", border: "1px solid var(--border-2)",
            borderRadius: "6px", color: "var(--fg-2)", fontSize: "0.75rem", cursor: "pointer",
          }}>Clear</button>
        </div>
      )}

      {/* ── Table ── */}
      <div style={{
        background: "var(--surface-card)", border: "1px solid var(--border-1)",
        borderRadius: "8px", overflowX: "auto",
      }}>
        <table style={{ width: "100%", borderCollapse: "collapse", minWidth: "1100px" }}>
          <thead>
            <tr>
              {isAdmin && (
                <th style={{ ...thStyle, width: "36px", textAlign: "center" }}>
                  <input type="checkbox" checked={entries.length > 0 && selected.size === entries.length}
                    onChange={toggleSelectAll} style={{ cursor: "pointer" }} />
                </th>
              )}
              {[
                { key: "tenant", label: "Label" },
                { key: "plugin_id", label: "Plugin ID" },
                { key: "plugin_name", label: "Plugin Name" },
                { key: "count", label: "Count" },
                { key: "assigned", label: "Assigned To" },
                { key: "status", label: "Status" },
                { key: "risk", label: "Risk Reg." },
                { key: "target", label: "Target Date" },
                { key: "expand", label: "" },
              ].map(col => (
                <th key={col.key} style={{ ...thStyle, width: colWidths[col.key], position: "relative", userSelect: "none" }}>
                  {col.label}
                  <div
                    onMouseDown={e => onResizeStart(col.key, e)}
                    style={{
                      position: "absolute", right: 0, top: 0, bottom: 0, width: "5px",
                      cursor: "col-resize", background: "transparent",
                      borderRight: "2px solid transparent",
                      transition: "border-color 0.15s",
                    }}
                    onMouseOver={e => (e.currentTarget.style.borderRightColor = "var(--accent-primary)")}
                    onMouseOut={e => (e.currentTarget.style.borderRightColor = "transparent")}
                  />
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={10} style={{ ...cellStyle, textAlign: "center", padding: "2rem", color: "var(--fg-3)" }}>Loading...</td></tr>
            ) : entries.length === 0 ? (
              <tr><td colSpan={10} style={{ ...cellStyle, textAlign: "center", padding: "2rem", color: "var(--fg-3)" }}>
                No entries yet. {isAdmin ? 'Click "+ Add Entry" to start tracking.' : ""}
              </td></tr>
            ) : entries.map(entry => (
              <React.Fragment key={entry.id}>
              <tr style={{
                background: selected.has(entry.id) ? "var(--accent-primary-bg)" : "transparent",
                cursor: "pointer",
              }}>
                {isAdmin && (
                  <td style={{ ...cellStyle, textAlign: "center" }}>
                    <input type="checkbox" checked={selected.has(entry.id)}
                      onChange={() => toggleSelect(entry.id)} style={{ cursor: "pointer" }} />
                  </td>
                )}
                <td style={cellStyle}>
                  <span style={{
                    padding: "0.15rem 0.5rem", borderRadius: "9999px", fontSize: "0.7rem", fontWeight: 600,
                    background: "var(--surface-muted)", color: "var(--fg-2)", border: "1px solid var(--border-1)",
                  }}>{entry.tracker_tenant_name || "—"}</span>
                </td>
                <td style={{ ...cellStyle, width: colWidths.plugin_id, fontFamily: "var(--font-mono)", fontSize: "0.75rem", color: "var(--fg-3)" }}>
                  {entry.plugin_id || "—"}
                </td>
                <td style={{ ...cellStyle, width: colWidths.plugin_name, fontWeight: 500 }} onClick={() => setExpandedRow(expandedRow === entry.id ? null : entry.id)}>
                  {entry.plugin_name}
                </td>
                <td style={{ ...cellStyle, width: colWidths.count, textAlign: "center", fontWeight: 600 }}>{entry.count ?? 0}</td>
                <td style={cellStyle}>
                  {isAdmin ? (
                    <select value={entry.assigned_to || ""}
                      onChange={e => { updateEntry(entry.id, { assigned_to: e.target.value }); setEntries(prev => prev.map(x => x.id === entry.id ? { ...x, assigned_to: e.target.value } : x)); }}
                      style={{ width: "100%", border: "none", background: "transparent", color: "var(--fg-1)", fontSize: "0.8rem", outline: "none", padding: "0.2rem 0", cursor: "pointer" }}>
                      <option value="">— Unassigned —</option>
                      {tenantUsers.map(u => (
                        <option key={u.id} value={u.full_name || u.email}>{u.full_name || u.email}</option>
                      ))}
                    </select>
                  ) : (
                    <span style={{ fontSize: "0.8rem", color: "var(--fg-1)" }}>{entry.assigned_to || "—"}</span>
                  )}
                </td>
                <td style={cellStyle}>
                  <select value={entry.status}
                    onChange={e => { updateEntry(entry.id, { status: e.target.value }); setEntries(prev => prev.map(x => x.id === entry.id ? { ...x, status: e.target.value } : x)); }}
                    style={{
                      padding: "0.25rem 0.5rem", borderRadius: "6px", fontSize: "0.75rem", fontWeight: 600,
                      border: "1px solid var(--border-1)", cursor: "pointer",
                      background: STATUS_COLORS[entry.status] || "var(--surface-muted)", color: "#1E293B",
                    }}>
                    {STATUSES.map(s => <option key={s} value={s}>{s}</option>)}
                  </select>
                </td>
                <td style={{ ...cellStyle, width: colWidths.risk, textAlign: "center" }}>
                  <input type="checkbox" checked={entry.risk_register}
                    disabled={!isAdmin}
                    onChange={e => { updateEntry(entry.id, { risk_register: e.target.checked }); setEntries(prev => prev.map(x => x.id === entry.id ? { ...x, risk_register: e.target.checked } : x)); }}
                    style={{ cursor: isAdmin ? "pointer" : "default" }} />
                </td>
                <td style={{ ...cellStyle, width: colWidths.target, fontFamily: "var(--font-mono)", fontSize: "0.75rem", color: "var(--fg-3)" }}>
                  {entry.target_fix_date || "—"}
                </td>
                <td style={{ ...cellStyle, textAlign: "center" }}>
                  <span onClick={() => setExpandedRow(expandedRow === entry.id ? null : entry.id)}
                    style={{ cursor: "pointer", fontSize: "0.85rem", color: "var(--fg-3)" }}>
                    {expandedRow === entry.id ? "▲" : "▼"}
                  </span>
                </td>
              </tr>
              {expandedRow === entry.id && (
              <tr key={`${entry.id}-detail`}>
                <td colSpan={isAdmin ? 10 : 9} style={{ padding: "1rem 1.5rem", background: "var(--surface-muted)", borderBottom: "1px solid var(--border-1)" }}>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "1rem", maxWidth: "1100px" }}>
                    <div>
                      <label style={{ fontSize: "0.7rem", fontWeight: 600, color: "var(--fg-3)", textTransform: "uppercase", display: "block", marginBottom: "0.25rem" }}>Solution</label>
                      <div style={{ fontSize: "0.8rem", color: "var(--fg-1)", whiteSpace: "pre-wrap", lineHeight: 1.5 }}>{entry.solution || "—"}</div>
                    </div>
                    <div>
                      <label style={{ fontSize: "0.7rem", fontWeight: 600, color: "var(--fg-3)", textTransform: "uppercase", display: "block", marginBottom: "0.25rem" }}>Engineer Comment</label>
                      <textarea value={entry.engineer_comment || ""} rows={3} placeholder="Progress notes..."
                        onChange={e => setEntries(prev => prev.map(x => x.id === entry.id ? { ...x, engineer_comment: e.target.value } : x))}
                        onBlur={e => updateEntry(entry.id, { engineer_comment: e.target.value })}
                        style={{ width: "100%", border: "1px solid var(--border-2)", background: "var(--surface-card)", color: "var(--fg-1)", fontSize: "0.8rem", borderRadius: "6px", padding: "0.4rem", resize: "vertical" }} />
                    </div>
                    <div>
                      <label style={{ fontSize: "0.7rem", fontWeight: 600, color: "var(--fg-3)", textTransform: "uppercase", display: "block", marginBottom: "0.25rem" }}>Blocker Comment</label>
                      <textarea value={entry.blocker_comment || ""} rows={3} placeholder="What's blocking remediation..."
                        onChange={e => setEntries(prev => prev.map(x => x.id === entry.id ? { ...x, blocker_comment: e.target.value } : x))}
                        onBlur={e => updateEntry(entry.id, { blocker_comment: e.target.value })}
                        style={{ width: "100%", border: "1px solid var(--border-2)", background: "var(--surface-card)", color: "var(--fg-1)", fontSize: "0.8rem", borderRadius: "6px", padding: "0.4rem", resize: "vertical" }} />
                    </div>
                  </div>
                  {isAdmin && (
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: "0.75rem", maxWidth: "1100px" }}>
                      <div style={{ display: "flex", gap: "1rem", alignItems: "center" }}>
                        <div>
                          <label style={{ fontSize: "0.7rem", fontWeight: 600, color: "var(--fg-3)", textTransform: "uppercase", display: "block", marginBottom: "0.25rem" }}>Target Fix Date</label>
                          <input type="date" value={entry.target_fix_date || ""}
                            onChange={e => { updateEntry(entry.id, { target_fix_date: e.target.value || null }); setEntries(prev => prev.map(x => x.id === entry.id ? { ...x, target_fix_date: e.target.value } : x)); }}
                            style={{ padding: "0.35rem 0.5rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-card)", color: "var(--fg-1)", fontSize: "0.8rem", fontFamily: "var(--font-mono)" }} />
                        </div>
                      </div>
                      <button onClick={async () => {
                        if (!confirm("Delete this entry?")) return;
                        await fetch(`${API}/api/tracker/${entry.id}`, { method: "DELETE", headers: headers() });
                        setExpandedRow(null); fetchEntries(); fetchStats();
                      }} style={{
                        padding: "0.35rem 0.75rem", background: "#dc2626", border: "none",
                        borderRadius: "6px", color: "#fff", fontSize: "0.75rem", fontWeight: 600, cursor: "pointer",
                      }}>Delete Entry</button>
                    </div>
                  )}
                </td>
              </tr>
              )}
              </React.Fragment>
            ))}
          </tbody>
        </table>
      </div>

      {/* ── Pagination ── */}
      {pages > 1 && (
        <div style={{ display: "flex", justifyContent: "center", gap: "0.5rem", marginTop: "1rem" }}>
          <button disabled={page <= 1} onClick={() => setPage(p => p - 1)}
            style={{ padding: "0.4rem 0.75rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-card)", color: "var(--fg-2)", fontSize: "0.8rem", cursor: page <= 1 ? "default" : "pointer", opacity: page <= 1 ? 0.5 : 1 }}>
            ← Prev
          </button>
          <span style={{ padding: "0.4rem 0.75rem", fontSize: "0.8rem", color: "var(--fg-3)" }}>
            Page {page} of {pages} ({total} entries)
          </span>
          <button disabled={page >= pages} onClick={() => setPage(p => p + 1)}
            style={{ padding: "0.4rem 0.75rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-card)", color: "var(--fg-2)", fontSize: "0.8rem", cursor: page >= pages ? "default" : "pointer", opacity: page >= pages ? 0.5 : 1 }}>
            Next →
          </button>
        </div>
      )}

      {/* ── Add Entry Modal ── */}
      {showAdd && (
        <div style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,0.5)", display: "flex", alignItems: "center", justifyContent: "center", zIndex: 100 }}
          onClick={() => setShowAdd(false)}>
          <div onClick={e => e.stopPropagation()} style={{
            background: "var(--surface-card)", border: "1px solid var(--border-1)",
            borderRadius: "12px", padding: "1.5rem", width: "100%", maxWidth: "520px",
            boxShadow: "0 25px 50px rgba(0,0,0,0.3)",
          }}>
            <h2 style={{ fontSize: "1.1rem", fontWeight: 700, color: "var(--fg-1)", marginBottom: "1rem" }}>Add Tracker Entry</h2>
            <div style={{ display: "flex", flexDirection: "column", gap: "0.6rem" }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.6rem" }}>
                <select value={addForm.tracker_tenant_id} onChange={e => setAddForm({ ...addForm, tracker_tenant_id: e.target.value })}
                  style={{ padding: "0.5rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.85rem" }}>
                  <option value="">— Select Label —</option>
                  {trackerTenants.map(t => <option key={t.id} value={t.id}>{t.name}</option>)}
                </select>
                <input placeholder="Plugin ID" value={addForm.plugin_id} onChange={e => setAddForm({ ...addForm, plugin_id: e.target.value })}
                  style={{ padding: "0.5rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.85rem" }} />
              </div>
              <input placeholder="Plugin Name *" value={addForm.plugin_name} onChange={e => setAddForm({ ...addForm, plugin_name: e.target.value })}
                style={{ padding: "0.5rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.85rem" }} />
              <textarea placeholder="Solution" value={addForm.solution} onChange={e => setAddForm({ ...addForm, solution: e.target.value })} rows={2}
                style={{ padding: "0.5rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.85rem", resize: "vertical" }} />
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1.4fr", gap: "0.6rem" }}>
                <input type="number" placeholder="Count" value={addForm.count} onChange={e => setAddForm({ ...addForm, count: e.target.value })}
                  style={{ padding: "0.5rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.85rem" }} />
                <select value={addForm.assigned_to} onChange={e => setAddForm({ ...addForm, assigned_to: e.target.value })}
                  style={{ padding: "0.5rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.85rem" }}>
                  <option value="">— Unassigned —</option>
                  {tenantUsers.map(u => (
                    <option key={u.id} value={u.full_name || u.email}>{u.full_name || u.email}</option>
                  ))}
                </select>
                <select value={addForm.status} onChange={e => setAddForm({ ...addForm, status: e.target.value })}
                  style={{ padding: "0.5rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.85rem" }}>
                  {STATUSES.map(s => <option key={s} value={s}>{s}</option>)}
                </select>
              </div>
              <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", fontSize: "0.85rem", color: "var(--fg-2)" }}>
                <input type="checkbox" checked={addForm.risk_register} onChange={e => setAddForm({ ...addForm, risk_register: e.target.checked })} /> Risk Register
              </label>
              <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem", marginTop: "0.5rem" }}>
                <button onClick={() => setShowAdd(false)} style={{
                  padding: "0.5rem 1rem", background: "transparent", border: "1px solid var(--border-2)",
                  borderRadius: "6px", color: "var(--fg-2)", fontSize: "0.85rem", cursor: "pointer",
                }}>Cancel</button>
                <button onClick={handleAdd} disabled={!addForm.plugin_name.trim()} style={{
                  padding: "0.5rem 1rem", background: "var(--accent-primary)", border: "none",
                  borderRadius: "6px", color: "#fff", fontSize: "0.85rem", fontWeight: 600, cursor: "pointer",
                  opacity: addForm.plugin_name.trim() ? 1 : 0.5,
                }}>Add</button>
              </div>
            </div>
          </div>
        </div>
      )}


      {/* ── Import CSV Modal ── */}
      {showImport && (
        <div style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,0.5)", display: "flex", alignItems: "center", justifyContent: "center", zIndex: 100 }}
          onClick={() => { if (!importing) { setShowImport(false); setImportStatus(""); setImportFile(null); } }}>
          <div onClick={e => e.stopPropagation()} style={{
            background: "var(--surface-card)", border: "1px solid var(--border-1)",
            borderRadius: "12px", padding: "1.5rem", width: "100%", maxWidth: "480px",
            boxShadow: "0 25px 50px rgba(0,0,0,0.3)",
          }}>
            <h2 style={{ fontSize: "1.1rem", fontWeight: 700, color: "var(--fg-1)", marginBottom: "0.5rem" }}>Import Tenable CSV</h2>
            <p style={{ fontSize: "0.8rem", color: "var(--fg-3)", marginBottom: "1rem" }}>
              CSV must have <code style={{ background: "var(--surface-muted)", padding: "0.1rem 0.3rem", borderRadius: "3px", fontSize: "0.75rem" }}>definition.id</code> and <code style={{ background: "var(--surface-muted)", padding: "0.1rem 0.3rem", borderRadius: "3px", fontSize: "0.75rem" }}>definition.name</code> columns. Duplicates are auto-counted.
            </p>
            <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
              <select value={importTenantId} onChange={e => setImportTenantId(e.target.value)}
                style={{ padding: "0.5rem", borderRadius: "6px", border: "1px solid var(--border-2)", background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.85rem" }}>
                <option value="">— Assign Tenant Label (optional) —</option>
                {trackerTenants.map(t => <option key={t.id} value={t.id}>{t.name}</option>)}
              </select>
              <div style={{
                border: "2px dashed var(--border-2)", borderRadius: "8px", padding: "1.5rem",
                textAlign: "center", cursor: "pointer", background: "var(--surface-muted)",
                transition: "border-color 0.15s",
              }}
                onClick={() => document.getElementById("csv-import-input")?.click()}>
                <input id="csv-import-input" type="file" accept=".csv" style={{ display: "none" }}
                  onChange={e => { if (e.target.files?.[0]) setImportFile(e.target.files[0]); }} />
                {importFile ? (
                  <div>
                    <div style={{ fontSize: "0.85rem", fontWeight: 600, color: "var(--fg-1)" }}>{importFile.name}</div>
                    <div style={{ fontSize: "0.75rem", color: "var(--fg-3)", marginTop: "0.25rem" }}>
                      {(importFile.size / 1024).toFixed(1)} KB — click to change
                    </div>
                  </div>
                ) : (
                  <div>
                    <div style={{ fontSize: "1.5rem", marginBottom: "0.25rem" }}>📄</div>
                    <div style={{ fontSize: "0.85rem", color: "var(--fg-2)" }}>Click to select CSV file</div>
                  </div>
                )}
              </div>
              {importStatus && (
                <div style={{
                  padding: "0.5rem 0.75rem", borderRadius: "6px", fontSize: "0.8rem",
                  background: importStatus.startsWith("ERROR") ? "rgba(220,38,38,0.1)" : importStatus.startsWith("Done") ? "rgba(22,163,74,0.1)" : "var(--surface-muted)",
                  color: importStatus.startsWith("ERROR") ? "#dc2626" : importStatus.startsWith("Done") ? "#16a34a" : "var(--fg-2)",
                  border: `1px solid ${importStatus.startsWith("ERROR") ? "rgba(220,38,38,0.3)" : importStatus.startsWith("Done") ? "rgba(22,163,74,0.3)" : "var(--border-1)"}`,
                }}>
                  {importStatus}
                </div>
              )}
              <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem" }}>
                <button onClick={() => { setShowImport(false); setImportStatus(""); setImportFile(null); }}
                  disabled={importing}
                  style={{ padding: "0.5rem 1rem", background: "transparent", border: "1px solid var(--border-2)", borderRadius: "6px", color: "var(--fg-2)", fontSize: "0.85rem", cursor: "pointer" }}>
                  Cancel
                </button>
                <button onClick={handleCsvImport} disabled={!importFile || importing}
                  style={{
                    padding: "0.5rem 1rem", background: "var(--accent-primary)", border: "none",
                    borderRadius: "6px", color: "#fff", fontSize: "0.85rem", fontWeight: 600, cursor: "pointer",
                    opacity: (!importFile || importing) ? 0.5 : 1,
                  }}>
                  {importing ? "Importing..." : "Import"}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ── Tenant Label Manager Modal ── */}
      {showTenantMgr && (
        <div style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,0.5)", display: "flex", alignItems: "center", justifyContent: "center", zIndex: 100 }}
          onClick={() => setShowTenantMgr(false)}>
          <div onClick={e => e.stopPropagation()} style={{
            background: "var(--surface-card)", border: "1px solid var(--border-1)",
            borderRadius: "12px", padding: "1.5rem", width: "100%", maxWidth: "400px",
            boxShadow: "0 25px 50px rgba(0,0,0,0.3)",
          }}>
            <h2 style={{ fontSize: "1.1rem", fontWeight: 700, color: "var(--fg-1)", marginBottom: "1rem" }}>Manage Tenant Labels</h2>
            <p style={{ fontSize: "0.8rem", color: "var(--fg-3)", marginBottom: "1rem" }}>
              Labels group tracked vulnerabilities (e.g. AWC, FB, FR).
            </p>
            <div style={{ display: "flex", gap: "0.5rem", marginBottom: "1rem" }}>
              <input value={newTenantName} onChange={e => setNewTenantName(e.target.value)}
                onKeyDown={e => e.key === "Enter" && addTrackerTenant()}
                placeholder="New label name..." style={{
                flex: 1, padding: "0.5rem", borderRadius: "6px", border: "1px solid var(--border-2)",
                background: "var(--surface-app)", color: "var(--fg-1)", fontSize: "0.85rem",
              }} />
              <button onClick={addTrackerTenant} style={{
                padding: "0.5rem 1rem", background: "var(--accent-primary)", border: "none",
                borderRadius: "6px", color: "#fff", fontSize: "0.85rem", fontWeight: 600, cursor: "pointer",
              }}>Add</button>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: "0.4rem" }}>
              {trackerTenants.length === 0 ? (
                <p style={{ fontSize: "0.8rem", color: "var(--fg-3)", textAlign: "center", padding: "1rem" }}>No labels yet.</p>
              ) : trackerTenants.map(t => (
                <div key={t.id} style={{
                  display: "flex", justifyContent: "space-between", alignItems: "center",
                  padding: "0.5rem 0.75rem", background: "var(--surface-muted)", borderRadius: "6px",
                }}>
                  <span style={{ fontSize: "0.85rem", fontWeight: 600, color: "var(--fg-1)" }}>{t.name}</span>
                  <button onClick={() => deleteTrackerTenant(t.id)} style={{
                    background: "transparent", border: "none", color: "#dc2626",
                    fontSize: "0.75rem", fontWeight: 600, cursor: "pointer",
                  }}>✕</button>
                </div>
              ))}
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", marginTop: "1rem" }}>
              <button onClick={() => setShowTenantMgr(false)} style={{
                padding: "0.5rem 1rem", background: "transparent", border: "1px solid var(--border-2)",
                borderRadius: "6px", color: "var(--fg-2)", fontSize: "0.85rem", cursor: "pointer",
              }}>Done</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
