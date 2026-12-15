"use client";

import { useEffect, useState, useCallback, useRef } from "react";
import { useAuth } from "@/context/AuthContext";
import { Download, Trash2, UploadCloud, Settings2, AlertTriangle, CheckCircle2, XCircle, Loader2 } from "lucide-react";

type Upload = {
  id: string;
  filename: string;
  status: string;
  finding_count: number;
  created_at: string;
  file_purged_at: string | null;
  file_available: boolean;
};

type DeleteMode = "file_only" | "full";

type UploadProgress = {
  upload_id: string;
  status: "pending" | "parsing" | "completed" | "failed";
  processed: number;
  total: number;
  inserted: number;
  skipped: number;
  errors: number;
  error_message: string | null;
};

type UploadModalState =
  | { phase: "idle" }
  | { phase: "uploading"; filename: string; filesize: string }
  | { phase: "parsing"; filename: string; upload_id: string; progress: UploadProgress }
  | { phase: "done"; filename: string; progress: UploadProgress }
  | { phase: "failed"; filename: string; error: string };

const API = process.env.NEXT_PUBLIC_API_URL ?? "";

function authHeaders(): Record<string, string> {
  const token = typeof window !== "undefined" ? localStorage.getItem("vulnops_token") : null;
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

// ─── CSV Format Panel ────────────────────────────────────────────────────────

const REQUIRED_COLS = [
  { col: "definition.id", desc: "Plugin ID" },
  { col: "definition.name", desc: "Plugin name" },
  { col: "severity", desc: "Critical / High / Medium / Low / Info" },
  { col: "output", desc: "Plugin output text" },
];

const OPTIONAL_COLS = [
  { col: "definition.family", desc: "Plugin family" },
  { col: "definition.synopsis", desc: "Short description" },
  { col: "definition.description", desc: "Full description" },
  { col: "definition.solution", desc: "Remediation guidance" },
  { col: "definition.cvss3.base_score", desc: "CVSS v3 base score" },
  { col: "definition.vpr.score", desc: "Tenable VPR score" },
  { col: "definition.unsupported_by_vendor", desc: "TRUE/FALSE — vendor support flag" },
  { col: "definition.exploitability_ease", desc: "e.g. Exploits are available" },
  { col: "definition.exploited_by_malware", desc: "Boolean" },
  { col: "definition.vpr_v2.drivers_on_cisa_kev", desc: "CISA KEV flag" },
  { col: "definition.vpr_v2.age_of_vuln", desc: "Age bucket (optional)" },
  { col: "asset.operating_system", desc: "OS name (optional)" },
];

function CsvFormatPanel() {
  const [open, setOpen] = useState(false);
  const allCols = [...REQUIRED_COLS.map(c => c.col), ...OPTIONAL_COLS.map(c => c.col)].join(",");

  return (
    <div className="card" style={{ padding: "1rem 1.25rem" }}>
      <button
        onClick={() => setOpen(o => !o)}
        style={{
          background: "none", border: "none", cursor: "pointer",
          display: "flex", alignItems: "center", gap: "0.5rem",
          width: "100%", padding: 0,
        }}
      >
        <span style={{ fontSize: "0.875rem", fontWeight: 600, color: "var(--fg-1)" }}>
          📋 CSV Format Requirements
        </span>
        <span style={{ marginLeft: "auto", fontSize: "0.75rem", color: "var(--fg-3)" }}>
          {open ? "▲ Hide" : "▼ Show"}
        </span>
      </button>

      {open && (
        <div style={{ marginTop: "1rem" }}>
          <p style={{ fontSize: "0.8rem", color: "var(--fg-3)", marginBottom: "1rem" }}>
            VulnOps accepts <strong>Tenable Vulnerability Management CSV exports</strong> only.
            Only the columns below are processed — all other columns are stripped immediately
            on upload. The original file is never stored.
          </p>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1rem" }}>
            <div>
              <div style={{
                fontSize: "0.7rem", fontWeight: 700, letterSpacing: "0.08em",
                textTransform: "uppercase", color: "var(--danger)", marginBottom: "0.5rem",
              }}>
                Required — upload fails without these
              </div>
              {REQUIRED_COLS.map(({ col, desc }) => (
                <div key={col} style={{
                  display: "flex", flexDirection: "column", gap: "0.1rem",
                  padding: "0.4rem 0.6rem", marginBottom: "0.35rem",
                  background: "var(--surface-muted)",
                  border: "1px solid var(--border-default)",
                  borderLeft: "3px solid var(--danger)",
                  borderRadius: "4px",
                }}>
                  <code style={{ fontSize: "0.75rem", color: "var(--accent-primary)", fontFamily: "var(--font-mono)" }}>{col}</code>
                  <span style={{ fontSize: "0.72rem", color: "var(--fg-3)" }}>{desc}</span>
                </div>
              ))}
            </div>
            <div>
              <div style={{
                fontSize: "0.7rem", fontWeight: 700, letterSpacing: "0.08em",
                textTransform: "uppercase", color: "var(--fg-3)", marginBottom: "0.5rem",
              }}>
                Optional — used if present
              </div>
              {OPTIONAL_COLS.map(({ col, desc }) => (
                <div key={col} style={{
                  display: "flex", flexDirection: "column", gap: "0.1rem",
                  padding: "0.4rem 0.6rem", marginBottom: "0.35rem",
                  background: "var(--surface-muted)",
                  border: "1px solid var(--border-default)",
                  borderLeft: "3px solid var(--border-default)",
                  borderRadius: "4px",
                }}>
                  <code style={{ fontSize: "0.75rem", color: "var(--fg-2)", fontFamily: "var(--font-mono)" }}>{col}</code>
                  <span style={{ fontSize: "0.72rem", color: "var(--fg-3)" }}>{desc}</span>
                </div>
              ))}
            </div>
          </div>

          <div style={{ marginTop: "1rem", display: "flex", alignItems: "center", gap: "0.75rem" }}>
            <span style={{ fontSize: "0.75rem", color: "var(--fg-3)" }}>All columns:</span>
            <code style={{
              fontSize: "0.7rem", color: "var(--fg-2)", fontFamily: "var(--font-mono)",
              background: "var(--surface-muted)", padding: "0.25rem 0.5rem",
              borderRadius: "4px", border: "1px solid var(--border-default)",
              flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
            }}>
              {allCols}
            </code>
            <button
              onClick={() => navigator.clipboard.writeText(allCols)}
              style={{
                fontSize: "0.75rem", padding: "0.25rem 0.6rem",
                background: "var(--accent-primary)", color: "#fff",
                border: "none", borderRadius: "4px", cursor: "pointer",
              }}
            >
              Copy
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

// ─── Upload Progress Modal ────────────────────────────────────────────────────

function ProgressBar({ pct, color = "var(--accent-primary)" }: { pct: number; color?: string }) {
  return (
    <div style={{
      width: "100%", height: "6px", borderRadius: "3px",
      background: "var(--surface-muted)", overflow: "hidden",
    }}>
      <div style={{
        height: "100%", borderRadius: "3px",
        background: color,
        width: `${Math.min(100, Math.max(0, pct))}%`,
        transition: "width 0.4s ease",
      }} />
    </div>
  );
}

function statusLabel(state: UploadModalState): string {
  switch (state.phase) {
    case "uploading": return "Sending file to server…";
    case "parsing": {
      const p = state.progress;
      if (p.total > 0) return `Parsing rows (${p.processed.toLocaleString()} / ${p.total.toLocaleString()})…`;
      return "Validating CSV…";
    }
    case "done": return "Import complete";
    case "failed": return "Import failed";
    default: return "";
  }
}

function progressPct(state: UploadModalState): number {
  if (state.phase === "uploading") return 10;
  if (state.phase === "parsing") {
    const p = state.progress;
    if (p.total === 0) return 15;
    return 15 + (p.processed / p.total) * 80;
  }
  if (state.phase === "done") return 100;
  return 0;
}

function UploadModal({
  state,
  onClose,
}: {
  state: UploadModalState;
  onClose: () => void;
}) {
  if (state.phase === "idle") return null;

  const isDone = state.phase === "done" || state.phase === "failed";
  const pct = progressPct(state);
  const barColor = state.phase === "failed" ? "#dc2626" : state.phase === "done" ? "var(--success, #22c55e)" : "var(--accent-primary)";

  return (
    <div style={{
      position: "fixed", inset: 0, background: "rgba(0,0,0,0.5)",
      display: "flex", alignItems: "center", justifyContent: "center", zIndex: 50,
    }}>
      <div className="card" style={{ width: "480px", maxWidth: "90vw", padding: "1.5rem" }}>
        {/* Header */}
        <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", marginBottom: "1.25rem" }}>
          {state.phase === "done" && <CheckCircle2 size={20} color="var(--success, #22c55e)" />}
          {state.phase === "failed" && <XCircle size={20} color="#dc2626" />}
          {(state.phase === "uploading" || state.phase === "parsing") && (
            <Loader2 size={20} color="var(--accent-primary)" style={{ animation: "spin 1s linear infinite" }} />
          )}
          <h3 style={{ fontSize: "1rem", fontWeight: 600, color: "var(--fg-1)", margin: 0 }}>
            {state.phase === "done" ? "Import Complete" :
             state.phase === "failed" ? "Import Failed" :
             "Importing CSV…"}
          </h3>
        </div>

        {/* Filename */}
        <div style={{
          fontSize: "0.8rem", fontFamily: "var(--font-mono)",
          color: "var(--fg-2)", marginBottom: "1rem",
          padding: "0.4rem 0.6rem", background: "var(--surface-muted)",
          borderRadius: "4px", border: "1px solid var(--border-default)",
          overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
        }}>
          {"filename" in state ? state.filename : ""}
          {"filesize" in state && (
            <span style={{ marginLeft: "0.5rem", color: "var(--fg-3)" }}>
              ({state.filesize})
            </span>
          )}
        </div>

        {/* Progress bar */}
        <ProgressBar pct={pct} color={barColor} />

        {/* Status label */}
        <div style={{
          fontSize: "0.8rem", color: "var(--fg-3)",
          marginTop: "0.5rem", marginBottom: "1rem",
        }}>
          {statusLabel(state)}
        </div>

        {/* Done summary */}
        {state.phase === "done" && (
          <div style={{
            display: "grid", gridTemplateColumns: "1fr 1fr 1fr",
            gap: "0.75rem", marginBottom: "1rem",
          }}>
            {[
              { label: "Imported", value: state.progress.inserted, color: "var(--success, #22c55e)" },
              { label: "Duplicates skipped", value: state.progress.skipped, color: "var(--fg-3)" },
              { label: "Errors", value: state.progress.errors, color: state.progress.errors > 0 ? "#dc2626" : "var(--fg-3)" },
            ].map(({ label, value, color }) => (
              <div key={label} style={{
                padding: "0.6rem", background: "var(--surface-muted)",
                borderRadius: "6px", border: "1px solid var(--border-default)",
                textAlign: "center",
              }}>
                <div style={{ fontSize: "1.25rem", fontWeight: 700, color }}>{value}</div>
                <div style={{ fontSize: "0.7rem", color: "var(--fg-3)", marginTop: "0.1rem" }}>{label}</div>
              </div>
            ))}
          </div>
        )}

        {/* Error message */}
        {state.phase === "failed" && (
          <div style={{
            padding: "0.75rem", background: "rgba(220,38,38,0.08)",
            border: "1px solid rgba(220,38,38,0.3)", borderRadius: "6px",
            fontSize: "0.8rem", color: "#dc2626", marginBottom: "1rem",
            fontFamily: "var(--font-mono)",
          }}>
            {state.error}
          </div>
        )}

        {/* Parsing hint */}
        {(state.phase === "uploading" || state.phase === "parsing") && (
          <p style={{ fontSize: "0.75rem", color: "var(--fg-3)", margin: "0 0 1rem 0" }}>
            You can close this window — parsing continues in the background.
          </p>
        )}

        {/* Close button */}
        {isDone && (
          <div style={{ display: "flex", justifyContent: "flex-end" }}>
            <button
              onClick={onClose}
              style={{
                padding: "0.5rem 1.25rem", borderRadius: "6px",
                background: "var(--accent-primary)", color: "#fff",
                border: "none", fontWeight: 500, cursor: "pointer", fontSize: "0.875rem",
              }}
            >
              Done
            </button>
          </div>
        )}

        {/* Dismiss while parsing */}
        {!isDone && (
          <div style={{ display: "flex", justifyContent: "flex-end" }}>
            <button
              onClick={onClose}
              style={{
                background: "transparent", border: "none",
                fontSize: "0.8rem", color: "var(--fg-3)", cursor: "pointer",
              }}
            >
              Dismiss (parsing continues)
            </button>
          </div>
        )}
      </div>

      <style>{`
        @keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
      `}</style>
    </div>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

export default function ImportedUploads({ embedded = false }: { embedded?: boolean }) {
  const { user } = useAuth();
  const isAdmin = user && ["superadmin", "tenant_admin"].includes(String(user.role).toLowerCase());

  const [uploads, setUploads] = useState<Upload[]>([]);
  const [loading, setLoading] = useState(true);
  const [retentionDays, setRetentionDays] = useState<number | null>(null);
  const [retentionDraft, setRetentionDraft] = useState<string>("");
  const [retentionSaving, setRetentionSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<Upload | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkDeleting, setBulkDeleting] = useState(false);
  const [modalState, setModalState] = useState<UploadModalState>({ phase: "idle" });

  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const fetchUploads = useCallback(async () => {
    setLoading(true);
    const res = await fetch(`${API}/api/uploads`, { headers: authHeaders() });
    if (res.ok) setUploads(await res.json());
    setLoading(false);
  }, []);

  const fetchRetention = useCallback(async () => {
    const res = await fetch(`${API}/api/settings/retention`, { headers: authHeaders() });
    if (res.ok) {
      const d = await res.json();
      setRetentionDays(d.csv_retention_days);
      setRetentionDraft(String(d.csv_retention_days));
    }
  }, []);

  useEffect(() => {
    fetchUploads();
    fetchRetention();
  }, [fetchUploads, fetchRetention]);

  // Stop polling on unmount
  useEffect(() => {
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, []);

  const startPolling = (upload_id: string, filename: string) => {
    if (pollRef.current) clearInterval(pollRef.current);

    pollRef.current = setInterval(async () => {
      try {
        const res = await fetch(`${API}/api/uploads/${upload_id}/status`, {
          headers: authHeaders(),
        });
        if (!res.ok) return;

        const data: UploadProgress = await res.json();

        if (data.status === "completed") {
          clearInterval(pollRef.current!);
          pollRef.current = null;
          setModalState({ phase: "done", filename, progress: data });
          fetchUploads();
          return;
        }

        if (data.status === "failed") {
          clearInterval(pollRef.current!);
          pollRef.current = null;
          setModalState({
            phase: "failed",
            filename,
            error: data.error_message || "Parse failed. Check server logs.",
          });
          fetchUploads();
          return;
        }

        // Still running — update progress
        setModalState({ phase: "parsing", filename, upload_id, progress: data });
      } catch {
        // Network blip — keep polling
      }
    }, 2000);
  };

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    e.target.value = "";

    const filename = file.name;
    const filesize = formatBytes(file.size);

    setModalState({ phase: "uploading", filename, filesize });

    const fd = new FormData();
    fd.append("file", file);

    try {
      const res = await fetch(`${API}/api/uploads`, {
        method: "POST",
        headers: authHeaders(),
        body: fd,
      });

      if (!res.ok) {
        const errText = await res.text();
        setModalState({ phase: "failed", filename, error: errText });
        return;
      }

      const data = await res.json();
      const upload_id: string = data.upload_id;

      // Switch to parsing phase and start polling
      setModalState({
        phase: "parsing",
        filename,
        upload_id,
        progress: {
          upload_id,
          status: "pending",
          processed: 0,
          total: 0,
          inserted: 0,
          skipped: 0,
          errors: 0,
          error_message: null,
        },
      });

      startPolling(upload_id, filename);
      fetchUploads(); // Refresh list so pending row appears immediately
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : "Unknown error";
      setModalState({ phase: "failed", filename, error: message });
    }
  };

  const handleModalClose = () => {
    setModalState({ phase: "idle" });
    // Don't stop polling — it continues in background
    // Polling will update the list silently via fetchUploads()
  };

  const saveRetention = async () => {
    const n = parseInt(retentionDraft, 10);
    if (Number.isNaN(n) || n < 1 || n > 3650) {
      alert("Enter a number between 1 and 3650");
      return;
    }
    setRetentionSaving(true);
    const res = await fetch(`${API}/api/settings/retention`, {
      method: "PATCH",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ csv_retention_days: n }),
    });
    setRetentionSaving(false);
    if (res.ok) {
      const d = await res.json();
      setRetentionDays(d.csv_retention_days);
    } else {
      alert("Failed to save retention");
    }
  };

  const downloadCsv = async (u: Upload) => {
    const res = await fetch(`${API}/api/uploads/${u.id}/download`, { headers: authHeaders() });
    if (!res.ok) {
      alert(`Download failed: ${res.status} ${await res.text()}`);
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = u.filename.replace(".csv", "_sanitised.csv");
    a.click();
    URL.revokeObjectURL(url);
  };

  const toggleSelect = (id: string) => {
    setSelected(prev => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  };

  const toggleAll = () => {
    if (selected.size === uploads.length) {
      setSelected(new Set());
    } else {
      setSelected(new Set(uploads.map(u => u.id)));
    }
  };

  const bulkDelete = async () => {
    if (!confirm(`Delete findings for ${selected.size} upload(s)? This cannot be undone.`)) return;
    setBulkDeleting(true);
    for (const id of selected) {
      const upload = uploads.find(u => u.id === id);
      if (!upload) continue;
      await fetch(`${API}/api/uploads/${id}`, {
        method: "DELETE",
        headers: { ...authHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ mode: "file_only" }),
      });
    }
    setBulkDeleting(false);
    setSelected(new Set());
    fetchUploads();
  };

  const statusBadgeClass = (s: string) => {
    const lower = s.toLowerCase();
    if (lower === "completed") return "badge-success";
    if (lower === "failed") return "badge-critical";
    if (lower === "parsing" || lower === "pending") return "badge-warning";
    return "badge-info";
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.5rem" }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
        {embedded ? <div><h2 style={{ fontSize: "0.95rem", fontWeight: 700, color: "var(--fg-1)", margin: 0 }}>Finding definitions uploads</h2>
          <p style={{ fontSize: "0.8rem", color: "var(--fg-3)", margin: "0.25rem 0 0" }}>Tenable exports containing vulnerability definitions and scanner output.</p></div>
          : <h1 style={{ fontSize: "1.5rem", fontWeight: 600, color: "var(--fg-1)" }}>
          Scan Uploads
        </h1>}
        {isAdmin && (
          <label style={{
            cursor: "pointer", display: "inline-flex", alignItems: "center", gap: "0.5rem",
            padding: "0.5rem 1rem", borderRadius: "6px",
            background: "var(--accent-primary)", color: "#fff",
            fontSize: "0.875rem", fontWeight: 500, border: "none",
          }}>
            <UploadCloud size={16} />
            Upload CSV
            <input type="file" accept=".csv" style={{ display: "none" }} onChange={handleUpload} />
          </label>
        )}
      </div>

      <CsvFormatPanel />

      {isAdmin && (
        <div className="card" style={{ padding: "1.25rem" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.75rem" }}>
            <Settings2 size={16} color="var(--accent-primary)" />
            <h2 style={{ fontSize: "0.95rem", fontWeight: 600, color: "var(--fg-1)" }}>
              CSV Retention Policy
            </h2>
          </div>
          <p style={{ fontSize: "0.85rem", color: "var(--fg-3)", marginBottom: "0.75rem" }}>
            Original CSV files are never stored. Sanitised findings are kept indefinitely
            unless manually deleted. This setting controls how long the upload record itself is kept.
          </p>
          <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
            <input
              type="number" min={1} max={3650}
              value={retentionDraft}
              onChange={(e) => setRetentionDraft(e.target.value)}
              className="input"
              style={{ width: "100px" }}
            />
            <span style={{ color: "var(--fg-3)", fontSize: "0.85rem" }}>days</span>
            <button
              onClick={saveRetention}
              disabled={retentionSaving || retentionDraft === String(retentionDays)}
              style={{
                padding: "0.5rem 1rem", borderRadius: "6px", border: "none",
                background: "var(--accent-primary)", color: "#fff",
                fontSize: "0.875rem", fontWeight: 500,
                cursor: retentionSaving ? "wait" : "pointer",
                opacity: retentionDraft === String(retentionDays) ? 0.5 : 1,
              }}
            >
              {retentionSaving ? "Saving…" : "Save"}
            </button>
            {retentionDays !== null && (
              <span style={{ color: "var(--fg-3)", fontSize: "0.8rem" }}>
                Current: {retentionDays} days
              </span>
            )}
          </div>
        </div>
      )}

      {selected.size > 0 && (
        <div style={{
          display: "flex", alignItems: "center", gap: "1rem",
          padding: "0.75rem 1rem", borderRadius: "8px",
          background: "var(--surface-muted)", border: "1px solid var(--border-subtle)",
        }}>
          <span style={{ fontSize: "0.875rem", color: "var(--fg-2)" }}>{selected.size} selected</span>
          <button
            onClick={bulkDelete}
            disabled={bulkDeleting}
            style={{
              display: "inline-flex", alignItems: "center", gap: "0.375rem",
              padding: "0.4rem 0.875rem", borderRadius: "6px", border: "none",
              background: "#dc2626", color: "#fff",
              fontSize: "0.8rem", fontWeight: 500, cursor: "pointer",
              opacity: bulkDeleting ? 0.6 : 1,
            }}
          >
            <Trash2 size={14} />
            {bulkDeleting ? "Removing…" : "Delete selected"}
          </button>
          <button
            onClick={() => setSelected(new Set())}
            style={{ background: "transparent", border: "none", fontSize: "0.8rem", color: "var(--fg-3)", cursor: "pointer" }}
          >
            Clear selection
          </button>
        </div>
      )}

      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        {loading ? (
          <div style={{ padding: "2rem", textAlign: "center", color: "var(--fg-3)" }}>Loading…</div>
        ) : uploads.length === 0 ? (
          <div style={{ padding: "2rem", textAlign: "center", color: "var(--fg-3)" }}>No uploads yet.</div>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead>
              <tr style={{ background: "var(--surface-muted)", textAlign: "left" }}>
                {isAdmin && (
                  <th style={{ ...th, width: "40px" }}>
                    <input
                      type="checkbox"
                      checked={selected.size === uploads.length && uploads.length > 0}
                      onChange={toggleAll}
                      style={{ cursor: "pointer" }}
                    />
                  </th>
                )}
                <th style={th}>Filename</th>
                <th style={th}>Status</th>
                <th style={th}>Findings</th>
                <th style={th}>Uploaded</th>
                <th style={{ ...th, textAlign: "right" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {uploads.map((u) => (
                <tr key={u.id} style={{
                  borderTop: "1px solid var(--border-subtle)",
                  background: selected.has(u.id) ? "var(--accent-primary-bg, rgba(43,179,163,0.06))" : "transparent",
                }}>
                  {isAdmin && (
                    <td style={td}>
                      <input
                        type="checkbox"
                        checked={selected.has(u.id)}
                        onChange={() => toggleSelect(u.id)}
                        style={{ cursor: "pointer" }}
                      />
                    </td>
                  )}
                  <td style={{ ...td, fontFamily: "var(--font-mono)", fontSize: "0.8rem" }}>
                    {u.filename}
                  </td>
                  <td style={td}>
                    <span className={statusBadgeClass(u.status)}>{u.status}</span>
                  </td>
                  <td style={td}>{u.finding_count}</td>
                  <td style={{ ...td, fontSize: "0.8rem", color: "var(--fg-3)" }}>
                    {new Date(u.created_at).toLocaleString()}
                  </td>
                  <td style={{ ...td, textAlign: "right" }}>
                    <button
                      onClick={() => downloadCsv(u)}
                      disabled={u.status.toLowerCase() !== "completed"}
                      title="Download sanitised CSV"
                      style={iconBtn(u.status.toLowerCase() === "completed")}
                    >
                      <Download size={16} />
                    </button>
                    {isAdmin && (
                      <button
                        onClick={() => setDeleteTarget(u)}
                        title="Delete"
                        style={{ ...iconBtn(true), color: "var(--critical)" }}
                      >
                        <Trash2 size={16} />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <UploadModal state={modalState} onClose={handleModalClose} />

      {deleteTarget && (
        <DeleteModal
          upload={deleteTarget}
          onClose={() => setDeleteTarget(null)}
          onDone={() => { setDeleteTarget(null); fetchUploads(); }}
        />
      )}
    </div>
  );
}

const th: React.CSSProperties = {
  padding: "0.75rem 1rem",
  fontSize: "0.75rem",
  fontWeight: 600,
  textTransform: "uppercase",
  letterSpacing: "0.05em",
  color: "var(--fg-3)",
};
const td: React.CSSProperties = {
  padding: "0.75rem 1rem",
  fontSize: "0.875rem",
  color: "var(--fg-2)",
};
const iconBtn = (enabled: boolean): React.CSSProperties => ({
  background: "transparent", border: "none", padding: "0.4rem",
  cursor: enabled ? "pointer" : "not-allowed",
  opacity: enabled ? 1 : 0.4,
  color: "var(--fg-2)", marginLeft: "0.25rem",
});

function DeleteModal({ upload, onClose, onDone }: {
  upload: Upload;
  onClose: () => void;
  onDone: () => void;
}) {
  const [mode, setMode] = useState<DeleteMode>("file_only");
  const [confirmName, setConfirmName] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const submit = async () => {
    if (mode === "full" && confirmName !== upload.filename) {
      alert("Type the filename exactly to confirm full deletion");
      return;
    }
    setSubmitting(true);
    const res = await fetch(`${API}/api/uploads/${upload.id}`, {
      method: "DELETE",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ mode, confirm_filename: mode === "full" ? confirmName : undefined }),
    });
    setSubmitting(false);
    if (!res.ok) { alert(`Delete failed: ${await res.text()}`); return; }
    onDone();
  };

  return (
    <div onClick={onClose} style={{
      position: "fixed", inset: 0, background: "rgba(0,0,0,0.5)",
      display: "flex", alignItems: "center", justifyContent: "center", zIndex: 50,
    }}>
      <div onClick={(e) => e.stopPropagation()} className="card" style={{ width: "520px", maxWidth: "90vw", padding: "1.5rem" }}>
        <h3 style={{ fontSize: "1.1rem", fontWeight: 600, marginBottom: "0.5rem", color: "var(--fg-1)" }}>Delete upload</h3>
        <p style={{ fontSize: "0.85rem", color: "var(--fg-3)", marginBottom: "1rem" }}>
          <span style={{ fontFamily: "var(--font-mono)" }}>{upload.filename}</span>
        </p>

        <label style={{
          display: "block", padding: "0.75rem",
          border: `1px solid ${mode === "file_only" ? "var(--accent-primary)" : "var(--border-subtle)"}`,
          borderRadius: "8px", marginBottom: "0.5rem", cursor: "pointer",
          background: mode === "file_only" ? "var(--accent-primary-bg)" : "transparent",
        }}>
          <input type="radio" checked={mode === "file_only"} onChange={() => setMode("file_only")} style={{ marginRight: "0.5rem" }} />
          <strong style={{ color: "var(--fg-1)" }}>Remove upload record only</strong>
          <div style={{ fontSize: "0.8rem", color: "var(--fg-3)", marginTop: "0.25rem", marginLeft: "1.5rem" }}>
            Removes the upload entry. Findings are kept.
          </div>
        </label>

        <label style={{
          display: "block", padding: "0.75rem",
          border: `1px solid ${mode === "full" ? "var(--critical)" : "var(--border-subtle)"}`,
          borderRadius: "8px", marginBottom: "1rem", cursor: "pointer",
          background: mode === "full" ? "rgba(239,68,68,0.08)" : "transparent",
        }}>
          <input type="radio" checked={mode === "full"} onChange={() => setMode("full")} style={{ marginRight: "0.5rem" }} />
          <strong style={{ color: "var(--fg-1)" }}>
            <AlertTriangle size={14} style={{ display: "inline", marginRight: "0.25rem", color: "var(--critical)" }} />
            Delete upload + all findings
          </strong>
          <div style={{ fontSize: "0.8rem", color: "var(--fg-3)", marginTop: "0.25rem", marginLeft: "1.5rem" }}>
            Soft-deleted now. Permanently purged after 14 days.
          </div>
        </label>

        {mode === "full" && (
          <div style={{ marginBottom: "1rem" }}>
            <label style={{ fontSize: "0.8rem", color: "var(--fg-3)", display: "block", marginBottom: "0.25rem" }}>
              Type <span style={{ fontFamily: "var(--font-mono)", color: "var(--fg-1)" }}>{upload.filename}</span> to confirm
            </label>
            <input className="input" value={confirmName} onChange={(e) => setConfirmName(e.target.value)} style={{ width: "100%" }} />
          </div>
        )}

        <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem" }}>
          <button onClick={onClose} className="btn-secondary" disabled={submitting}>Cancel</button>
          <button
            onClick={submit}
            disabled={submitting || (mode === "full" && confirmName !== upload.filename)}
            style={{
              padding: "0.5rem 1rem", borderRadius: "6px", border: "none",
              background: mode === "full" ? "#dc2626" : "var(--accent-primary)",
              color: "#ffffff", fontWeight: 500,
              cursor: submitting ? "wait" : "pointer", opacity: submitting ? 0.6 : 1,
            }}
          >
            {submitting ? "Working…" : mode === "full" ? "Delete everything" : "Remove record"}
          </button>
        </div>
      </div>
    </div>
  );
}
