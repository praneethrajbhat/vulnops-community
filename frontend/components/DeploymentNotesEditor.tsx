"use client";

import { useEffect, useState, useCallback, useRef } from "react";
import { useEditor, EditorContent } from "@tiptap/react";
import StarterKit from "@tiptap/starter-kit";
import Underline from "@tiptap/extension-underline";
import { TextStyle } from "@tiptap/extension-text-style";
import { Color } from "@tiptap/extension-color";
import Image from "@tiptap/extension-image";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "";

interface ImportResult {
  id: string;
  plugin_id: string;
  plugin_name: string;
  notes_preview: string;
}

interface Props {
  vulnerabilityId: string;
  canEdit: boolean;
  token: string;
}

const COLORS = ["#e8edf8", "#e84545", "#f0a030", "#2dd4a0", "#3d9ef5", "#c9a84c", "#b69fd4", "#e8c76a"];

export default function DeploymentNotesEditor({ vulnerabilityId, canEdit, token }: Props) {
  const [saved, setSaved] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [isEditing, setIsEditing] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [importQuery, setImportQuery] = useState("");
  const [importResults, setImportResults] = useState<ImportResult[]>([]);
  const [importLoading, setImportLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // ── Image upload helper (used by toolbar button AND clipboard paste) ──────
  const uploadImage = useCallback(async (file: File): Promise<string | null> => {
    const formData = new FormData();
    formData.append("file", file);
    try {
      const res = await fetch(`${API_BASE}/api/vulnerabilities/notes/image`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: formData,
      });
      if (!res.ok) throw new Error("Upload failed");
      const data = await res.json();
      return data.url as string;
    } catch {
      return null;
    }
  }, [token]);

  const editor = useEditor({
    immediatelyRender: false,
    extensions: [
      StarterKit.configure({}),
      Underline,
      TextStyle,
      Color,
      // Allow base64 so pasted images render immediately while we upload them
      Image.configure({ inline: false, allowBase64: true }),
    ],
    content: "<p>Deploy as <strong>Proactive Remediation</strong> · Run as <strong>SYSTEM</strong> · 64-bit PowerShell · No signature check.<br/>Pilot: <strong>5–10 devices</strong> → 24h rescan → <strong>IT Test</strong> → 24h → <strong>Production</strong>.</p>",
    editable: false,
    editorProps: {
      attributes: { style: "outline: none; min-height: 60px;" },
      // ── P1: Clipboard paste for images ──────────────────────────────────
      handlePaste(view, event) {
        const items = event.clipboardData?.items;
        if (!items) return false;

        for (const item of Array.from(items)) {
          if (item.type.startsWith("image/")) {
            event.preventDefault();
            const file = item.getAsFile();
            if (!file) continue;

            // Show a base64 preview immediately, then swap with the real URL
            const reader = new FileReader();
            reader.onload = async (e) => {
              const base64Src = e.target?.result as string;
              if (!base64Src) return;

              // Insert base64 preview so user sees it right away
              view.dispatch(
                view.state.tr.replaceSelectionWith(
                  view.state.schema.nodes.image.create({ src: base64Src })
                )
              );

              // Upload to server and replace base64 with real URL
              // We need the editor instance — access via the view
              const url = await (async () => {
                const formData = new FormData();
                formData.append("file", file);
                try {
                  const res = await fetch(`${API_BASE}/api/vulnerabilities/notes/image`, {
                    method: "POST",
                    headers: { Authorization: `Bearer ${token}` },
                    body: formData,
                  });
                  if (!res.ok) return null;
                  const data = await res.json();
                  return data.url as string;
                } catch {
                  return null;
                }
              })();

              if (!url) return; // keep the base64 preview if upload fails

              // Walk the doc and swap the matching base64 src for the real URL
              const { state, dispatch } = view;
              const tr = state.tr;
              state.doc.descendants((node, pos) => {
                if (node.type.name === "image" && node.attrs.src === base64Src) {
                  tr.setNodeMarkup(pos, undefined, { ...node.attrs, src: url });
                }
              });
              dispatch(tr);
            };
            reader.readAsDataURL(file);
            return true; // we handled it
          }
        }
        return false; // let Tiptap handle everything else
      },
    },
  });

  useEffect(() => {
    if (!token || !vulnerabilityId || !editor) return;
    fetch(`${API_BASE}/api/vulnerabilities/${vulnerabilityId}/notes`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then(r => r.json())
      .then(data => {
        if (data.notes) editor.commands.setContent(data.notes);
        setLoaded(true);
      })
      .catch(() => setLoaded(true));
  }, [token, vulnerabilityId, editor]);

  useEffect(() => {
    if (!editor) return;
    editor.setEditable(isEditing);
  }, [isEditing, editor]);

  const handleSave = async () => {
    if (!editor) return;
    setSaving(true);
    setSaveError(null);
    try {
      const res = await fetch(`${API_BASE}/api/vulnerabilities/${vulnerabilityId}/notes`, {
        method: "PATCH",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ notes: editor.getHTML() }),
      });
      if (!res.ok) throw new Error("Save failed");
      setSaved(true);
      setIsEditing(false);
      setTimeout(() => setSaved(false), 3000);
    } catch (e: unknown) {
      setSaveError(e instanceof Error ? e.message : "Failed to save");
    } finally {
      setSaving(false);
    }
  };

  const handleImageUpload = async (file: File) => {
    if (!file || !editor) return;
    const url = await uploadImage(file);
    if (url) {
      editor.chain().focus().setImage({ src: url }).run();
    } else {
      alert("Image upload failed");
    }
  };

  const searchImport = useCallback(async (q: string) => {
    setImportLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/vulnerabilities/notes/search?q=${encodeURIComponent(q)}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      setImportResults(await res.json());
    } catch {
      setImportResults([]);
    } finally {
      setImportLoading(false);
    }
  }, [token]);

  useEffect(() => {
    if (importOpen) searchImport(importQuery);
  }, [importQuery, importOpen, searchImport]);

  const handleImport = async (id: string) => {
    const res = await fetch(`${API_BASE}/api/vulnerabilities/${id}/notes`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const data = await res.json();
    if (data.notes && editor) {
      editor.commands.setContent(data.notes);
      setImportOpen(false);
    }
  };

  const btnBase: React.CSSProperties = {
    padding: "0.3rem 0.75rem",
    border: "1px solid var(--border-subtle)",
    borderRadius: "var(--radius-sm)",
    fontFamily: "var(--font-mono)",
    fontSize: "0.72rem",
    cursor: "pointer",
    transition: "all 0.15s",
    background: "transparent",
    color: "var(--text-secondary)",
  };

  return (
    <div style={{ margin: "1rem 1.5rem 0", borderRadius: "var(--radius-md)", border: "1px solid rgba(201,168,76,0.25)", background: "rgba(201,168,76,0.04)", overflow: "hidden" }}>

      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "0.6rem 1rem", borderBottom: "1px solid rgba(201,168,76,0.15)" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <span style={{ color: "var(--gold)", fontSize: "0.85rem" }}>⚠</span>
          <span style={{ fontFamily: "var(--font-mono)", fontSize: "0.72rem", color: "var(--gold)", fontWeight: 700, letterSpacing: "0.05em" }}>
            INTUNE DEPLOYMENT NOTES
          </span>
          {saved && <span style={{ fontFamily: "var(--font-mono)", fontSize: "0.68rem", color: "var(--success)" }}>✓ Saved</span>}
          {saveError && <span style={{ fontFamily: "var(--font-mono)", fontSize: "0.68rem", color: "var(--danger)" }}>✕ {saveError}</span>}
        </div>
        {canEdit && (
          <div style={{ display: "flex", gap: "0.375rem" }}>
            {!isEditing ? (
              <>
                <button style={btnBase} onClick={() => { setImportOpen(true); setImportQuery(""); }}>⊕ Import</button>
                <button style={{ ...btnBase, color: "var(--royal-bright)", borderTop: "1px solid rgba(61,110,245,0.3)", borderBottom: "1px solid rgba(61,110,245,0.3)", borderLeft: "1px solid rgba(61,110,245,0.3)", borderRight: "1px solid rgba(61,110,245,0.3)" }} onClick={() => setIsEditing(true)}>✎ Edit</button>
              </>
            ) : (
              <>
                <button style={btnBase} onClick={() => { setImportOpen(true); setImportQuery(""); }}>⊕ Import</button>
                <button style={btnBase} onClick={() => fileInputRef.current?.click()}>⊞ Image</button>
                <button style={{ ...btnBase, color: "var(--text-muted)" }} onClick={() => setIsEditing(false)}>✕ Cancel</button>
                <button style={{ ...btnBase, background: "var(--royal-glow)", color: "var(--royal-bright)", borderColor: "var(--royal-bright)" }} onClick={handleSave} disabled={saving}>
                  {saving ? "Saving..." : "✓ Save"}
                </button>
              </>
            )}
          </div>
        )}
      </div>

      {isEditing && editor && (
        <div style={{ display: "flex", alignItems: "center", gap: "0.25rem", padding: "0.4rem 0.75rem", borderBottom: "1px solid rgba(201,168,76,0.15)", flexWrap: "wrap", background: "rgba(0,0,0,0.1)" }}>
          {[
            { label: "B", action: () => editor.chain().focus().toggleBold().run(), active: editor.isActive("bold"), style: { fontWeight: 700 } as React.CSSProperties },
            { label: "I", action: () => editor.chain().focus().toggleItalic().run(), active: editor.isActive("italic"), style: { fontStyle: "italic" } as React.CSSProperties },
            { label: "U", action: () => editor.chain().focus().toggleUnderline().run(), active: editor.isActive("underline"), style: { textDecoration: "underline" } as React.CSSProperties },
            { label: "S", action: () => editor.chain().focus().toggleStrike().run(), active: editor.isActive("strike"), style: { textDecoration: "line-through" } as React.CSSProperties },
          ].map(({ label, action, active, style }) => (
            <button key={label} onClick={action} style={{
              ...btnBase, width: "28px", height: "28px", padding: 0,
              display: "flex", alignItems: "center", justifyContent: "center",
              background: active ? "var(--royal-glow)" : "transparent",
              borderColor: active ? "var(--royal-bright)" : "var(--border-subtle)",
              color: active ? "var(--royal-bright)" : "var(--text-secondary)",
              ...style,
            }}>{label}</button>
          ))}
          <div style={{ width: "1px", height: "20px", background: "var(--border-subtle)", margin: "0 0.25rem" }} />
          {[1, 2, 3].map(level => (
            <button key={level} onClick={() => editor.chain().focus().toggleHeading({ level: level as 1|2|3 }).run()} style={{
              ...btnBase, padding: "0 0.5rem", height: "28px",
              background: editor.isActive("heading", { level }) ? "var(--royal-glow)" : "transparent",
              color: editor.isActive("heading", { level }) ? "var(--royal-bright)" : "var(--text-secondary)",
            }}>H{level}</button>
          ))}
          <div style={{ width: "1px", height: "20px", background: "var(--border-subtle)", margin: "0 0.25rem" }} />
          <button onClick={() => editor.chain().focus().toggleBulletList().run()} style={{ ...btnBase, padding: "0 0.5rem", height: "28px", background: editor.isActive("bulletList") ? "var(--royal-glow)" : "transparent" }}>• List</button>
          <button onClick={() => editor.chain().focus().toggleOrderedList().run()} style={{ ...btnBase, padding: "0 0.5rem", height: "28px", background: editor.isActive("orderedList") ? "var(--royal-glow)" : "transparent" }}>1. List</button>
          <button onClick={() => editor.chain().focus().toggleCode().run()} style={{ ...btnBase, padding: "0 0.5rem", height: "28px", fontFamily: "var(--font-mono)", background: editor.isActive("code") ? "var(--royal-glow)" : "transparent" }}>`code`</button>
          <div style={{ width: "1px", height: "20px", background: "var(--border-subtle)", margin: "0 0.25rem" }} />
          {COLORS.map(color => (
            <button key={color} onClick={() => editor.chain().focus().setColor(color).run()} style={{
              width: "18px", height: "18px", borderRadius: "3px",
              background: color, border: "1px solid rgba(255,255,255,0.15)",
              cursor: "pointer", flexShrink: 0,
            }} />
          ))}
        </div>
      )}

      <div style={{ padding: "0.875rem 1rem" }}>
        <EditorContent editor={editor} style={{ fontSize: "0.9rem", color: "var(--text-secondary)", lineHeight: 1.65 }} />
      </div>

      <input ref={fileInputRef} type="file" accept="image/*" style={{ display: "none" }}
        onChange={e => { if (e.target.files?.[0]) handleImageUpload(e.target.files[0]); }} />

      {importOpen && (
        <div style={{ position: "fixed", inset: 0, zIndex: 100, background: "rgba(0,0,0,0.6)", backdropFilter: "blur(4px)", display: "flex", alignItems: "center", justifyContent: "center" }}
          onClick={() => setImportOpen(false)}>
          <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-default)", borderRadius: "var(--radius-lg)", padding: "1.5rem", width: "480px", maxWidth: "90vw", boxShadow: "var(--shadow-lg)" }}
            onClick={e => e.stopPropagation()}>
            <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.75rem", color: "var(--text-muted)", marginBottom: "0.875rem", letterSpacing: "0.08em" }}>IMPORT DEPLOYMENT NOTES</div>
            <input value={importQuery} onChange={e => setImportQuery(e.target.value)} placeholder="Search by plugin name..." autoFocus
              style={{ width: "100%", padding: "0.6rem 0.875rem", background: "var(--bg-elevated)", border: "1px solid var(--border-default)", borderRadius: "var(--radius-md)", color: "var(--text-primary)", fontFamily: "var(--font-body)", fontSize: "0.9rem", outline: "none", marginBottom: "0.875rem" }} />
            {importLoading ? (
              <div style={{ textAlign: "center", padding: "1rem", fontFamily: "var(--font-mono)", fontSize: "0.8rem", color: "var(--text-muted)" }}>Searching...</div>
            ) : importResults.length === 0 ? (
              <div style={{ textAlign: "center", padding: "1rem", fontFamily: "var(--font-mono)", fontSize: "0.8rem", color: "var(--text-muted)" }}>
                {importQuery ? "No matches found" : "No vulnerabilities with notes yet"}
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem", maxHeight: "300px", overflowY: "auto" }}>
                {importResults.map(r => (
                  <div key={r.id} onClick={() => handleImport(r.id)}
                    style={{ padding: "0.75rem 0.875rem", background: "var(--bg-elevated)", border: "1px solid var(--border-subtle)", borderRadius: "var(--radius-sm)", cursor: "pointer" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.25rem" }}>
                      <span style={{ fontFamily: "var(--font-mono)", fontSize: "0.7rem", color: "var(--royal-bright)", background: "var(--royal-glow)", padding: "0.1rem 0.4rem", borderRadius: "3px" }}>#{r.plugin_id}</span>
                      <span style={{ fontSize: "0.875rem", fontWeight: 600, color: "var(--text-primary)" }}>{r.plugin_name}</span>
                    </div>
                    <div style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>{r.notes_preview}</div>
                  </div>
                ))}
              </div>
            )}
            <button onClick={() => setImportOpen(false)} style={{ ...btnBase, marginTop: "0.875rem", width: "100%", textAlign: "center" }}>Cancel</button>
          </div>
        </div>
      )}

      <style>{`
        .ProseMirror { outline: none; }
        .ProseMirror p { margin: 0 0 0.5rem; }
        .ProseMirror h1 { font-size: 1.25rem; font-weight: 700; margin: 0.5rem 0; color: var(--text-primary); }
        .ProseMirror h2 { font-size: 1.1rem; font-weight: 700; margin: 0.5rem 0; color: var(--text-primary); }
        .ProseMirror h3 { font-size: 1rem; font-weight: 600; margin: 0.5rem 0; color: var(--text-primary); }
        .ProseMirror ul, .ProseMirror ol { padding-left: 1.25rem; margin: 0.25rem 0; }
        .ProseMirror li { margin: 0.15rem 0; }
        .ProseMirror code { background: var(--bg-elevated); padding: 0.1rem 0.35rem; border-radius: 3px; font-family: var(--font-mono); font-size: 0.85em; }
        .ProseMirror img { max-width: 100%; border-radius: var(--radius-sm); margin: 0.5rem 0; }
        .ProseMirror a { color: var(--royal-bright); text-decoration: underline; }
        .ProseMirror strong { color: var(--text-primary); font-weight: 700; }
      `}</style>
    </div>
  );
}
