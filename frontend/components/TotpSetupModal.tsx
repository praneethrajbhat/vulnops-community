"use client";

/**
 * TotpSetupModal
 * Blocking wizard shown when totp_required=true but totp_enabled=false.
 * Cannot be dismissed — user must complete setup to access the platform.
 *
 * Steps:
 *   1. "intro"  — explain what's about to happen
 *   2. "qr"     — show QR code + manual secret for Google Authenticator
 *   3. "verify" — enter first 6-digit code to confirm setup
 *   4. "done"   — success confirmation, auto-dismisses after 2s
 */

import { useState, useEffect, useRef } from "react";
import { useAuth } from "@/context/AuthContext";

type Step = "intro" | "qr" | "verify" | "done";

interface TotpSetupData {
  secret: string;
  qr_code: string; // data:image/png;base64,...
}

interface Props {
  onComplete: () => void;
}

export default function TotpSetupModal({ onComplete }: Props) {
  const { token, refreshUser, setSessionToken } = useAuth();
  const [step, setStep] = useState<Step>("intro");
  const [setupData, setSetupData] = useState<TotpSetupData | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [secretVisible, setSecretVisible] = useState(false);
  const [copied, setCopied] = useState(false);
  const codeRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (step === "verify") setTimeout(() => codeRef.current?.focus(), 80);
  }, [step]);

  const fetchSetup = async () => {
    setLoading(true);
    setError("");
    try {
      const res = await fetch("/api/auth/totp/setup", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) throw new Error("Failed to start 2FA setup. Please refresh and try again.");
      const data = await res.json();
      setSetupData(data);
      setStep("qr");
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Setup failed.");
    } finally {
      setLoading(false);
    }
  };

  const verifyCode = async () => {
    if (code.length !== 6) { setError("Enter the full 6-digit code."); return; }
    setLoading(true);
    setError("");
    try {
      const res = await fetch("/api/auth/totp/verify-setup", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ code }),
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({}));
        throw new Error(d.detail || "Verification failed.");
      }
      // P0 batch 3b: activation revokes old sessions and returns a new token.
      const d = await res.json().catch(() => ({}));
      if (d.access_token) setSessionToken(d.access_token);
      setStep("done");
      await refreshUser();
      setTimeout(onComplete, 1800);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Verification failed.");
      setCode("");
    } finally {
      setLoading(false);
    }
  };

  const copySecret = () => {
    if (!setupData) return;
    navigator.clipboard.writeText(setupData.secret);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div style={{
      position: "fixed", inset: 0, zIndex: 200,
      background: "rgba(0,0,0,0.85)",
      backdropFilter: "blur(8px)",
      display: "flex", alignItems: "center", justifyContent: "center",
      padding: "1rem",
    }}>
      <div style={{
        width: "100%", maxWidth: "460px",
        background: "var(--surface-card)",
        border: "1px solid var(--border-default)",
        borderRadius: "var(--radius-lg)",
        boxShadow: "var(--shadow-lg)",
        overflow: "hidden",
      }}>

        {/* Header */}
        <div style={{
          padding: "1.25rem 1.5rem",
          borderBottom: "1px solid var(--border-subtle)",
          background: "var(--surface-muted)",
          display: "flex", alignItems: "center", gap: "0.75rem",
        }}>
          <div style={{
            width: "32px", height: "32px", borderRadius: "8px",
            background: "rgba(43,179,163,0.15)",
            border: "1px solid rgba(43,179,163,0.3)",
            display: "flex", alignItems: "center", justifyContent: "center",
            flexShrink: 0,
          }}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--accent-primary)" strokeWidth="2">
              <rect x="5" y="11" width="14" height="10" rx="2"/>
              <path d="M8 11V7a4 4 0 0 1 8 0v4"/>
            </svg>
          </div>
          <div>
            <div style={{ fontWeight: 600, color: "var(--fg-1)", fontSize: "0.9rem" }}>
              Two-Factor Authentication Required
            </div>
            <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.65rem", color: "var(--fg-3)", marginTop: "0.1rem" }}>
              Your admin requires 2FA on this account
            </div>
          </div>
        </div>

        {/* Step indicator */}
        <div style={{
          display: "flex", padding: "0.875rem 1.5rem",
          borderBottom: "1px solid var(--border-subtle)",
          gap: "0.5rem", alignItems: "center",
        }}>
          {(["intro", "qr", "verify"] as Step[]).map((s, i) => {
            const steps: Step[] = ["intro", "qr", "verify"];
            const currentIdx = steps.indexOf(step === "done" ? "verify" : step);
            const stepIdx = i;
            const isActive = currentIdx === stepIdx;
            const isDone = currentIdx > stepIdx || step === "done";
            return (
              <div key={s} style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                <div style={{
                  width: "22px", height: "22px", borderRadius: "50%",
                  display: "flex", alignItems: "center", justifyContent: "center",
                  fontSize: "0.65rem", fontWeight: 700,
                  background: isDone ? "var(--accent-primary)" : isActive ? "rgba(43,179,163,0.15)" : "var(--surface-muted)",
                  border: `1px solid ${isDone || isActive ? "var(--accent-primary)" : "var(--border-default)"}`,
                  color: isDone ? "#fff" : isActive ? "var(--accent-primary)" : "var(--fg-3)",
                  transition: "all 0.2s",
                }}>
                  {isDone ? "✓" : i + 1}
                </div>
                <span style={{
                  fontFamily: "var(--font-mono)", fontSize: "0.65rem",
                  color: isActive ? "var(--fg-1)" : "var(--fg-3)",
                  textTransform: "uppercase", letterSpacing: "0.05em",
                }}>
                  {s === "intro" ? "Info" : s === "qr" ? "Scan QR" : "Verify"}
                </span>
                {i < 2 && <span style={{ color: "var(--border-default)", fontSize: "0.7rem", marginLeft: "0.25rem" }}>›</span>}
              </div>
            );
          })}
        </div>

        {/* Body */}
        <div style={{ padding: "1.5rem" }}>

          {/* ── Intro ── */}
          {step === "intro" && (
            <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
              <p style={{ color: "var(--fg-2)", fontSize: "0.85rem", lineHeight: 1.6 }}>
                Your administrator has enabled two-factor authentication for your account. You&apos;ll need the <strong style={{ color: "var(--fg-1)" }}>Google Authenticator</strong> app to continue.
              </p>
              <div style={{ display: "flex", flexDirection: "column", gap: "0.625rem" }}>
                {[
                  "Install Google Authenticator on your phone",
                  "Tap the + button in the app",
                  "Scan the QR code on the next screen",
                  "Enter the 6-digit code to confirm",
                ].map((step, i) => (
                  <div key={i} style={{ display: "flex", gap: "0.75rem", alignItems: "flex-start" }}>
                    <div style={{
                      width: "20px", height: "20px", borderRadius: "50%", flexShrink: 0,
                      background: "rgba(43,179,163,0.12)", border: "1px solid rgba(43,179,163,0.3)",
                      display: "flex", alignItems: "center", justifyContent: "center",
                      fontFamily: "var(--font-mono)", fontSize: "0.65rem",
                      fontWeight: 700, color: "var(--accent-primary)",
                    }}>
                      {i + 1}
                    </div>
                    <span style={{ color: "var(--fg-2)", fontSize: "0.82rem", lineHeight: 1.5, paddingTop: "1px" }}>{step}</span>
                  </div>
                ))}
              </div>
              {error && <ErrorBox msg={error} />}
              <button
                onClick={fetchSetup}
                disabled={loading}
                style={{
                  marginTop: "0.5rem", padding: "0.75rem",
                  background: "var(--accent-primary)", color: "#fff",
                  border: "none", borderRadius: "var(--radius-md)",
                  fontWeight: 600, fontSize: "0.875rem", cursor: loading ? "wait" : "pointer",
                  opacity: loading ? 0.6 : 1,
                }}
              >
                {loading ? "Preparing..." : "Get Started →"}
              </button>
            </div>
          )}

          {/* ── QR code ── */}
          {step === "qr" && setupData && (
            <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
              <p style={{ color: "var(--fg-2)", fontSize: "0.82rem", lineHeight: 1.5 }}>
                Open <strong style={{ color: "var(--fg-1)" }}>Google Authenticator</strong> → tap <strong style={{ color: "var(--fg-1)" }}>+</strong> → <strong style={{ color: "var(--fg-1)" }}>Scan QR code</strong>.
              </p>

              {/* QR image */}
              <div style={{
                display: "flex", justifyContent: "center",
                padding: "1rem",
                background: "#fff",
                borderRadius: "var(--radius-md)",
                border: "1px solid var(--border-subtle)",
              }}>
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src={setupData.qr_code}
                  alt="TOTP QR Code"
                  style={{ width: "180px", height: "180px", display: "block" }}
                />
              </div>

              {/* Manual entry fallback */}
              <div>
                <button
                  onClick={() => setSecretVisible(!secretVisible)}
                  style={{
                    background: "none", border: "none", cursor: "pointer",
                    fontFamily: "var(--font-mono)", fontSize: "0.68rem",
                    color: "var(--fg-3)", textDecoration: "underline", padding: 0,
                  }}
                >
                  {secretVisible ? "Hide" : "Can't scan?"} — enter code manually
                </button>
                {secretVisible && (
                  <div style={{
                    marginTop: "0.5rem",
                    padding: "0.625rem 0.875rem",
                    background: "var(--surface-muted)",
                    borderRadius: "var(--radius-md)",
                    border: "1px solid var(--border-subtle)",
                    display: "flex", alignItems: "center", gap: "0.75rem",
                  }}>
                    <code style={{
                      fontFamily: "var(--font-mono)", fontSize: "0.8rem",
                      color: "var(--fg-1)", letterSpacing: "0.1em", flex: 1,
                      wordBreak: "break-all",
                    }}>
                      {setupData.secret}
                    </code>
                    <button
                      onClick={copySecret}
                      style={{
                        background: "none", border: "1px solid var(--border-default)",
                        borderRadius: "6px", padding: "0.25rem 0.5rem",
                        fontFamily: "var(--font-mono)", fontSize: "0.65rem",
                        color: "var(--fg-2)", cursor: "pointer", flexShrink: 0,
                      }}
                    >
                      {copied ? "✓" : "Copy"}
                    </button>
                  </div>
                )}
              </div>

              {error && <ErrorBox msg={error} />}
              <button
                onClick={() => setStep("verify")}
                style={{
                  padding: "0.75rem",
                  background: "var(--accent-primary)", color: "#fff",
                  border: "none", borderRadius: "var(--radius-md)",
                  fontWeight: 600, fontSize: "0.875rem", cursor: "pointer",
                }}
              >
                I&apos;ve scanned it →
              </button>
            </div>
          )}

          {/* ── Verify ── */}
          {step === "verify" && (
            <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
              <p style={{ color: "var(--fg-2)", fontSize: "0.82rem", lineHeight: 1.5 }}>
                Enter the <strong style={{ color: "var(--fg-1)" }}>6-digit code</strong> currently shown in Google Authenticator for VulnOps.
              </p>

              <div>
                <label style={{
                  display: "block",
                  fontFamily: "var(--font-mono)", fontSize: "0.65rem", fontWeight: 700,
                  letterSpacing: "0.1em", textTransform: "uppercase",
                  color: "var(--fg-3)", marginBottom: "0.5rem",
                }}>
                  Authenticator Code
                </label>
                <input
                  ref={codeRef}
                  type="text"
                  inputMode="numeric"
                  pattern="[0-9]*"
                  value={code}
                  onChange={e => {
                    setCode(e.target.value.replace(/\D/g, "").slice(0, 6));
                    setError("");
                  }}
                  onKeyDown={e => { if (e.key === "Enter" && code.length === 6) verifyCode(); }}
                  placeholder="000000"
                  disabled={loading}
                  style={{
                    width: "100%", padding: "0.875rem 1rem",
                    background: "var(--surface-muted)",
                    border: `1px solid ${error ? "var(--danger)" : "var(--border-default)"}`,
                    borderRadius: "var(--radius-md)",
                    fontFamily: "var(--font-mono)", fontSize: "1.75rem",
                    letterSpacing: "0.5em", textAlign: "center",
                    color: "var(--fg-1)", outline: "none",
                    boxSizing: "border-box",
                  }}
                />
              </div>

              {error && <ErrorBox msg={error} />}

              <div style={{ display: "flex", gap: "0.75rem" }}>
                <button
                  onClick={() => { setStep("qr"); setCode(""); setError(""); }}
                  disabled={loading}
                  style={{
                    flex: 1, padding: "0.75rem",
                    background: "var(--surface-muted)",
                    border: "1px solid var(--border-default)",
                    borderRadius: "var(--radius-md)",
                    color: "var(--fg-2)", fontWeight: 500, fontSize: "0.875rem",
                    cursor: loading ? "not-allowed" : "pointer",
                  }}
                >
                  ← Back
                </button>
                <button
                  onClick={verifyCode}
                  disabled={loading || code.length !== 6}
                  style={{
                    flex: 2, padding: "0.75rem",
                    background: code.length === 6 ? "var(--accent-primary)" : "var(--surface-muted)",
                    color: code.length === 6 ? "#fff" : "var(--fg-3)",
                    border: "none", borderRadius: "var(--radius-md)",
                    fontWeight: 600, fontSize: "0.875rem",
                    cursor: loading || code.length !== 6 ? "not-allowed" : "pointer",
                    transition: "all 0.15s",
                  }}
                >
                  {loading ? "Verifying..." : "Verify & Activate →"}
                </button>
              </div>
            </div>
          )}

          {/* ── Done ── */}
          {step === "done" && (
            <div style={{
              display: "flex", flexDirection: "column", alignItems: "center",
              gap: "1rem", padding: "0.5rem 0",
              textAlign: "center",
            }}>
              <div style={{
                width: "56px", height: "56px", borderRadius: "50%",
                background: "rgba(34,197,94,0.12)",
                border: "2px solid rgba(34,197,94,0.4)",
                display: "flex", alignItems: "center", justifyContent: "center",
                fontSize: "1.5rem",
              }}>
                ✓
              </div>
              <div>
                <div style={{ fontWeight: 600, color: "var(--fg-1)", fontSize: "1rem", marginBottom: "0.4rem" }}>
                  2FA Activated
                </div>
                <div style={{ color: "var(--fg-3)", fontSize: "0.82rem", lineHeight: 1.5 }}>
                  Your account is now protected with two-factor authentication. Taking you in…
                </div>
              </div>
            </div>
          )}

        </div>
      </div>
    </div>
  );
}

function ErrorBox({ msg }: { msg: string }) {
  return (
    <div style={{
      padding: "0.625rem 0.875rem",
      background: "rgba(232,69,69,0.08)",
      border: "1px solid rgba(232,69,69,0.3)",
      borderRadius: "var(--radius-md)",
      color: "var(--danger)",
      fontFamily: "var(--font-mono)",
      fontSize: "0.78rem",
    }}>
      ✗ {msg}
    </div>
  );
}
