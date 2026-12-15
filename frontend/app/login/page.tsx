"use client";

import { useState, useEffect, useRef } from "react";
import { useAuth } from "@/context/AuthContext";
import { useTheme } from "@/context/ThemeContext";

type LoginStep = "credentials" | "totp";

export default function LoginPage() {
  const { login, isLoading } = useAuth();
  const { theme, toggleTheme } = useTheme();

  const [step, setStep] = useState<LoginStep>("credentials");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [rememberDevice, setRememberDevice] = useState(false);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [mounted, setMounted] = useState(false);

  const totpRef = useRef<HTMLInputElement>(null);

  useEffect(() => { setMounted(true); }, []);

  // Auto-focus TOTP field when step changes
  useEffect(() => {
    if (step === "totp") {
      setTimeout(() => totpRef.current?.focus(), 80);
    }
  }, [step]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");

    if (step === "credentials") {
      if (!email || !password) { setError("Email and password required."); return; }
      setSubmitting(true);
      try {
        const result = await login(email, password);
        if (result.status === "totp_required") {
          setStep("totp");
        }
        // If "ok", login() already navigated to /dashboard
      } catch (err: unknown) {
        setError(err instanceof Error ? err.message : "Login failed.");
      } finally {
        setSubmitting(false);
      }
      return;
    }

    // step === "totp"
    if (!totpCode || totpCode.length !== 6) {
      setError("Enter the 6-digit code from your authenticator app.");
      return;
    }
    setSubmitting(true);
    try {
      await login(email, password, totpCode, rememberDevice);
      // login() navigates on success; on error it throws
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Invalid code.");
      setTotpCode("");
    } finally {
      setSubmitting(false);
    }
  };

  const handleTotpInput = (e: React.ChangeEvent<HTMLInputElement>) => {
    // Only allow digits, max 6
    const val = e.target.value.replace(/\D/g, "").slice(0, 6);
    setTotpCode(val);
    setError("");
  };

  if (!mounted || isLoading) return null;

  return (
    <div style={{
      minHeight: "100vh",
      background: "var(--bg-base)",
      display: "flex",
      alignItems: "center",
      justifyContent: "center",
      padding: "2rem",
      position: "relative",
      overflow: "hidden",
    }}>
      {/* Background grid */}
      <div style={{
        position: "absolute", inset: 0, opacity: 0.04,
        backgroundImage: `linear-gradient(var(--border-default) 1px, transparent 1px),
                          linear-gradient(90deg, var(--border-default) 1px, transparent 1px)`,
        backgroundSize: "40px 40px",
        pointerEvents: "none",
      }} />

      {/* Glow orbs */}
      <div style={{
        position: "absolute", top: "20%", left: "15%",
        width: "400px", height: "400px",
        background: "radial-gradient(circle, rgba(61,110,245,0.08) 0%, transparent 70%)",
        pointerEvents: "none",
      }} />
      <div style={{
        position: "absolute", bottom: "20%", right: "15%",
        width: "300px", height: "300px",
        background: "radial-gradient(circle, rgba(201,168,76,0.06) 0%, transparent 70%)",
        pointerEvents: "none",
      }} />

      {/* Theme toggle */}
      <button
        onClick={toggleTheme}
        style={{
          position: "absolute", top: "1.5rem", right: "1.5rem",
          background: "var(--bg-elevated)",
          border: "1px solid var(--border-default)",
          borderRadius: "var(--radius-md)",
          color: "var(--text-secondary)",
          padding: "0.5rem 0.75rem",
          cursor: "pointer",
          fontSize: "0.75rem",
          fontFamily: "var(--font-mono)",
          display: "flex", alignItems: "center", gap: "0.4rem",
          transition: "all 0.15s",
        }}
      >
        {theme === "dark" ? "☀ LIGHT" : "◑ DARK"}
      </button>

      {/* Login card */}
      <div className="animate-fade-in" style={{
        width: "100%", maxWidth: "400px",
        background: "var(--bg-surface)",
        border: "1px solid var(--border-default)",
        borderRadius: "var(--radius-lg)",
        padding: "2.5rem",
        boxShadow: "var(--shadow-lg), 0 0 60px rgba(61,110,245,0.08)",
        position: "relative",
      }}>
        {/* Top accent bar */}
        <div style={{
          position: "absolute", top: 0, left: "2rem", right: "2rem",
          height: "2px",
          background: "linear-gradient(90deg, transparent, var(--royal-bright), var(--gold), transparent)",
          borderRadius: "0 0 2px 2px",
        }} />

        {/* Logo + title */}
        <div style={{ marginBottom: "2rem", textAlign: "center" }}>
          <div style={{
            display: "inline-flex", alignItems: "center", justifyContent: "center",
            width: "48px", height: "48px",
            background: "var(--bg-elevated)",
            border: "1px solid var(--border-default)",
            borderRadius: "var(--radius-md)",
            marginBottom: "1rem",
            fontSize: "1.25rem",
          }}>
            🛡
          </div>
          <h1 style={{
            fontFamily: "var(--font-display)",
            fontSize: "1.5rem",
            fontWeight: 700,
            color: "var(--text-primary)",
            letterSpacing: "-0.02em",
          }}>
            VULN<span style={{ color: "var(--gold)" }}>OPS</span>
          </h1>
          <p style={{
            fontFamily: "var(--font-mono)",
            fontSize: "0.7rem",
            color: "var(--text-muted)",
            letterSpacing: "0.12em",
            marginTop: "0.25rem",
            textTransform: "uppercase",
          }}>
            Vulnerability Remediation Platform
          </p>
        </div>

        {/* ── TOTP step indicator ── */}
        {step === "totp" && (
          <div style={{
            display: "flex", alignItems: "center", gap: "0.5rem",
            marginBottom: "1.5rem",
            padding: "0.625rem 0.875rem",
            background: "rgba(43,179,163,0.08)",
            border: "1px solid rgba(43,179,163,0.25)",
            borderRadius: "var(--radius-md)",
          }}>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--accent-primary)" strokeWidth="2">
              <rect x="5" y="11" width="14" height="10" rx="2"/>
              <path d="M8 11V7a4 4 0 0 1 8 0v4"/>
            </svg>
            <span style={{
              fontFamily: "var(--font-mono)", fontSize: "0.72rem",
              color: "var(--accent-primary)",
            }}>

            </span>
          </div>
        )}

        {/* Form */}
        <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>

          {/* ── Credentials step ── */}
          {step === "credentials" && (
            <>
              <div>
                <label style={labelStyle}>Email</label>
                <input
                  className="input input-mono"
                  type="email"
                  value={email}
                  onChange={e => setEmail(e.target.value)}
                  placeholder="admin@example.org"
                  autoComplete="email"
                  disabled={submitting}
                />
              </div>
              <div>
                <label style={labelStyle}>Password</label>
                <input
                  className="input input-mono"
                  type="password"
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  autoComplete="current-password"
                  disabled={submitting}
                />
              </div>
            </>
          )}

          {/* ── TOTP step ── */}
          {step === "totp" && (
            <>
              <div>
                <label style={labelStyle}>Authenticator Code</label>
                <input
                  ref={totpRef}
                  className="input input-mono"
                  type="text"
                  inputMode="numeric"
                  pattern="[0-9]*"
                  value={totpCode}
                  onChange={handleTotpInput}
                  placeholder="000000"
                  autoComplete="one-time-code"
                  disabled={submitting}
                  style={{
                    fontSize: "1.5rem",
                    letterSpacing: "0.4em",
                    textAlign: "center",
                  }}
                />
                <p style={{
                  fontFamily: "var(--font-mono)", fontSize: "0.65rem",
                  color: "var(--text-muted)", marginTop: "0.375rem",
                  textAlign: "center",
                }}>
                  Open Google Authenticator → VulnOps
                </p>
              </div>

              {/* Remember device checkbox */}
              <label style={{
                display: "flex", alignItems: "center", gap: "0.625rem",
                cursor: "pointer", userSelect: "none",
                padding: "0.5rem 0.625rem",
                borderRadius: "var(--radius-md)",
                border: "1px solid var(--border-subtle)",
                background: rememberDevice ? "rgba(43,179,163,0.06)" : "transparent",
                transition: "all 0.15s",
              }}>
                <input
                  type="checkbox"
                  checked={rememberDevice}
                  onChange={e => setRememberDevice(e.target.checked)}
                  style={{ width: "14px", height: "14px", accentColor: "var(--accent-primary)", cursor: "pointer" }}
                />
                <span style={{
                  fontFamily: "var(--font-mono)", fontSize: "0.72rem",
                  color: "var(--text-secondary)",
                }}>
                  Remember this device for 60 days
                </span>
              </label>

              {/* Back link */}
              <button
                type="button"
                onClick={() => { setStep("credentials"); setTotpCode(""); setError(""); }}
                style={{
                  background: "none", border: "none", cursor: "pointer",
                  fontFamily: "var(--font-mono)", fontSize: "0.7rem",
                  color: "var(--text-muted)", textAlign: "center",
                  textDecoration: "underline", padding: 0,
                }}
              >
                ← Back to login
              </button>
            </>
          )}

          {/* Error */}
          {error && (
            <div style={{
              padding: "0.625rem 0.875rem",
              background: "rgba(232,69,69,0.1)",
              border: "1px solid rgba(232,69,69,0.3)",
              borderRadius: "var(--radius-md)",
              color: "var(--danger)",
              fontFamily: "var(--font-mono)",
              fontSize: "0.8rem",
            }}>
              ✗ {error}
            </div>
          )}

          <button
            type="submit"
            className="btn btn-gold"
            disabled={submitting || (step === "totp" && totpCode.length !== 6)}
            style={{ marginTop: "0.5rem", justifyContent: "center", padding: "0.75rem", fontSize: "0.875rem" }}
          >
            {submitting ? (
              <span style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                <span style={{
                  width: "14px", height: "14px",
                  border: "2px solid currentColor",
                  borderTopColor: "transparent",
                  borderRadius: "50%",
                  display: "inline-block",
                  animation: "spin 0.6s linear infinite",
                }} />
                {step === "totp" ? "Verifying..." : "Authenticating..."}
              </span>
            ) : step === "totp" ? "Verify Code →" : "Sign In →"}
          </button>
        </form>

        {/* Footer */}
        <div style={{
          marginTop: "1.5rem",
          paddingTop: "1rem",
          borderTop: "1px solid var(--border-subtle)",
          textAlign: "center",
        }}>
          <span style={{
            fontFamily: "var(--font-mono)",
            fontSize: "0.7rem",
            color: "var(--text-muted)",
            letterSpacing: "0.05em",
          }}>
            ON-PREM · SINGLE-TENANT · v0.1.0
          </span>
        </div>
      </div>

      <style>{`
        @keyframes spin { to { transform: rotate(360deg); } }
      `}</style>
    </div>
  );
}

const labelStyle: React.CSSProperties = {
  display: "block",
  fontFamily: "var(--font-mono)",
  fontSize: "0.7rem",
  fontWeight: 700,
  letterSpacing: "0.1em",
  textTransform: "uppercase",
  color: "var(--text-muted)",
  marginBottom: "0.4rem",
};
