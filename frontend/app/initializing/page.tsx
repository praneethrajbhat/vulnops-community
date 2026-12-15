"use client";

import { useEffect, useState } from "react";

const FAKE_STEPS = [
  "Connecting to application server...",
  "Validating session token...",
  "Loading user permissions...",
  "Initialising dashboard modules...",
  "Fetching tenant configuration...",
  "Establishing secure channel...",
  "Loading vulnerability database...",
  "Preparing workspace...",
];

const IIS_ERROR = `
<html>
<head><title>500 - Internal Server Error</title>
<style>
body { font-family: "Segoe UI", Tahoma, sans-serif; background: #fff; color: #333; margin: 0; padding: 20px; }
h2 { color: #c00; border-bottom: 1px solid #c00; padding-bottom: 8px; }
table { border-collapse: collapse; margin-top: 16px; }
td { padding: 4px 12px; font-size: 13px; }
.label { color: #666; font-weight: bold; }
hr { border: none; border-top: 1px solid #ccc; margin: 16px 0; }
</style>
</head>
<body>
<h2>500 - Internal server error.</h2>
<p>There is a problem with the resource you are looking for, and it cannot be displayed.</p>
<hr>
<table>
<tr><td class="label">Server:</td><td>Microsoft-IIS/10.0</td></tr>
<tr><td class="label">Module:</td><td>ASP.NET Core Module V2</td></tr>
<tr><td class="label">Notification:</td><td>ExecuteRequestHandler</td></tr>
<tr><td class="label">Handler:</td><td>aspNetCore</td></tr>
<tr><td class="label">Error Code:</td><td>0x800700c1</td></tr>
<tr><td class="label">Requested URL:</td><td>/dashboard</td></tr>
<tr><td class="label">Physical Path:</td><td>C:\\inetpub\\wwwroot\\vulnops\\dashboard</td></tr>
<tr><td class="label">Logon Method:</td><td>Anonymous</td></tr>
</table>
<hr>
<p style="font-size:12px;color:#999;">More information about this error...</p>
</body>
</html>
`;

export default function InitializingPage() {
  const [stepIndex, setStepIndex] = useState(0);
  const [showError, setShowError] = useState(false);
  const [dots, setDots] = useState(".");

  // Cycle through fake loading steps
  useEffect(() => {
    const interval = setInterval(() => {
      setStepIndex(i => {
        if (i < FAKE_STEPS.length - 1) return i + 1;
        return i;
      });
    }, 900);
    return () => clearInterval(interval);
  }, []);

  // Animate dots
  useEffect(() => {
    const interval = setInterval(() => {
      setDots(d => d.length >= 3 ? "." : d + ".");
    }, 400);
    return () => clearInterval(interval);
  }, []);

  // After 8s show fake IIS error
  useEffect(() => {
    const timer = setTimeout(() => {
      setShowError(true);
    }, 8000);
    return () => clearTimeout(timer);
  }, []);

  if (showError) {
    return (
      <div
        style={{ width: "100vw", height: "100vh", overflow: "auto", background: "#fff" }}
        dangerouslySetInnerHTML={{ __html: IIS_ERROR }}
      />
    );
  }

  return (
    <div style={{
      minHeight: "100vh",
      background: "#0f1117",
      display: "flex",
      flexDirection: "column",
      alignItems: "center",
      justifyContent: "center",
      fontFamily: "Consolas, 'Courier New', monospace",
      color: "#e2e8f0",
    }}>
      {/* Logo */}
      <div style={{ marginBottom: "2rem", textAlign: "center" }}>
        <div style={{ fontSize: "2rem", marginBottom: "0.5rem" }}>🛡</div>
        <div style={{ fontSize: "1.2rem", fontWeight: 700, letterSpacing: "0.1em" }}>
          VULN<span style={{ color: "#3b82f6" }}>OPS</span>
        </div>
      </div>

      {/* Spinner */}
      <div style={{
        width: "40px", height: "40px",
        border: "3px solid rgba(59,130,246,0.2)",
        borderTop: "3px solid #3b82f6",
        borderRadius: "50%",
        animation: "spin 0.8s linear infinite",
        marginBottom: "2rem",
      }} />

      {/* Steps */}
      <div style={{
        width: "360px",
        background: "rgba(255,255,255,0.04)",
        border: "1px solid rgba(255,255,255,0.08)",
        borderRadius: "8px",
        padding: "1.25rem 1.5rem",
        marginBottom: "1.5rem",
      }}>
        {FAKE_STEPS.slice(0, stepIndex + 1).map((step, i) => (
          <div key={i} style={{
            display: "flex", alignItems: "center", gap: "0.6rem",
            fontSize: "0.78rem", color: i === stepIndex ? "#e2e8f0" : "#64748b",
            marginBottom: "0.4rem",
            transition: "color 0.3s",
          }}>
            <span style={{ color: i < stepIndex ? "#22c55e" : i === stepIndex ? "#3b82f6" : "#334155" }}>
              {i < stepIndex ? "✓" : i === stepIndex ? "›" : "·"}
            </span>
            {step}{i === stepIndex ? dots : ""}
          </div>
        ))}
      </div>

      {/* Status bar */}
      <div style={{ fontSize: "0.7rem", color: "#475569", letterSpacing: "0.05em" }}>
        Loading dashboard{dots}
      </div>

      <style>{`
        @keyframes spin { to { transform: rotate(360deg); } }
      `}</style>
    </div>
  );
}
