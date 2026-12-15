"use client";

import { useState, useEffect, ReactNode } from "react";
import { useRouter, usePathname } from "next/navigation";
import Link from "next/link";
import {
  LayoutGrid,
  Lock,
  ShieldAlert,
  UploadCloud,
  Users,
  Settings,
  Sun,
  Moon,
  ChevronDown,
  LogOut,
  ClipboardCheck,
  Radar,
  type LucideIcon,
} from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { useTheme } from "@/context/ThemeContext";
import TotpSetupModal from "@/components/TotpSetupModal";
import { vmAvailable } from "@/lib/vmAvailable";

interface NavItem {
  label: string;
  href: string;
  icon: LucideIcon;
  roles?: string[];
  vm?: boolean;      // shown only when the Vulnerability Manager is enabled
  legacy?: boolean;  // shown only when it is not (the VM replaces these pages)
}

// Primary navigation. The Vulnerability Manager replaces the legacy Overview,
// Vulnerabilities, Uploads and Tracker entries (their routes still work and
// redirect into it). Organisations without it keep the legacy entries.
const NAV_ITEMS: NavItem[] = [
  { label: "Vuln Manager",    href: "/dashboard/vm",              icon: Radar, vm: true },
  { label: "Overview",        href: "/dashboard",                 icon: LayoutGrid, legacy: true },
  { label: "Vulnerabilities", href: "/dashboard/vulnerabilities", icon: ShieldAlert, legacy: true },
  { label: "Uploads",         href: "/dashboard/uploads",         icon: UploadCloud, legacy: true },
  { label: "Tracker",         href: "/dashboard/tracker",         icon: ClipboardCheck, legacy: true },
  { label: "Users",           href: "/dashboard/users",           icon: Users,    roles: ["superadmin", "tenant_admin"] },
  { label: "Settings",        href: "/dashboard/settings",        icon: Settings, roles: ["superadmin"] },
];

export default function DashboardLayout({ children }: { children: ReactNode }) {
  const { user, token, logout, isLoading, refreshUser, setSessionToken } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const router = useRouter();
  const pathname = usePathname();

  const [mounted, setMounted] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

  // -- Must-change-password modal -----------------------------------
  const [showChangePw, setShowChangePw] = useState(false);
  const [pwCurrent, setPwCurrent] = useState("");
  const [pwNew, setPwNew] = useState("");
  const [pwConfirm, setPwConfirm] = useState("");
  const [pwError, setPwError] = useState("");
  const [pwSaving, setPwSaving] = useState(false);

  useEffect(() => { setMounted(true); }, []);

  // Vulnerability Manager nav entry: only when enabled for this organisation.
  // null while unknown, so neither set of entries flashes up first.
  const [vmEnabled, setVmEnabled] = useState<boolean | null>(null);
  useEffect(() => {
    if (!user || user.must_change_password) return;
    let live = true;
    vmAvailable().then(ok => { if (live) setVmEnabled(ok); });
    return () => { live = false; };
  }, [user, token]);

  useEffect(() => {
    if (!isLoading && !user) {
      // Keep the requested page, so signing in returns to it.
      const here = window.location.pathname + window.location.search;
      router.replace(here && here !== "/dashboard" ? `/login?next=${encodeURIComponent(here)}` : "/login");
    }
    if (user?.must_change_password) setShowChangePw(true);
  }, [user, isLoading, router]);

  if (!mounted || isLoading || !user) return null;

  // -- TOTP setup required: totp_required=true but totp_enabled=false -
  const needsTotpSetup = user.totp_required === true && user.totp_enabled !== true;

  const visibleNav = NAV_ITEMS.filter(item =>
    (!item.roles || item.roles.includes(user.role)) &&
    (!item.vm || vmEnabled === true) && (!item.legacy || vmEnabled === false)
  );

  const isActive = (href: string) =>
    href === "/dashboard" ? pathname === "/dashboard" : pathname.startsWith(href);

  const handleChangePw = async () => {
    setPwError("");
    if (pwNew !== pwConfirm) { setPwError("Passwords do not match."); return; }
    if (pwNew.length < 12) { setPwError("Password must be at least 12 characters."); return; }
    setPwSaving(true);
    const token = localStorage.getItem("vulnops_token");
    const res = await fetch(`${process.env.NEXT_PUBLIC_API_URL || ""}/api/users/me/change-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ current_password: pwCurrent, new_password: pwNew }),
    });
    setPwSaving(false);
    if (res.ok) {
      // P0 batch 3b: the server revokes old sessions and returns a new token.
      const d = await res.json().catch(() => ({}));
      if (d.access_token) setSessionToken(d.access_token);
      await refreshUser();
      setShowChangePw(false);
      setPwCurrent(""); setPwNew(""); setPwConfirm("");
    } else {
      const d = await res.json().catch(() => ({}));
      setPwError(d.detail || "Failed to change password.");
    }
  };

  return (
    <div style={{ minHeight: "100vh", background: "var(--surface-app)", display: "flex", flexDirection: "column" }}>

      {/* Narrow screens: hide the status pill and the user's name/role text so the
          top bar never forces a horizontal page scroll (dashboard only). */}
      <style>{`@media (max-width: 1024px) { .vo-hide-md { display: none !important; } .vo-topnav a { padding: 6px 8px !important; } }
        @media (max-width: 900px) { .vo-topnav a svg { display: none; } }
        @media (max-width: 640px) { .vo-hide-sm { display: none !important; } .vo-topbar { padding: 0 0.75rem !important; gap: 0.6rem !important; } }`}</style>

      {/* -- Top Navigation Bar ------------------------------------------- */}
      <header style={{
        background: "var(--surface-card)",
        borderBottom: "1px solid var(--border-2)",
        position: "sticky",
        top: 0,
        zIndex: 40,
      }}>
        <div className="vo-topbar" style={{
          display: "flex",
          alignItems: "center",
          height: "56px",
          padding: "0 1.25rem",
          gap: "1.25rem",
        }}>

          {/* Logo */}
          <Link href={vmEnabled === false ? "/dashboard" : "/dashboard/vm"} aria-label="VulnOps home" style={{
            textDecoration: "none",
            display: "flex",
            alignItems: "center",
            gap: "0.5rem",
            flexShrink: 0,
          }}>
            <div style={{
              width: "28px", height: "28px",
              background: "var(--surface-muted)",
              border: "1px solid var(--border-2)",
              borderRadius: "7px",
              display: "flex", alignItems: "center", justifyContent: "center",
            }}>
              <ShieldAlert size={16} color="var(--brand-teal)" strokeWidth={2} />
            </div>
            <span style={{
              fontFamily: "var(--font-display)",
              fontWeight: 700,
              fontSize: "1.05rem",
              letterSpacing: "-0.02em",
              lineHeight: 1,
            }}>
              <span style={{ color: "var(--fg-1)" }}>VULN</span>
              <span style={{ color: "var(--brand-teal)" }}>O</span>
              <span style={{ color: "var(--brand-violet)" }}>P</span>
              <span style={{ color: "var(--brand-lavender)" }}>S</span>
            </span>
          </Link>

          {/* Divider */}
          <div style={{ width: "1px", height: "20px", background: "var(--border-2)", flexShrink: 0 }} />

          {/* Nav links */}
          <nav className="vo-topnav" aria-label="Main" style={{ display: "flex", alignItems: "center", gap: "0.125rem", flex: 1, minWidth: 0, overflowX: "auto" }}>
            {visibleNav.map(item => {
              const active = isActive(item.href);
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  style={{
                    display: "inline-flex", alignItems: "center", gap: "0.4rem",
                    padding: active ? "5px 12px" : "6px 12px",
                    borderRadius: "9999px",
                    textDecoration: "none",
                    fontSize: "0.8125rem",
                    fontWeight: active ? 600 : 500,
                    whiteSpace: "nowrap",
                    transition: "all 0.15s",
                    background: active ? "var(--accent-primary-bg)" : "transparent",
                    color: active ? "var(--accent-primary)" : "var(--fg-2)",
                    border: active ? "1px solid var(--accent-primary-border)" : "1px solid transparent",
                    fontFamily: "var(--font-body)",
                    lineHeight: 1.2,
                  }}
                  onMouseOver={e => {
                    if (!active) {
                      (e.currentTarget as HTMLAnchorElement).style.background = "var(--surface-muted)";
                      (e.currentTarget as HTMLAnchorElement).style.color = "var(--fg-1)";
                    }
                  }}
                  onMouseOut={e => {
                    if (!active) {
                      (e.currentTarget as HTMLAnchorElement).style.background = "transparent";
                      (e.currentTarget as HTMLAnchorElement).style.color = "var(--fg-2)";
                    }
                  }}
                >
                  <Icon size={14} strokeWidth={1.75} style={{ flexShrink: 0 }} />
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </nav>

          {/* Right side */}
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", flexShrink: 0 }}>

            {/* ONLINE pill */}
            <div className="vo-hide-sm vo-hide-md" style={{
              display: "inline-flex", alignItems: "center", gap: "0.4rem",
              padding: "0.25rem 0.75rem",
              background: "transparent",
              border: "1px solid var(--border-2)",
              borderRadius: "9999px",
            }}>
              <span className="status-dot online" style={{ width: 6, height: 6 }} />
              <span style={{
                fontFamily: "var(--font-body)", fontSize: "0.65rem",
                fontWeight: 600, color: "var(--fg-2)", letterSpacing: "0.08em",
              }}>ONLINE</span>
            </div>

            {/* Theme toggle */}
            <button
              onClick={toggleTheme}
              aria-label="Toggle theme"
              style={{
                background: "transparent",
                border: "1px solid var(--border-2)",
                borderRadius: "var(--radius-md)",
                color: "var(--fg-2)",
                padding: "0.4rem",
                cursor: "pointer",
                display: "inline-flex", alignItems: "center", justifyContent: "center",
                transition: "all 0.15s",
                lineHeight: 0,
              }}
              onMouseOver={e => {
                (e.currentTarget as HTMLButtonElement).style.background = "var(--surface-muted)";
                (e.currentTarget as HTMLButtonElement).style.color = "var(--fg-1)";
              }}
              onMouseOut={e => {
                (e.currentTarget as HTMLButtonElement).style.background = "transparent";
                (e.currentTarget as HTMLButtonElement).style.color = "var(--fg-2)";
              }}
            >
              {theme === "dark" ? <Sun size={14} strokeWidth={1.75} /> : <Moon size={14} strokeWidth={1.75} />}
            </button>

            {/* User menu */}
            <div style={{ position: "relative" }}>
              <button
                onClick={() => setMenuOpen(p => !p)}
                style={{
                  display: "flex", alignItems: "center", gap: "0.5rem",
                  background: "transparent",
                  border: "1px solid var(--border-2)",
                  borderRadius: "9999px",
                  padding: "0.2rem 0.6rem 0.2rem 0.2rem",
                  cursor: "pointer",
                  transition: "all 0.15s",
                }}
                onMouseOver={e => ((e.currentTarget as HTMLButtonElement).style.borderColor = "var(--border-strong)")}
                onMouseOut={e => ((e.currentTarget as HTMLButtonElement).style.borderColor = "var(--border-2)")}
              >
                <div style={{
                  width: "22px", height: "22px", borderRadius: "50%",
                  background: "var(--accent-primary-bg)",
                  color: "var(--accent-primary)",
                  display: "flex", alignItems: "center", justifyContent: "center",
                  fontSize: "0.7rem", fontWeight: 700, flexShrink: 0,
                }}>
                  {user.full_name?.charAt(0).toUpperCase() || "U"}
                </div>
                <div className="vo-hide-sm" style={{ display: "flex", flexDirection: "column", lineHeight: 1.1, textAlign: "left" }}>
                  <span style={{
                    fontSize: "0.7rem", fontWeight: 600, color: "var(--fg-1)",
                    maxWidth: "100px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
                  }}>{user.full_name?.split(" ")[0] || user.email}</span>
                  <span style={{
                    fontFamily: "var(--font-body)", fontSize: "0.55rem", fontWeight: 600,
                    color: user.role === "superadmin" ? "var(--brand-violet)" : "var(--fg-3)",
                    textTransform: "uppercase", letterSpacing: "0.08em", marginTop: "1px",
                  }}>{user.role}</span>
                </div>
                <ChevronDown size={12} strokeWidth={1.75} style={{ color: "var(--fg-3)", marginLeft: "0.1rem" }} />
              </button>

              {menuOpen && (
                <div style={{
                  position: "absolute", top: "calc(100% + 6px)", right: 0,
                  background: "var(--surface-card)",
                  border: "1px solid var(--border-2)",
                  borderRadius: "var(--radius-md)",
                  boxShadow: "var(--shadow-lg)",
                  minWidth: "200px",
                  overflow: "hidden",
                  zIndex: 50,
                  animation: "fadeIn 0.15s ease",
                }}>
                  <div style={{ padding: "0.75rem 0.875rem", borderBottom: "1px solid var(--border-1)" }}>
                    <div style={{ fontSize: "0.85rem", color: "var(--fg-1)", fontWeight: 600, lineHeight: 1.3 }}>
                      {user.full_name || user.email}
                    </div>
                    <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.7rem", color: "var(--fg-3)", marginTop: "2px" }}>
                      {user.email}
                    </div>
                  </div>
                  <button
                    onClick={() => { setMenuOpen(false); logout(); }}
                    style={{
                      width: "100%", padding: "0.625rem 0.875rem",
                      background: "transparent", border: "none",
                      color: "var(--danger)",
                      fontFamily: "var(--font-body)", fontSize: "0.8rem", fontWeight: 600,
                      cursor: "pointer", textAlign: "left",
                      display: "flex", alignItems: "center", gap: "0.5rem",
                      transition: "background 0.15s",
                    }}
                    onMouseOver={e => ((e.currentTarget as HTMLButtonElement).style.background = "rgba(239, 68, 68, 0.08)")}
                    onMouseOut={e => ((e.currentTarget as HTMLButtonElement).style.background = "transparent")}
                  >
                    <LogOut size={14} strokeWidth={1.75} />
                    Sign Out
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      </header>

      {/* -- Page content ------------------------------------------------- */}
      <main
        // The Vulnerability Manager pins its menu and filters while the page scrolls;
        // a non-scrolling overflow box would stop position: sticky from working there.
        style={{ flex: 1, overflow: pathname?.startsWith("/dashboard/vm") ? "visible" : "auto" }}
        onClick={() => menuOpen && setMenuOpen(false)}
      >
        <div style={{ maxWidth: "1600px", margin: "0 auto", padding: "1.5rem 1rem" }}>
          {children}
        </div>
      </main>

      {/* -- Must-change-password blocking modal (z-index 9999) ----------- */}
      {showChangePw && (
        <div style={{
          position: "fixed", inset: 0, zIndex: 9999,
          background: "rgba(0,0,0,0.7)",
          display: "flex", alignItems: "center", justifyContent: "center",
        }}>
          <div style={{
            background: "var(--surface-card)", border: "1px solid var(--border-default)",
            borderRadius: "12px", padding: "2rem", width: "100%", maxWidth: "420px",
            boxShadow: "0 25px 50px rgba(0,0,0,0.4)",
          }}>
            <h2 style={{ fontSize: "1.1rem", fontWeight: 700, color: "var(--fg-1)", marginBottom: "0.5rem" }}>
              <Lock size={16} strokeWidth={2} style={{display:"inline",marginRight:"0.4rem"}} /> Password Change Required
            </h2>
            <p style={{ fontSize: "0.85rem", color: "var(--fg-3)", marginBottom: "1.5rem" }}>
              Your password has been reset by an administrator. You must set a new password before continuing.
            </p>
            <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
              <input
                type="password" placeholder="Current (temporary) password"
                value={pwCurrent} onChange={e => setPwCurrent(e.target.value)}
                className="input" style={{ fontFamily: "var(--font-mono)" }}
              />
              <input
                type="password" placeholder="New password (min 12 characters)"
                value={pwNew} onChange={e => setPwNew(e.target.value)}
                className="input" style={{ fontFamily: "var(--font-mono)" }}
              />
              <input
                type="password" placeholder="Confirm new password"
                value={pwConfirm} onChange={e => setPwConfirm(e.target.value)}
                className="input" style={{ fontFamily: "var(--font-mono)" }}
              />
              {pwError && (
                <div style={{
                  padding: "0.5rem 0.75rem",
                  background: "rgba(220,38,38,0.1)", border: "1px solid rgba(220,38,38,0.3)",
                  borderRadius: "6px", color: "#dc2626", fontSize: "0.8rem",
                }}>
                  {pwError}
                </div>
              )}
              <button
                onClick={handleChangePw} disabled={pwSaving}
                style={{
                  padding: "0.75rem", background: "var(--accent-primary)", color: "#fff",
                  border: "none", borderRadius: "6px", cursor: "pointer",
                  fontWeight: 600, fontSize: "0.875rem",
                }}>
                {pwSaving ? "Saving..." : "Set New Password →"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* -- TOTP setup blocking modal (z-index 200, above everything) ---- */}
      {/* Renders when admin has set totp_required=true but user hasn't     */}
      {/* completed setup yet. Cannot be dismissed.                         */}
      {needsTotpSetup && (
        <TotpSetupModal onComplete={async () => { await refreshUser(); }} />
      )}

    </div>
  );
}