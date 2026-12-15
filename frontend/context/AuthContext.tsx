"use client";
import { createContext, useContext, useState, useEffect, useCallback, ReactNode } from "react";
import { useRouter } from "next/navigation";
import { setVmOrganisation } from "@/lib/vmApi";
import { HOME, safeNext } from "@/lib/vmAvailable";

interface User {
  id: string;
  email: string;
  full_name: string;
  role: string;
  tenant_id: string | null;
  must_change_password?: boolean;
  totp_required?: boolean;
  totp_enabled?: boolean;
}

interface AuthContextType {
  user: User | null;
  token: string | null;
  login: (
    email: string,
    password: string,
    totpCode?: string,
    rememberDevice?: boolean
  ) => Promise<{ status: "ok" | "totp_required" }>;
  logout: () => void;
  isLoading: boolean;
  refreshUser: () => Promise<void>;
  // P0 batch 3b: replace the session token after password change / MFA setup.
  setSessionToken: (newToken: string) => void;
}

const AuthContext = createContext<AuthContextType | null>(null);
const API_BASE = process.env.NEXT_PUBLIC_API_URL || "";
const REMEMBER_DEVICE_KEY = "vulnops_remember_device";

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const router = useRouter();

  useEffect(() => {
    const storedToken = localStorage.getItem("vulnops_token");
    const storedUser = localStorage.getItem("vulnops_user");
    if (storedToken && storedUser) {
      try {
        setToken(storedToken);
        setUser(JSON.parse(storedUser));
      } catch {
        localStorage.removeItem("vulnops_token");
        localStorage.removeItem("vulnops_user");
      }
      // P0 batch 3b: drop a stored token the server has revoked or expired.
      fetch(`${API_BASE}/api/auth/me`, { headers: { Authorization: `Bearer ${storedToken}` } })
        .then((res) => {
          if (res.status === 401) {
            localStorage.removeItem("vulnops_token");
            localStorage.removeItem("vulnops_user");
            setToken(null);
            setUser(null);
          }
        })
        .catch(() => {});
    }
    setIsLoading(false);
  }, []);

  const setSessionToken = useCallback((newToken: string) => {
    setToken(newToken);
    localStorage.setItem("vulnops_token", newToken);
  }, []);

  const login = useCallback(async (
    email: string,
    password: string,
    totpCode?: string,
    rememberDevice?: boolean,
  ): Promise<{ status: "ok" | "totp_required" }> => {
    // Include remember-device token if we have one stored for this device
    const storedRememberToken = localStorage.getItem(REMEMBER_DEVICE_KEY);

    const body: Record<string, unknown> = { email, password };
    if (totpCode) body.totp_code = totpCode;
    if (rememberDevice !== undefined) body.remember_device = rememberDevice;
    if (storedRememberToken) body.remember_device_token = storedRememberToken;

    const res = await fetch(`${API_BASE}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });

    const data = await res.json().catch(() => ({}));

    // Honeypot: backend returns 200 with status=ok but no real token
    if (res.ok && data?.status === "ok" && data?.token === "loading") {
      router.push("/initializing");
      return { status: "ok" };
    }

    // TOTP required: password was correct but we need the 2FA code
    if (res.ok && data?.status === "totp_required") {
      return { status: "totp_required" };
    }

    if (!res.ok) {
      throw new Error(data.detail || "Invalid credentials");
    }

    // Persist remember-device token if backend issued one
    if (data.remember_device_token) {
      localStorage.setItem(REMEMBER_DEVICE_KEY, data.remember_device_token);
    }

    setToken(data.access_token);
    setUser(data.user);
    localStorage.setItem("vulnops_token", data.access_token);
    localStorage.setItem("vulnops_user", JSON.stringify(data.user));
    // Land on the Vulnerability Manager, or the page the user originally asked
    // for. Password change and MFA enrolment are enforced on whichever page this is.
    const next = safeNext(new URLSearchParams(window.location.search).get("next"));
    router.replace(next || HOME);
    return { status: "ok" };
  }, [router]);

  const logout = useCallback(() => {
    // P0 batch 3b: revoke server-side (best effort), then clear locally.
    const current = localStorage.getItem("vulnops_token");
    if (current) {
      fetch(`${API_BASE}/api/auth/logout`, {
        method: "POST",
        headers: { Authorization: `Bearer ${current}` },
      }).catch(() => {});
    }
    setVmOrganisation("");
    setToken(null);
    setUser(null);
    localStorage.removeItem("vulnops_token");
    localStorage.removeItem("vulnops_user");
    // Do NOT clear remember_device — user expects to be remembered across sessions
    router.push("/login");
  }, [router]);

  const refreshUser = async () => {
    const storedToken = localStorage.getItem("vulnops_token");
    if (!storedToken) return;
    try {
      const res = await fetch(`${API_BASE}/api/auth/me`, {
        headers: { Authorization: `Bearer ${storedToken}` },
      });
      if (res.ok) {
        const data = await res.json();
        setUser(data);
        localStorage.setItem("vulnops_user", JSON.stringify(data));
      }
    } catch {}
  };

  return (
    <AuthContext.Provider value={{ user, token, login, logout, isLoading, refreshUser, setSessionToken }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
