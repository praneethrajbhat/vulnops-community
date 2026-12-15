// Vulnerability Manager API client. Uses the session token from the existing
// AuthContext storage; every call goes to the authenticated /api/vm routes.
export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function token(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("vulnops_token");
}

let switchingOrganisation = false;

function organisationKey(): string | null {
  try {
    const user = JSON.parse(localStorage.getItem("vulnops_user") || "null");
    return user?.role === "superadmin" && !user.tenant_id && user.id ? `vm.organisation.${user.id}` : null;
  } catch { return null; }
}

export function needsVmOrganisation(): boolean { return organisationKey() !== null; }

export function vmOrganisation(): string {
  const key = organisationKey();
  return key ? sessionStorage.getItem(key) || "" : "";
}

export function setVmOrganisation(id: string, switching = false) {
  const key = organisationKey();
  if (!key) return;
  if (id) sessionStorage.setItem(key, id);
  else sessionStorage.removeItem(key);
  switchingOrganisation = switching;
}

function organisationHeader(headers: Record<string, string>) {
  if (switchingOrganisation) throw new ApiError(409, "Organisation is changing");
  const organisation = vmOrganisation();
  if (organisation) headers["X-VM-Organisation"] = organisation;
}

// Global Rules filter (Applied | Raw (as Tenable)), remembered per browser. Every
// /api/vm call carries it as X-VM-Rules, so views, searches and downloads all use
// the same mode; the server applies it to calculations only (never to scope or
// to shared tracker reconciliation).
export const RULES_KEY = "vulnops-mxraw";
export const RULES_EVENT = "vm:rules";
export function getRulesRaw(): boolean {
  if (typeof window === "undefined") return false;
  try { return localStorage.getItem(RULES_KEY) === "1"; } catch { return false; }
}
export function setRulesRaw(raw: boolean) {
  try { localStorage.setItem(RULES_KEY, raw ? "1" : "0"); } catch { /* storage blocked */ }
  window.dispatchEvent(new Event(RULES_EVENT));
}
export function subscribeRules(cb: () => void) {
  const onStorage = (e: StorageEvent) => { if (e.key === RULES_KEY) cb(); };
  window.addEventListener(RULES_EVENT, cb);
  window.addEventListener("storage", onStorage);
  return () => { window.removeEventListener(RULES_EVENT, cb); window.removeEventListener("storage", onStorage); };
}
function rulesHeader(headers: Record<string, string>) {
  if (getRulesRaw()) headers["X-VM-Rules"] = "raw";
}

// Fired after a successful change, so the visible page reloads its data.
export const VM_CHANGED = "vm:changed";
// POST endpoints that only read.
const READ_POSTS = [/^\/subdivisions\/[^/]+\/preview$/, /^\/search$/, /^\/uploads\/retention\/preview$/, /^\/exports\//, /^\/uploads\/batches/];

export async function vmFetch<T = unknown>(path: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = { ...(init.headers as Record<string, string> || {}) };
  const t = token();
  if (t) headers.Authorization = `Bearer ${t}`;
  organisationHeader(headers);
  rulesHeader(headers);
  if (init.body && !(init.body instanceof FormData) && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(`/api/vm${path}`, { ...init, headers, cache: "no-store" });
  if (!res.ok) {
    // The reverse proxy answers these itself with an HTML page.
    if (res.status === 413) {
      let detail = "";
      try { const d = await res.clone().json(); detail = typeof d.detail === "string" ? d.detail : ""; } catch {}
      throw new ApiError(413, detail || "The server refused this request as too large.");
    }
    if (res.status === 502 || res.status === 504) throw new ApiError(res.status, "The server took too long to answer. If you were saving, the work may still be running: refresh in a minute.");
    let msg = `Request failed (${res.status})`;
    try {
      const d = await res.json();
      msg = typeof d.detail === "string" ? d.detail : d.error || msg;
    } catch {}
    throw new ApiError(res.status, msg);
  }
  const method = (init.method || "GET").toUpperCase();
  if (method !== "GET" && typeof window !== "undefined" && !READ_POSTS.some(rx => rx.test(path.split("?")[0]))) {
    window.dispatchEvent(new Event(VM_CHANGED));
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const vmGet = <T = unknown>(path: string) => vmFetch<T>(path);
export const vmPost = <T = unknown>(path: string, body?: unknown) =>
  vmFetch<T>(path, { method: "POST", body: body instanceof FormData ? body : JSON.stringify(body ?? {}) });
export const vmPatch = <T = unknown>(path: string, body: unknown) =>
  vmFetch<T>(path, { method: "PATCH", body: JSON.stringify(body) });
export const vmPut = <T = unknown>(path: string, body: unknown) =>
  vmFetch<T>(path, { method: "PUT", body: JSON.stringify(body) });
export const vmDelete = <T = unknown>(path: string) => vmFetch<T>(path, { method: "DELETE" });

export function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

/** Download a file from an authenticated /api/vm endpoint (GET, or POST with a JSON body). */
export async function vmDownload(path: string, body?: unknown): Promise<string> {
  const headers: Record<string, string> = {};
  const t = token();
  if (t) headers.Authorization = `Bearer ${t}`;
  organisationHeader(headers);
  rulesHeader(headers);
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(`/api/vm${path}`, { cache: "no-store", headers, ...(body === undefined ? {} : { method: "POST", body: JSON.stringify(body) }) });
  if (!res.ok) {
    let msg = `Download failed (${res.status})`;
    try { const d = await res.json(); if (typeof d.detail === "string") msg = d.detail; } catch {}
    throw new ApiError(res.status, msg);
  }
  const cd = res.headers.get("Content-Disposition") || "";
  const star = /filename\*=UTF-8''([^;]+)/i.exec(cd);
  const plain = /filename="([^"]+)"/i.exec(cd);
  const name = star ? decodeURIComponent(star[1]) : plain ? plain[1] : "download";
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
  return name;
}

/** Drill-down link (reference §9): opens Search with these filters applied and run. */
export type DrillChip = { field: string; op: string; value: string; join?: string };
export function searchHref(chips: DrillChip[], opts: { status?: string; group?: string; q?: string } = {}): string {
  const p = new URLSearchParams();
  p.set("chips", JSON.stringify(chips));
  if (opts.status) p.set("status", opts.status);
  if (opts.group) p.set("group", opts.group);
  if (opts.q) p.set("q", opts.q);
  return `/dashboard/vm/search?${p}`;
}

/** Browser-only preference (reference §17); storage failures fall back to the default. */
export function localPref(key: string, fallback: string): string {
  try { return window.localStorage.getItem(key) || fallback; } catch { return fallback; }
}
export function setLocalPref(key: string, v: string) {
  try { window.localStorage.setItem(key, v); } catch { /* private mode */ }
}
