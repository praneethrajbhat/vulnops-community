"use client";
import { createContext, useCallback, useContext, useMemo, useSyncExternalStore } from "react";
import { getRulesRaw, localPref, setLocalPref, setRulesRaw, subscribeRules } from "@/lib/vmApi";
import { usePathname, useRouter, useSearchParams } from "next/navigation";

export interface Estate { id: string; code: string; name: string; color: string; writable: boolean; subdivisions?: { id: string; name: string }[] }
export interface VmMe {
  tenant: { id: string; name: string; demo_data?: boolean };
  branding: { product: string; workspace: string; reports: string };
  is_admin: boolean;
  estates: Estate[];
  settings: { exploitable_epss?: number; client_it_desktop_estates: string[]; remediation_label: string };
}
export interface Filters { estates: string[]; host_type: "" | "S" | "D" | "O"; subdivision: string; period: string; start: string; end: string }

interface Ctx {
  me: VmMe;
  filters: Filters;
  setFilters: (patch: Partial<Filters>) => void;
  params: Record<string, string>;      // for API calls (includes rules=raw, so data reloads per mode)
  lite: boolean;
  setLite: (lite: boolean) => void;
  rulesRaw: boolean;                   // global Rules filter: Raw (as Tenable)
  setRules: (raw: boolean) => void;
  estateColor: (code?: string | null) => string;
}

const VmCtx = createContext<Ctx | null>(null);
const LITE_KEY = "vulnops-lite";
const PREF_EVENT = "vm:preferences";
const FILTER_KEYS = ["estates", "ht", "period", "start", "end", "subdivision"] as const;
const DEFAULT_PERIOD = "7d";
let liteFallback = true;

function subscribePreferences(callback: () => void) {
  window.addEventListener(PREF_EVENT, callback);
  window.addEventListener("storage", callback);
  return () => {
    window.removeEventListener(PREF_EVENT, callback);
    window.removeEventListener("storage", callback);
  };
}

function persistedLite() { return localPref(LITE_KEY, liteFallback ? "1" : "0") !== "0"; }
function defaultLite() { return true; }
function noFilters() { return ""; }

function setLite(lite: boolean) {
  liteFallback = lite;
  setLocalPref(LITE_KEY, lite ? "1" : "0");
  window.dispatchEvent(new Event(PREF_EVENT));
}

/** The global Rules mode; Applied (false) when nothing is saved or on the server. */
export function useRulesRaw(): boolean {
  return useSyncExternalStore(subscribeRules, getRulesRaw, () => false);
}

export function VmProvider({ me, children }: { me: VmMe; children: React.ReactNode }) {
  const sp = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const spKey = sp.toString();
  const filterKey = `vm.filters.${me.tenant.id}`;
  const readFilters = useCallback(() => localPref(filterKey, ""), [filterKey]);
  const saved = useSyncExternalStore(subscribePreferences, readFilters, noFilters);
  const lite = useSyncExternalStore(subscribePreferences, persistedLite, defaultLite);
  const filters: Filters = useMemo(() => {
    const p = new URLSearchParams(spKey);
    const stored = new URLSearchParams(saved);
    for (const key of FILTER_KEYS) {
      if (!p.has(key) && stored.has(key)) p.set(key, stored.get(key)!);
    }
    const hostType = p.get("ht");
    return {
      estates: (p.get("estates") || "").split(",").filter(Boolean),
      host_type: hostType === "S" || hostType === "D" || hostType === "O" ? hostType : "",
      subdivision: p.get("subdivision") || "",
      period: p.get("period") || DEFAULT_PERIOD,
      start: p.get("start") || "",
      end: p.get("end") || "",
    };
  }, [spKey, saved]);
  const setFilters = useCallback((patch: Partial<Filters>) => {
    const next = { ...filters, ...patch };
    const p = new URLSearchParams(sp.toString());
    const set = (k: string, v: string) => (v ? p.set(k, v) : p.delete(k));
    set("estates", next.estates.join(","));
    set("ht", next.host_type);
    set("subdivision", next.subdivision);
    set("period", next.period === DEFAULT_PERIOD ? "" : next.period);
    set("start", next.period === "custom" ? next.start : "");
    set("end", next.period === "custom" ? next.end : "");
    const stored = new URLSearchParams();
    for (const key of FILTER_KEYS) {
      const value = p.get(key);
      if (value) stored.set(key, value);
    }
    setLocalPref(filterKey, stored.toString());
    router.replace(`${pathname}${p.toString() ? `?${p}` : ""}`);
    window.dispatchEvent(new Event(PREF_EVENT));
  }, [sp, router, pathname, filters]);
  const rulesRaw = useRulesRaw();
  const paramsKey = JSON.stringify([filters.estates, filters.host_type, filters.period, filters.start, filters.end, rulesRaw, filters.subdivision]);
  const params = useMemo(() => {
    const [estates, hostType, period, start, end, raw, subdivision] = JSON.parse(paramsKey) as [string[], string, string, string, string, boolean, string];
    const o: Record<string, string> = { period };
    if (raw) o.rules = "raw";
    if (subdivision && /^\/dashboard\/vm(?:$|\/(?:search|matrix|trend|fixed|compare|top-fixes|reports|worklist|asset-lists)(?:$|\/))/.test(pathname)) o.subdivision = subdivision;
    if (estates.length) o.estates = estates.join(",");
    if (hostType) o.host_type = hostType;
    if (period === "custom") { o.start = start; o.end = end; }
    return o;
  }, [paramsKey, pathname]);
  const colors = Object.fromEntries(me.estates.map(e => [e.code, e.color]));
  const estateColor = (code?: string | null) => (code && colors[code]) || "#64748b";
  return <VmCtx.Provider value={{ me, filters, setFilters, params, estateColor, lite, setLite, rulesRaw, setRules: setRulesRaw }}>{children}</VmCtx.Provider>;
}

export function useVm() {
  const c = useContext(VmCtx);
  if (!c) throw new Error("useVm must be used inside the Vulnerability Manager layout");
  return c;
}
