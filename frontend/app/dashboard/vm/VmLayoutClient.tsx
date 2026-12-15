"use client";
import { ReactNode, Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { BarChart3, CheckCircle2, ChevronDown, ChevronRight, FileWarning, Grid3x3, HelpCircle, History, Home as HomeIcon, Lightbulb,
  ChevronLeft, ListChecks, ListOrdered, LucideIcon, ScanSearch, PanelLeftClose, PanelLeftOpen, Presentation, RefreshCw, RotateCcw, Search, Server, Settings,
  ShieldCheck, TrendingUp, Upload, Wrench, X } from "lucide-react";
import { VM_CHANGED, vmGet, ApiError, qs, setVmOrganisation, vmOrganisation } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import { useAuth } from "@/context/AuthContext";
import "./vm.css";
import { VmProvider, useVm, VmMe } from "@/components/vm/VmContext";
import { input, Loading } from "@/components/vm/ui";

type Item = [string, string, LucideIcon];
// Section menu (NEXT_UI_UX 4), after the reference application's sidebar.
const MENU: { group: string; items: Item[] }[] = [
  { group: "Overview and daily work", items: [["Home", "/dashboard/vm", HomeIcon], ["Search vulnerabilities", "/dashboard/vm/search", Search], ["Open by severity and age", "/dashboard/vm/matrix", Grid3x3], ["Remediation tracker", "/dashboard/vm/tracker", ListChecks], ["Server worklist", "/dashboard/vm/worklist", ListOrdered], ["Scan health", "/dashboard/vm/scan-health", ShieldCheck]] },
  { group: "Weekly operations", items: [["Upload this week's scans", "/dashboard/vm/uploads", Upload], ["Upload history", "/dashboard/vm/uploads/history", History]] },
  { group: "Plan and remediate", items: [["Top fixes to do next", "/dashboard/vm/top-fixes", Wrench], ["Asset remediation lists", "/dashboard/vm/asset-lists", ListOrdered], ["Risk register", "/dashboard/vm/risks", FileWarning]] },
  { group: "Progress and reporting", items: [["Fixed vulnerabilities", "/dashboard/vm/fixed", CheckCircle2], ["Weekly trend: fixed vs new", "/dashboard/vm/trend", TrendingUp], ["Compare estates", "/dashboard/vm/compare", BarChart3], ["Client reports", "/dashboard/vm/reports", Presentation]] },
  { group: "Assets and reference", items: [["Servers and decommissioned", "/dashboard/vm/servers", Server], ["Server Lookup", "/dashboard/vm/lookup", ScanSearch]] },
  { group: "Help and collaboration", items: [["How to use", "/dashboard/vm/guide", HelpCircle], ["Got an idea?", "/dashboard/vm/ideas", Lightbulb]] },
  { group: "Admin", items: [["Estates and settings", "/dashboard/vm/settings", Settings], ["API connections", "/dashboard/vm/connections", Settings]] },
];
type NavCounts = { tracker: number; uploads: number; latest: { estate_id: string; estate_code: string; week_ending: string }[] };
const ADVANCED_PAGES = new Set(["scan-health", "top-fixes", "asset-lists", "fixed", "trend", "compare", "reports", "servers"]
  .map(page => `/dashboard/vm/${page}`));
const PERIODS: [string, string][] = [["7d", "Last 7 days"], ["30d", "Last 30 days"], ["this_month", "This month"], ["last_month", "Last month"], ["90d", "Last 90 days"], ["all", "All time"], ["custom", "Custom dates"]];

function fmtRange(start: Date, end: Date) {
  const f = (d: Date, y: boolean) => d.toLocaleDateString("en-GB", { day: "numeric", month: "short", ...(y ? { year: "numeric" } : {}), timeZone: "UTC" });
  return `${f(start, false)} - ${f(end, true)}`;
}
// The period as dates, anchored on today (the server anchors on the latest upload).
function periodText(period: string, start: string, end: string) {
  const now = new Date();
  const d = (n: number) => new Date(now.getTime() - n * 864e5);
  if (period === "7d") return fmtRange(d(6), now);
  if (period === "30d") return fmtRange(d(29), now);
  if (period === "90d") return fmtRange(d(89), now);
  if (period === "this_month") return fmtRange(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1)), now);
  if (period === "last_month") return fmtRange(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1)), new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 0)));
  if (period === "custom" && start && end) return fmtRange(new Date(start), new Date(end));
  if (period === "all") return "Earliest upload of the chosen estates (less 60 days) to the latest";
  return "";
}

function FilterBar() {
  const { me, filters, setFilters, lite, setLite, rulesRaw, setRules } = useVm();
  const router = useRouter();
  const toggle = (code: string) => {
    const cur = filters.estates.length ? filters.estates : me.estates.map(e => e.code);
    const next = cur.includes(code) ? cur.filter(c => c !== code) : [...cur, code];
    setFilters({ subdivision: "", estates: next.length === me.estates.length || !next.length ? [] : next });
  };
  const all = !filters.estates.length;
  const active = (code: string) => all || filters.estates.includes(code);
  return (
    <section id="vm-filters" className="vmx-filter" aria-label="Filters">
      <div className="vmx-filter-row">
        <div className="vmx-fgroup" aria-label="Estates">
          <span className="vmx-flabel">Tenants</span>
          <button type="button" className={`vmx-tchip all${all ? " on" : ""}`} aria-pressed={all} onClick={() => setFilters({ estates: [], subdivision: "" })}>All</button>
          {me.estates.map(e => (
            <span key={e.id} style={{ display: "inline-flex", alignItems: "center" }}>
              <button type="button" title={e.name} onClick={() => toggle(e.code)} aria-pressed={!all && active(e.code)}
                className={`vmx-tchip${!all && active(e.code) ? " on" : ""}${!all && !active(e.code) ? " off" : ""}`}
                style={{ ["--tc" as string]: e.color }}><span className="dot" />{e.code}</button>
              <button type="button" className="vmx-only" title={`Only ${e.name}`} onClick={() => setFilters({ estates: [e.code], subdivision: "" })}>only</button>
            </span>
          ))}
        </div>
        <div className="vmx-fgroup vmx-filter-actions">
          <span className="vmx-seg" role="group" aria-label="Data mode">
            <button type="button" aria-pressed={lite} onClick={() => setLite(true)}>Lite</button>
            <button type="button" aria-pressed={!lite} onClick={() => setLite(false)}>Advanced</button>
          </span>
          <button type="button" className="vmx-iconbtn" aria-label="Refresh" title="Refresh" onClick={() => { window.dispatchEvent(new Event(VM_CHANGED)); router.refresh(); }}><RefreshCw size={13} /></button>
          <button type="button" className="vmx-iconbtn" onClick={() => { setLite(true); setRules(false); setFilters({ estates: [], subdivision: "", host_type: "", period: "7d", start: "", end: "" }); }}><RotateCcw size={13} /> Reset</button>
        </div>
      </div>
      <div className="vmx-filter-row">
        <div className="vmx-fgroup">
          <span className="vmx-flabel">Assets</span>
          <span className="vmx-seg" role="group" aria-label="Assets">
            {([["", "All"], ["S", "Servers"], ["D", "Desktops"], ["O", "Others"]] as const).map(([v, l]) =>
              <button key={v} type="button" aria-pressed={filters.host_type === v} onClick={() => setFilters({ host_type: v })}>{l}</button>)}
          </span>
        </div>
        <div className="vmx-fgroup">
          <span className="vmx-flabel">Rules</span>
          <span className={`vmx-seg vmx-rules${rulesRaw ? " raw" : ""}`} role="group" aria-label="Rules">
            <button type="button" aria-pressed={!rulesRaw} onClick={() => setRules(false)} title="Risk register, decommissioned, manual fixes, tracker grace, kept-out devices and estate rules applied">Applied</button>
            <button type="button" aria-pressed={rulesRaw} onClick={() => setRules(true)} title="Tenable's own states: every Active, New or Resurfaced finding is open; no page rules">Raw (as Tenable)</button>
          </span>
        </div>
        <div className="vmx-fgroup">
          <span className="vmx-flabel">Period</span>
          {me.estates.some(e => e.subdivisions?.length) && <select aria-label="Reporting subdivision" style={input}
            value={filters.subdivision} onChange={event => {
              const value = event.target.value;
              const estate = me.estates.find(e => value.startsWith(e.id + ":"));
              setFilters({ subdivision: value, estates: estate ? [estate.code] : filters.estates });
            }}>
            <option value="">All subdivisions</option>
            {me.estates.map(e => e.subdivisions?.map(d => <option key={e.id + ":" + d.id}
              value={e.id + ":" + d.id}>{e.code} · {d.name}</option>))}
          </select>}
          <select aria-label="Period" value={filters.period} onChange={e => setFilters({ period: e.target.value })} style={input}>
            {PERIODS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          {filters.period === "custom" && <>
            <input type="date" aria-label="From" value={filters.start} onChange={e => setFilters({ start: e.target.value })} style={input} />
            <input type="date" aria-label="To" value={filters.end} onChange={e => setFilters({ end: e.target.value })} style={input} />
          </>}
          <span className="vmx-range">{periodText(filters.period, filters.start, filters.end)}</span>
        </div>
      </div>
    </section>
  );
}

function AppBar({ switcher }: { switcher: ReactNode }) {
  const { me } = useVm();
  const router = useRouter();
  const sp = useSearchParams();
  const pathname = usePathname();
  const [q, setQ] = useState(pathname === "/dashboard/vm/lookup" ? sp.get("q") || "" : "");
  const go = () => { if (q.trim()) router.push(`/dashboard/vm/lookup?q=${encodeURIComponent(q.trim())}`); };
  return (
    <header className="vmx-appbar">
      <div className="vmx-brand"><small>{me.tenant.name}</small><b>{me.branding.workspace}</b>{me.tenant.demo_data && <small style={{ color: "var(--accent-primary)" }}>Demo Data</small>}</div>
      {switcher}
      <form className="vmx-lookup" role="search" onSubmit={e => { e.preventDefault(); go(); }}>
        <label className="vmx-lookup-box"><Search size={15} aria-hidden="true" />
          <input id="vm-lookup" aria-label="Server lookup" placeholder="Search devices by name, IP, FQDN, OS, role, service, owner or tenant (e.g. linux, gateway)" value={q} onChange={e => setQ(e.target.value)} />
          {q && <button type="button" aria-label="Clear lookup" onClick={() => setQ("")} style={{ border: "none", background: "none", cursor: "pointer", color: "inherit", display: "inline-flex" }}><X size={14} /></button>}
        </label>
        <button type="submit">Look up</button>
      </form>
      {!me.tenant.demo_data && <Link href="/dashboard/vm/ideas" className="vmx-pill"><Lightbulb size={14} /> Got an idea?</Link>}
    </header>
  );
}

const COLLAPSED_KEY = "vm.menu.collapsed";
const MINI_KEY = "vm.menu.mini";
function readStore<T>(key: string, fallback: T): T {
  try { const v = window.localStorage.getItem(key); return v ? (JSON.parse(v) as T) : fallback; } catch { return fallback; }
}
function writeStore(key: string, v: unknown) {
  try { window.localStorage.setItem(key, JSON.stringify(v)); } catch { /* storage unavailable */ }
}

function Sidebar() {
  const pathname = usePathname();
  const sp = useSearchParams();
  const { me, params, lite } = useVm();
  const counts = useVmData<NavCounts>(`/nav-counts${qs({ estates: params.estates, host_type: params.host_type })}`).data;
  const badge: Record<string, number | undefined> = { "/dashboard/vm/tracker": counts?.tracker, "/dashboard/vm/uploads/history": counts?.uploads };
  // Groups and the narrow mode are remembered in this browser (spec 8).
  const [collapsed, setCollapsed] = useState<string[]>(() => (typeof window === "undefined" ? [] : readStore<string[]>(COLLAPSED_KEY, [])));
  const [mini, setMini] = useState<boolean>(() => (typeof window === "undefined" ? false : readStore<boolean>(MINI_KEY, false)));
  const [openMobile, setOpenMobile] = useState(false);
  const toggle = (g: string) => setCollapsed(c => { const n = c.includes(g) ? c.filter(x => x !== g) : [...c, g]; writeStore(COLLAPSED_KEY, n); return n; });
  const keep = new URLSearchParams();
  for (const k of ["estates", "ht", "period", "start", "end"]) { const v = sp.get(k); if (v) keep.set(k, v); }
  const suffix = keep.toString() ? `?${keep}` : "";
  return (
    <nav aria-label="Vulnerability Manager" className={`vmx-side${mini ? " mini" : ""}${openMobile ? " open" : ""}`}>
      <div className="vmx-side-head">
        <span>Sections</span>
        <button type="button" className="vmx-iconbtn" aria-label={mini ? "Expand the menu" : "Narrow the menu"} title={mini ? "Expand" : "Narrow"}
          onClick={() => { if (window.innerWidth <= 860) { setOpenMobile(!openMobile); return; } setMini(!mini); writeStore(MINI_KEY, !mini); }}
          style={{ padding: 4, border: "none", background: "transparent" }}>{mini ? <PanelLeftOpen size={15} /> : <PanelLeftClose size={15} />}</button>
      </div>
      <div className="vmx-side-scroll">
        {MENU.filter(g => g.group !== "Admin" || me.is_admin).map(g => {
          const items = g.items.filter(([, href]) =>
            (!lite || !ADVANCED_PAGES.has(href)) &&
            (!me.tenant.demo_data || !["/dashboard/vm/connections", "/dashboard/vm/ideas", "/dashboard/vm/uploads"].includes(href))
          );
          if (!items.length) return null;
          const shut = !mini && collapsed.includes(g.group) && !items.some(([, h]) => h === pathname);
          return (
            <div key={g.group} className="vmx-side-grp">
              <button type="button" className="vmx-side-gh" aria-expanded={!shut} onClick={() => toggle(g.group)}>
                {g.group}{shut ? <ChevronRight size={12} /> : <ChevronDown size={12} />}</button>
              {!shut && items.map(([label, href, Icon]) => (
                <Link key={href} href={`${href}${suffix}`} title={label} className={`vmx-side-i${pathname === href ? " on" : ""}`}
                  aria-current={pathname === href ? "page" : undefined} onClick={() => setOpenMobile(false)}>
                  <Icon size={15} aria-hidden="true" /><span>{label}</span>
                  {badge[href] ? <em className="vmx-side-n" title={`${badge[href]} items`}>{badge[href]!.toLocaleString()}</em> : null}</Link>
              ))}
            </div>
          );
        })}
      </div>
    </nav>
  );
}

function BackHome() {
  const pathname = usePathname();
  const sp = useSearchParams();
  if (pathname === "/dashboard/vm") return null;
  const keep = new URLSearchParams();
  for (const k of ["estates", "ht", "period", "start", "end"]) { const v = sp.get(k); if (v) keep.set(k, v); }
  return <Link className="vmx-back" href={`/dashboard/vm${keep.toString() ? `?${keep}` : ""}`}><ChevronLeft size={13} aria-hidden="true" />Back to Home</Link>;
}

// Opens a #section on arrival (guide Open buttons): waits for the page's data to
// render the target, scrolls it below the sticky filter bar, focuses its first
// control and flashes it once.
function useHashTarget() {
  const pathname = usePathname();
  const sp = useSearchParams();
  const key = `${pathname}?${sp.toString()}`;
  useEffect(() => {
    let tries = 0, timer: ReturnType<typeof setTimeout>;
    const seek = () => {
      const id = decodeURIComponent(window.location.hash.slice(1));
      if (!id) return;
      const el = document.getElementById(id);
      if (!el) { if (++tries < 40) timer = setTimeout(seek, 100); return; }
      el.scrollIntoView({ block: "start" });
      const box = (el.closest("section, .vmx-card") as HTMLElement | null) || el;
      const f = el.matches("input, select, textarea, button") ? el : box.querySelector<HTMLElement>("input, select, textarea, button");
      f?.focus({ preventScroll: true });
      box.classList.remove("vmx-target"); void box.offsetWidth; box.classList.add("vmx-target");
    };
    timer = setTimeout(seek, 0);
    window.addEventListener("hashchange", seek);
    return () => { clearTimeout(timer); window.removeEventListener("hashchange", seek); };
  }, [key]);
}

function Shell({ children, switcher }: { children: ReactNode; switcher: ReactNode }) {
  const { me, lite, setLite } = useVm();
  useEffect(() => {
    const previous = document.title;
    document.title = me.branding.workspace;
    return () => { document.title = previous; };
  }, [me.branding.workspace]);
  const pathname = usePathname();
  const advancedOnly = lite && ADVANCED_PAGES.has(pathname);
  useHashTarget();
  return (
    <div className="vm-root">
      <Sidebar />
      <div className="vmx-main">
        <AppBar switcher={switcher} />
        <div className="vmx-content">
          <FilterBar />
          <BackHome />
          <main style={{ minWidth: 0, display: "flex", flexDirection: "column", gap: 0 }}>{advancedOnly ? <button className="vmx-iconbtn" type="button" onClick={() => setLite(false)}>Switch to Advanced to open this section</button> : children}</main>
          <div className="vmx-foot">{me.branding.workspace} · {me.branding.product}</div>
        </div>
      </div>
    </div>
  );
}

// An organisation without the Vulnerability Manager keeps the original overview
// (/dashboard renders it for them rather than redirecting back here).
function NotEnabled() {
  const router = useRouter();
  useEffect(() => { router.replace("/dashboard"); }, [router]);
  return <div role="status" style={{ padding: 24, fontSize: 14 }}>The Vulnerability Manager is not enabled for your organisation. Opening the overview...</div>;
}

type Organisation = { id: string; name: string };
type OrganisationList = { selection_required: boolean; organisations: Organisation[] };

function Loader({ children }: { children: ReactNode }) {
  const { token, user } = useAuth();
  const [session, setSession] = useState<{ token: string; me: VmMe } | null>(null);
  const [choices, setChoices] = useState<OrganisationList | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const platform = user?.role === "superadmin" && !user.tenant_id;
  const blocked = !!user?.must_change_password || (user?.totp_required === true && user?.totp_enabled !== true);

  useEffect(() => {
    if (!token || !user || blocked) return;
    let live = true;
    async function load() {
      try {
        if (platform) {
          const list = await vmGet<OrganisationList>("/organisations");
          if (!live) return;
          setChoices(list);
          const selected = vmOrganisation();
          if (list.selection_required && !list.organisations.some(org => org.id === selected)) {
            if (selected) {
              setVmOrganisation("");
              setErr("The saved organisation is unavailable. Select another organisation.");
            }
            return;
          }
        }
        const me = await vmGet<VmMe>("/me");
        if (live) setSession({ token: token!, me });
      } catch (error) {
        if (!live) return;
        const e = error as ApiError;
        if (e.status === 404 && !platform) setErr("not-enabled");
        else setErr(e.message);
      }
    }
    void load();
    return () => { live = false; };
  }, [token, user, blocked, platform]);

  useEffect(() => {
    function onPageShow(event: PageTransitionEvent) {
      if (event.persisted && platform) window.location.reload();
    }
    window.addEventListener("pageshow", onPageShow);
    return () => window.removeEventListener("pageshow", onPageShow);
  }, [platform]);

  const select = (id: string) => {
    if (id && !choices?.organisations.some(org => org.id === id)) return;
    setVmOrganisation(id, true);
    if (id) {
      const key = `vm.filters.${id}`;
      const filters = new URLSearchParams(localStorage.getItem(key) || "");
      filters.delete("estates");
      filters.delete("subdivision");
      localStorage.setItem(key, filters.toString());
    }
    // A new document drops page state, in-flight requests and all in-memory caches.
    window.location.replace("/dashboard/vm");
  };
  const switcher = choices?.selection_required ? (
    <label style={{ display: "grid", gap: 4 }}>
      Organisation
      <select style={input} value={session?.me.tenant.id ?? ""} onChange={e => select(e.target.value)}>
        <option value="">Select an organisation</option>
        {choices.organisations.map(org => <option key={org.id} value={org.id}>{org.name}</option>)}
      </select>
    </label>
  ) : null;

  if (blocked) return null;
  if (err === "not-enabled") return <NotEnabled />;
  if (!session || session.token !== token) {
    if (!switcher && !err) return <Loading />;
    return <section style={{ padding: 24 }}>
      <h1>Vulnerability Manager</h1>
      {err && <p role="alert">{err}</p>}
      {switcher}
      {choices?.selection_required && choices.organisations.length === 0 && <p>No active organisations have Vulnerability Manager enabled.</p>}
    </section>;
  }
  return <VmProvider me={session.me}><Shell switcher={switcher}>{children}</Shell></VmProvider>;
}

export default function VmLayout({ children }: { children: ReactNode }) {
  return <Suspense fallback={<Loading />}><Loader>{children}</Loader></Suspense>;
}
