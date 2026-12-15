"use client";
// "How to use" guide, laid out after the reference application's guide
// (reference-ui screenshot 02): a question box with task chips, four tinted
// groups of cards with an Open button each, an "Also" row and "Good to know".
// Open goes straight to the page, keeping the filter bar's estates / assets /
// period; a #fragment opens the section inside that page (see useHashTarget).
import { useMemo, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { HelpCircle, Search } from "lucide-react";

type GuideCard = { title: string; text: string; keys: string; to: string; primary?: boolean };
type Group = { n: number; title: string; note: string; cards: GuideCard[] };

const GROUPS: Group[] = [
  { n: 1, title: "Every day", note: "The home page: search, see what is open, follow the fixes", cards: [
    { title: "Filter bar", to: "#vm-filters", keys: "filter tenant tenants estate estates server servers desktop desktops period month week only reset choose see show",
      text: "Stays at the top and every section follows it: tenants, servers or desktops, and the period. Use \"only\" on a tenant to see just that one." },
    { title: "Search vulnerabilities", to: "/dashboard/vm/search#search-box", primary: true, keys: "search find filter query plugin asset ip cve fqdn quick high priority due exploitable group patches tick mark fixed plan vulnerability",
      text: "Type an asset, IP, plugin ID, name or CVE (press / to jump there), or pick a Quick filter. The list only appears once you search. Group by findings, assets, plugins or patches; tick rows to download a remediation plan, mark them fixed or send them on." },
    { title: "Open by severity and age", to: "/dashboard/vm/matrix", primary: true, keys: "matrix open severity age past high_priority critical high red amber count click number side panel drill excel plan by age 90",
      text: "Counts are grouped by severity and age. Count by findings, assets or plugins. Click any number to open the side panel with that list. Critical and High by age (Excel), under it, is the remediation plan grouped 90+, 61-90, 31-60 and 15-30 days." },
    { title: "Remediation tracker", to: "/dashboard/vm/tracker", primary: true, keys: "tracker track fix status open in progress remediated devices fixed comment ticket change ref inc chg engineer pending",
      text: "Each item is one vulnerability for one tenant's servers or desktops. Tabs: Open, In progress, IT team, Remediated. Each row shows devices open and fixed. Add a ticket ref and change ref, comments, patching system and controls. It updates itself after every upload." },
  ] },
  { n: 2, title: "Each week", note: "Load the scans, then report", cards: [
    { title: "Upload this week's scans", to: "/dashboard/vm/uploads?mode=weekly", keys: "upload weekly stats csv export tenable load drop this week new scans undo wrong",
      text: "Drop every tenant's Tenable CSV together; each file is matched to its tenant. Undo an upload is inside, at the bottom." },
    { title: "Client meeting decks and progress review", to: "/dashboard/vm/reports#decks", keys: "progress review week weekly meeting deck service review monthly report combined period powerpoint pptx done outstanding will be done in progress excel",
      text: "Pick the deck: Weekly meeting (an overview, then a slide per tenant for desktops and one for servers, each with what was done and what is being done), Service review (per tenant or combined) or both in one deck. The progress review for the period in the filter bar also downloads as Excel." },
    { title: "Asset remediation lists (Excel)", to: "/dashboard/vm/asset-lists", keys: "send list it team asset remediation excel high priority high impact asset remediation lists fix lists plugin id",
      text: "For the IT teams fixing them: High Priority (top 20 assets high priority) or High Impact (top 30 assets), one Excel per tenant, with plugin IDs." },
    { title: "Upload history", to: "/dashboard/vm/uploads/history", keys: "history saved uploads delete week check",
      text: "Every saved week per tenant; check the numbers or delete a week." },
  ] },
  { n: 3, title: "Plan and decide", note: "What to fix next, who does it, what is accepted", cards: [
    { title: "Top fixes to do next", to: "/dashboard/vm/top-fixes", keys: "highest impact top fixes next patch patches plan clear most remediation plan priority",
      text: "The patches that clear the most findings, per tenant, with a remediation plan download." },
    { title: "Fix flow chips", to: "/dashboard/vm/search#search-box", keys: "flow chip chips track tracker it team in progress fixed risk all bulk tick select send",
      text: "Wherever a vulnerability is listed, each tenant has one chip: + Track, Tracker, IT team, Fixed or Risk reg. Click it for the next step; All acts on every tenant. In the side panel, tick rows to do several at once. Sending to the IT team sets the item In progress." },
    { title: "Risk register", to: "/dashboard/vm/risks", keys: "risk register accept accepted risk exception exclude approve review risk id paste impact likelihood owner",
      text: "The client risk register with the same columns (Risk ID to Action Owner). Paste rows from the spreadsheet to add or update risks, or + New risk. Link a risk to Tenable plugins from a fix-flow chip (for every device or only some): while the risk is an acceptance, those findings count as accepted and leave the matrix, the open counts and the lists. Days since last review and Needs review are worked out. Excel downloads the same columns." },
    { title: "Marked fixed by hand", to: "/dashboard/vm/servers#marked-fixed", keys: "mark fixed hand manual engineer confirmed",
      text: "In Search, tick findings an engineer has confirmed fixed and click Mark fixed. They count as fixed until the next upload shows what Tenable reports. The list is in Servers and decommissioned." },
  ] },
  { n: 4, title: "Progress and reference", note: "Trends, comparisons, decks and server lists", cards: [
    { title: "Fixed vulnerabilities", to: "/dashboard/vm/fixed", keys: "fixed remediated month week by severity what was fixed last month progress",
      text: "Remediated by week or month, grouped by severity." },
    { title: "Weekly trend: fixed vs new", to: "/dashboard/vm/trend", keys: "fixed new trend keeping up backlog growing velocity biggest wins by severity severity weekly",
      text: "Every week in the Period: fixed by severity, % fixed on time, new and open. Click a week for its biggest wins: fixes per tenant and the vulnerabilities that cleared the most devices." },
    { title: "Compare tenants", to: "/dashboard/vm/compare", keys: "compare tenants estates open high priority fixed side by side",
      text: "Open, high priority and fixed for each tenant side by side." },
    { title: "Service review deck", to: "/dashboard/vm/reports#service-review", keys: "deck powerpoint pptx service review monthly report",
      text: "Now in Client meeting decks: pick Service review, per tenant or combined." },
    { title: "Servers and decommissioned", to: "/dashboard/vm/servers", keys: "server list master server list azure inventory vm owner decommissioned decommission decom removed retired",
      text: "Master Server List and Azure inventories for lookup. Decommissioned devices count as fixed from their date, even if a later scan still finds them; the impact table shows how many findings that clears." },
  ] },
];

const ALSO: [string, string][] = [["Look up a server (top bar)", "#vm-lookup"], ["Upload history", "/dashboard/vm/uploads/history"],
  ["Mark a server decommissioned", "/dashboard/vm/servers#decommissioned"]];
const ALSO_KEYS = "look up server owner who owns lookup ip fqdn history delete week saved uploads decommission";

export const GUIDE_CHIPS: [string, string][] = [["upload", "Upload this week's scans"], ["high priority", "Which findings are high priority?"], ["search", "Find a vulnerability"],
  ["track", "Track a fix"], ["it team", "Send to IT team"], ["accept risk", "Accept a risk"], ["week review meeting", "Weekly meeting"],
  ["decommissioned", "Decommissioned server"], ["undo", "Wrong upload"]];

const KNOW: [string, string][] = [
  ["Open", "Active, New or Resurfaced in the latest upload and not accepted, decommissioned, marked fixed, kept out or under a scheduled exclusion."],
  ["Exploitable", "Open findings on the CISA KEV list or with an EPSS score at or above the organisation's threshold (0.1 unless changed in Estates and settings)."],
  ["The fix flow", "+ Track puts a vulnerability in the Remediation tracker (Open). Sending it to the IT team sets it In progress. It becomes Remediated by itself when its devices are fixed in a later upload. Risk reg is the exception route: accepted, out of the open counts. Stop tracking and Take off risk register need a second click, so nothing is removed by accident."],
  ["Device counts in the tracker", "Each item counts the devices from the upload it was added on and shows how many are still open and how many are fixed."],
  ["Ticket and change refs", "Type them in the boxes on the item. They save when you press Enter or click away, can be searched, and show in the tracker Excel and the weekly deck."],
  ["Decommissioned devices", "Every open finding on them counts as fixed from the date you give, and stays fixed in later uploads. Remove the entry to undo."],
  ["Side panel", "Opens from any number. Switch Plugins / Assets / Findings, Back / Forward (Alt + ← / →), tick rows for the bulk bar (Add to tracker, Send to IT team, Risk register, Mark fixed, Stop tracking), or download Excel."],
  ["P1 to P4", "P1: Critical or CVSS 9+. P2: High or EPSS 0.5+. P3: Medium with CVSS 7+ or EPSS 0.1+. P4: the rest."],
  ["Figures being updated", "After a change, the history figures are rebuilt in the background; a note says so until they are ready."],
];

const STOP = new Set(["what", "was", "the", "a", "an", "to", "do", "i", "my", "is", "this", "how", "last", "of", "for", "who"]);

/** Open a guide target: a #fragment on this page, or a page keeping the filters. */
export function useGuideGo() {
  const router = useRouter();
  const sp = useSearchParams();
  return (to: string) => {
    if (to.startsWith("#")) {
      const el = document.getElementById(to.slice(1));
      if (!el) return;
      el.scrollIntoView({ behavior: "smooth", block: "start" });
      const f = el.matches("input, select, button, textarea") ? el : el.querySelector<HTMLElement>("input, select, button, textarea");
      f?.focus({ preventScroll: true });
      return;
    }
    const [pathQ, hash] = to.split("#");
    const [path, q] = pathQ.split("?");
    const p = new URLSearchParams(q || "");
    for (const k of ["estates", "ht", "period", "start", "end"]) { const v = sp.get(k); if (v) p.set(k, v); }
    router.push(`${path}${p.toString() ? `?${p}` : ""}${hash ? `#${hash}` : ""}`);
  };
}

export default function HowToUse({ onHide }: { onHide?: () => void }) {
  const go = useGuideGo();
  const [q, setQ] = useState("");
  // Same matching as the reference: every word must match a card; if no card
  // matches every word, cards matching any word stay.
  const match = useMemo(() => {
    const words = q.toLowerCase().split(/[^a-z0-9]+/).filter(w => w.length > 1 && !STOP.has(w));
    const keyOf = (c: { title: string; keys: string }) => ` ${c.keys} ${c.title.toLowerCase()} `;
    const all = [...GROUPS.flatMap(g => g.cards), { title: "", keys: ALSO_KEYS }];
    const every = all.some(c => words.every(w => keyOf(c).includes(w)));
    return (c: { title: string; keys: string }) => !words.length || (every ? words.every(w => keyOf(c).includes(w)) : words.some(w => keyOf(c).includes(w)));
  }, [q]);
  const anyHit = GROUPS.some(g => g.cards.some(match)) || match({ title: "", keys: ALSO_KEYS });
  return (
    <section className="vmx-card vmx-guide" aria-label="How to use">
      <header className="vmx-card-h">
        <h2 className="vmx-card-t" style={{ display: "flex", alignItems: "center", gap: 6 }}><HelpCircle size={15} aria-hidden="true" />How to use</h2>
        {onHide && <button type="button" className="vmx-linkbtn" onClick={onHide}>Hide</button>}
      </header>
      <div className="gq">
        <div className="gq-ask">
          <h3>What do you want to do?</h3>
          <label className="gq-q"><Search size={15} aria-hidden="true" />
            <input aria-label="What do you want to do?" placeholder="e.g. what was fixed last month?" value={q} onChange={e => setQ(e.target.value)}
              onKeyDown={e => {
                if (e.key === "Escape") setQ("");
                if (e.key === "Enter") { const first = GROUPS.flatMap(g => g.cards).find(match); if (first) go(first.to); }
              }} />
          </label>
          <div className="gq-chips" role="group" aria-label="Common tasks">
            {GUIDE_CHIPS.map(([k, l]) => <button key={k} type="button" aria-pressed={q === k} className={q === k ? "on" : undefined} onClick={() => setQ(q === k ? "" : k)}>{l}</button>)}
          </div>
          {!anyHit && <p className="gq-none">Nothing matches. Try a word like upload, priority, search, track, risk, deck or server.</p>}
        </div>
        {GROUPS.map(g => {
          const cards = g.cards.filter(match);
          if (!cards.length) return null;
          return (
            <section key={g.n} className={`gq-grp g${g.n}`} aria-label={g.title}>
              <div className="gq-gh"><span className="gq-n" aria-hidden="true">{g.n}</span><h3>{g.title}</h3><span className="gq-note">{g.note}</span></div>
              <div className="gq-cards">
                {cards.map(c => (
                  <div key={c.title} className="gq-card">
                    <div className="gq-txt"><b>{c.title}</b><span>{c.text}</span></div>
                    <button type="button" className={c.primary ? "gq-open primary" : "gq-open"} aria-label={`Open ${c.title}`} onClick={() => go(c.to)}>Open</button>
                  </div>
                ))}
              </div>
            </section>
          );
        })}
        <div className="gq-foot" style={{ opacity: q && !match({ title: "", keys: ALSO_KEYS }) ? 0.35 : undefined }}>
          <span className="gq-flbl">Also</span>
          {ALSO.map(([l, to]) => <button key={l} type="button" className="gq-also" onClick={() => go(to)}>{l}</button>)}
        </div>
        <details className="gq-know">
          <summary>Good to know</summary>
          <dl>{KNOW.map(([t, d]) => <div key={t}><dt>{t}</dt><dd>{d}</dd></div>)}</dl>
        </details>
      </div>
    </section>
  );
}
