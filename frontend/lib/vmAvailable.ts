import { needsVmOrganisation } from "./vmApi";

// Whether the Vulnerability Manager is enabled for the signed-in user's
// organisation. One request per session token, shared by the top navigation,
// the /dashboard landing redirect and the legacy-route redirects.
let cache: { token: string; result: Promise<boolean> } | null = null;

export function vmAvailable(): Promise<boolean> {
  const token = typeof window === "undefined" ? null : localStorage.getItem("vulnops_token");
  if (!token) return Promise.resolve(false);
  if (cache && cache.token === token) return cache.result;
  const init = { cache: "no-store" as const, headers: { Authorization: `Bearer ${token}` } };
  const result = (async () => {
    if (needsVmOrganisation()) {
      const response = await fetch("/api/vm/organisations", init);
      if (!response.ok) return false;
      if ((await response.json()).selection_required) return true;
    }
    return (await fetch("/api/vm/me", init)).ok;
  })().catch(() => false);
  cache = { token, result };
  // A failed check (for example during MFA enrolment) is retried next time.
  result.then(ok => { if (!ok && cache?.token === token) cache = null; });
  return result;
}

/** A same-site path that is safe to send the user to after signing in. */
export function safeNext(next: string | null | undefined): string | null {
  if (!next) return null;
  if (!next.startsWith("/dashboard") || next.startsWith("//") || next.includes("\\")) return null;
  return next;
}

export const HOME = "/dashboard/vm";
