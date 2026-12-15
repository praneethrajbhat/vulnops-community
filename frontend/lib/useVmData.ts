"use client";
import { errMsg } from "@/lib/vmTypes";
import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { VM_CHANGED, getRulesRaw, subscribeRules, vmFetch } from "./vmApi";

/**
 * Loads one API path for the page that is on screen (pages are separate routes,
 * so hidden pages never mount or fetch). Out-of-order answers are discarded,
 * so a quick filter change cannot show an older result; after any successful
 * change made in the Vulnerability Manager (upload, risk, tracker, exclusion...)
 * the data is reloaded so the visible page never shows stale figures. A request
 * that is superseded, or whose page is closed, is cancelled.
 */
export function useVmData<T = unknown>(path: string | null) {
  const [result, setResult] = useState<{ key: string; data: T | null }>({ key: "", data: null });
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const seq = useRef(0);
  const ctrl = useRef<AbortController | null>(null);
  // Responses differ by the global Rules mode (sent as a header), so the mode is
  // part of the request identity: a change reloads once and an older answer
  // from the other mode is discarded.
  const rulesRaw = useSyncExternalStore(subscribeRules, getRulesRaw, () => false);
  const key = JSON.stringify([path, rulesRaw]);
  const setData = useCallback((data: T | null) => setResult({ key, data }), [key]);
  const load = useCallback(async () => {
    if (!path) return;
    const n = ++seq.current;
    ctrl.current?.abort();
    const c = new AbortController();
    ctrl.current = c;
    setLoading(true);
    setError(null);
    try {
      const d = await vmFetch<T>(path, { signal: c.signal, headers: rulesRaw ? { "X-VM-Rules": "raw" } : {} });
      if (n === seq.current) setData(d);
    } catch (e) {
      if (n === seq.current && !c.signal.aborted) setError(errMsg(e));
    } finally {
      if (n === seq.current) setLoading(false);
    }
  }, [path, rulesRaw, setData]);
  useEffect(() => {
    // deferred so the effect body itself does not set state synchronously
    const t = setTimeout(load, 0);
    return () => { clearTimeout(t); ++seq.current; ctrl.current?.abort(); };
  }, [load]);
  useEffect(() => {
    let t: ReturnType<typeof setTimeout> | undefined;
    const onChange = () => { clearTimeout(t); t = setTimeout(load, 150); };
    window.addEventListener(VM_CHANGED, onChange);
    return () => { clearTimeout(t); window.removeEventListener(VM_CHANGED, onChange); };
  }, [load]);
  return { data: result.key === key ? result.data : null, error, loading, reload: load, setData };
}
