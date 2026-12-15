"use client";
// Legacy routes: when the Vulnerability Manager is enabled they redirect to its
// page; otherwise (an organisation without it) the original page still renders.
import { ReactNode, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { vmAvailable } from "@/lib/vmAvailable";

export default function VmRedirect({ to, children }: { to: string; children: ReactNode }) {
  const router = useRouter();
  const [state, setState] = useState<"checking" | "legacy">("checking");
  useEffect(() => {
    let live = true;
    vmAvailable().then(ok => {
      if (!live) return;
      if (ok) router.replace(to);
      else setState("legacy");
    });
    return () => { live = false; };
  }, [router, to]);
  if (state === "checking") return <div role="status" style={{ padding: 24, fontSize: 13, color: "var(--fg-3)" }}>Loading...</div>;
  return <>{children}</>;
}
