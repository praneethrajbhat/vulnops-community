"use client";
// Alias: /dashboard/vm/risk-register opens the risk register (/dashboard/vm/risks), keeping the filters.
import { useEffect } from "react";
import { useRouter } from "next/navigation";

export default function RiskRegisterAlias() {
  const router = useRouter();
  useEffect(() => { router.replace(`/dashboard/vm/risks${window.location.search}${window.location.hash}`); }, [router]);
  return null;
}
