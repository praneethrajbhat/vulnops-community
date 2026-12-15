"use client";
// The Vulnerability Manager is the authenticated home page (spec: NEXT_UI_UX 2).
import VmRedirect from "@/components/legacy/VmRedirect";
import LegacyOverview from "@/components/legacy/LegacyOverview";

export default function DashboardPage() {
  return <VmRedirect to="/dashboard/vm"><LegacyOverview /></VmRedirect>;
}
