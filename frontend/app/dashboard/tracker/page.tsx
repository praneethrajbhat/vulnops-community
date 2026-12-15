"use client";
// Old bookmark: the tracker now lives in the Vulnerability Manager.
import VmRedirect from "@/components/legacy/VmRedirect";
import ScriptTracker from "@/components/legacy/ScriptTracker";

export default function TrackerPage() {
  return <VmRedirect to="/dashboard/vm/tracker?view=all"><ScriptTracker /></VmRedirect>;
}
