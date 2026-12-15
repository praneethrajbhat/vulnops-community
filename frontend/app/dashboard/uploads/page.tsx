"use client";
// Old bookmark: uploads now live in the Vulnerability Manager.
import VmRedirect from "@/components/legacy/VmRedirect";
import ImportedUploads from "@/components/legacy/ImportedUploads";

export default function UploadsPage() {
  return <VmRedirect to="/dashboard/vm/uploads?mode=definitions"><ImportedUploads /></VmRedirect>;
}
