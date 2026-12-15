"use client";

import { useState } from "react";
import { useVm } from "./VmContext";
import { Card, ErrorBox, btn, input } from "./ui";
import { vmPut } from "@/lib/vmApi";
import { errMsg } from "@/lib/vmTypes";

export default function BrandingSettings() {
  const { me } = useVm();
  const labels = { workspace_label: me.branding.workspace, report_label: me.branding.reports,
    remediation_label: me.settings.remediation_label };
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  return <Card title="Organisation labels">
    <ErrorBox error={error} />
    <form onSubmit={async event => {
      event.preventDefault();
      try {
        await vmPut("/settings", Object.fromEntries(new FormData(event.currentTarget)));
        setStatus("Labels saved.");
        setError("");
      } catch (err) { setError(errMsg(err)); }
    }}>
      {([["workspace_label", "Workspace name"], ["report_label", "Report heading"],
        ["remediation_label", "Remediation team name"]] as const).map(([key, label]) =>
        <label key={key}>{label} <input style={input} name={key} defaultValue={labels[key]} required maxLength={120} /></label>)}
      <button type="submit" style={btn("primary")}>Save labels</button>
      <span role="status">{status}</span>
    </form>
  </Card>;
}
