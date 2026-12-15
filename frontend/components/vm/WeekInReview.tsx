"use client";

import Link from "next/link";
import { useState } from "react";
import { qs, searchHref } from "@/lib/vmApi";
import { useVmData } from "@/lib/useVmData";
import type { TrendResponse, WeekDetail } from "@/lib/vmTypes";
import { Card, DownloadButton, ErrorBox, btn, fmtDate } from "./ui";

export default function WeekInReview({ params, download }: {
  params: Record<string, string>;
  download: (path: string, extra?: Record<string, string>) => Promise<string>;
}) {
  const trend = useVmData<TrendResponse>(params.estates ? `/trend${qs(params)}` : null);
  const week = trend.data?.weeks.at(-1);
  const detail = useVmData<WeekDetail>(week ? `/trend/week${qs({ ...params, week: week.week, details: true })}` : null);
  const [expanded, setExpanded] = useState(false);
  const fixes = detail.data?.findings || [];
  return <Card title="Week in review" actions={<>
    <DownloadButton label="Week in review PowerPoint" run={() => download("deck", { kind: "weekly" })} />
    <DownloadButton label="Download week in review (Excel)" run={() => download("week-in-review.xlsx")} />
  </>}>
    <ErrorBox error={trend.error || detail.error} />
    {week ? <p>{fmtDate(week.week)} · {week.fixed ?? 0} fixed · {week.new ?? 0} new</p> :
      trend.data && <p>No weekly findings in the selected period.</p>}
    {fixes.length > 0 && <ul>{(expanded ? fixes : fixes.slice(0, 5)).map((fix, index) => <li key={index}>
      <Link href={searchHref([{ field: "plugin_id", op: "eq", value: fix.plugin_id }], { status: "all" })}>
        {fix.plugin_name || fix.plugin_id}
      </Link> · {fix.host} · {fix.estate_code}
    </li>)}</ul>}
    {fixes.length > 5 && <button style={btn()} type="button" onClick={() => setExpanded(!expanded)}>
      {expanded ? "Show fewer fixes" : `Show ${fixes.length - 5} more fixes`}
    </button>}
    {detail.data && detail.data.fixes > fixes.length && <p>Showing the first {fixes.length} fixes.</p>}
    {params.estates && <Link href={`/dashboard/vm/tracker${qs({ estates: params.estates })}`}>Open estate tracker</Link>}
  </Card>;
}
