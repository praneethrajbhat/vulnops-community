"use client";
import { MatrixResponse } from "@/lib/vmTypes";

const ROW: Record<string, { sev: string; rh: string }> = {
  Critical: { sev: "var(--vm-sev-c)", rh: "var(--vm-rh-crit)" },
  High: { sev: "var(--vm-sev-h)", rh: "var(--vm-rh-high)" },
  Medium: { sev: "var(--vm-sev-m)", rh: "var(--vm-rh-med)" },
  Low: { sev: "var(--vm-sev-l)", rh: "var(--vm-rh-low)" },
  Info: { sev: "var(--vm-sev-i)", rh: "var(--vm-rh-info)" },
};

export default function AgeMatrix({ data, label, onCell, selected, unit = "findings" }: {
  data: MatrixResponse; label: string; onCell: (severity: string, bucket: string) => void;
  selected?: { severity: string; bucket: string } | null; unit?: string;
}) {
  const total = Object.values(data.totals).reduce((a, b) => a + (b as number), 0);
  const classes = data.classes.filter(c => c !== "Info" || data.totals.Info);
  return (
    <div>
      <div className="vmx-mx-h"><b>{label}</b><span>{total.toLocaleString()} {unit} open</span></div>
      <div style={{ overflowX: "auto" }}>
        <table className="vmx-mx" aria-label={`${label}: open ${unit} by severity and age`}>
          <thead><tr><th style={{ textAlign: "left", width: 88 }} /><>{data.buckets.map(b => <th key={b}>{b} Days</th>)}</></tr></thead>
          <tbody>
            {classes.map(s => (
              <tr key={s}>
                <td className="rowh" style={{ ["--sev" as string]: ROW[s]?.sev, ["--rh" as string]: ROW[s]?.rh }}>
                  {s}</td>
                {data.buckets.map(b => {
                  const c = data.cells.find(x => x.severity === s && x.bucket === b);
                  const v = c?.value || 0;
                  const sel = selected?.severity === s && selected?.bucket === b;
                  return (
                    <td key={b} className={sel ? "sel" : undefined}>
                      {v ? <button type="button" aria-label={`${s}, ${b} days: ${v}`} onClick={() => onCell(s, b)}>{v.toLocaleString()}</button>
                        : <span className="zero">0</span>}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function MatrixLegend() {
  return (
    <div className="vmx-legend">
      <span>Click a number to see the findings.</span>
    </div>
  );
}
