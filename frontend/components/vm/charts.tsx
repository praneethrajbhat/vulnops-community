"use client";

export function TrendChart({ points, series, height = 180, onBarSelect }: { points: { label: string; [k: string]: unknown }[]; series: { key: string; label: string; color: string; type?: "line" | "bar" }[]; height?: number; onBarSelect?: (index: number, series: string) => void }) {
  if (!points.length) return <div style={{ fontSize: 13, color: "var(--color-text-quaternary)" }}>No data for this period.</div>;
  const W = Math.max(320, points.length * 60), H = height, pad = 28;
  const max = Math.max(1, ...points.flatMap(p => series.map(s => Number(p[s.key]) || 0)));
  const x = (i: number) => pad + (points.length === 1 ? (W - 2 * pad) / 2 : (i * (W - 2 * pad)) / (points.length - 1));
  const y = (v: number) => H - pad - (v / max) * (H - 2 * pad);
  const bars = series.filter(s => s.type === "bar");
  const bw = Math.max(6, Math.min(24, (W - 2 * pad) / points.length / (bars.length || 1) - 4));
  return (
    <div style={{ overflowX: "auto" }}>
      <svg width={W} height={H} role={onBarSelect ? "group" : "img"} aria-label="Trend chart">
        <line x1={pad} y1={H - pad} x2={W - pad} y2={H - pad} stroke="var(--color-border-primary)" />
        {bars.map((s, bi) => points.map((p, i) => {
          const v = Number(p[s.key]) || 0;
          const select = onBarSelect && v > 0 ? () => onBarSelect(i, s.key) : undefined;
          return <rect key={`${s.key}${i}`} x={x(i) - (bars.length * bw) / 2 + bi * bw} y={y(v)} width={bw - 2}
            height={H - pad - y(v)} fill={s.color} role={select ? "button" : undefined} tabIndex={select ? 0 : undefined}
            aria-label={select ? `${p.label} · ${s.label}: ${v}` : undefined} onClick={select}
            style={select ? { cursor: "pointer" } : undefined}
            onKeyDown={select ? e => { if (["Enter", " "].includes(e.key)) { e.preventDefault(); select(); } } : undefined}>
            <title>{`${s.label}: ${v}`}</title></rect>;
        }))}
        {series.filter(s => s.type !== "bar").map(s => (
          <g key={s.key}>
            <polyline fill="none" stroke={s.color} strokeWidth={2} points={points.map((p, i) => `${x(i)},${y(Number(p[s.key]) || 0)}`).join(" ")} />
            {points.map((p, i) => <circle key={i} cx={x(i)} cy={y(Number(p[s.key]) || 0)} r={3} fill={s.color}><title>{`${s.label}: ${p[s.key] ?? 0}`}</title></circle>)}
          </g>
        ))}
        {points.map((p, i) => <text key={i} x={x(i)} y={H - 8} fontSize={10} textAnchor="middle" fill="var(--color-text-quaternary)">{p.label}</text>)}
        <text x={4} y={pad} fontSize={10} fill="var(--color-text-quaternary)">{max}</text>
      </svg>
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", fontSize: 12 }}>
        {series.map(s => <span key={s.key} style={{ display: "inline-flex", alignItems: "center", gap: 6 }}><span style={{ width: 10, height: 10, borderRadius: 2, background: s.color, display: "inline-block" }} />{s.label}</span>)}
      </div>
    </div>
  );
}

export function Ring({ pct, size = 64, color = "var(--success)" }: { pct: number | null; size?: number; color?: string }) {
  const r = size / 2 - 6, c = 2 * Math.PI * r, v = Math.max(0, Math.min(100, pct ?? 0));
  return (
    <svg width={size} height={size} role="img" aria-label={`${pct ?? "-"}% healthy`}>
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--color-border-secondary)" strokeWidth={6} />
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={6} strokeDasharray={`${(v / 100) * c} ${c}`} transform={`rotate(-90 ${size / 2} ${size / 2})`} />
      <text x="50%" y="54%" textAnchor="middle" fontSize={13} fontWeight={700} fill="var(--color-text-primary)">{pct == null ? "-" : `${Math.round(pct)}%`}</text>
    </svg>
  );
}

export function StackedBar({ parts }: { parts: { label: string; value: number; color: string }[] }) {
  const total = parts.reduce((a, p) => a + p.value, 0) || 1;
  return (
    <div style={{ display: "flex", height: 10, borderRadius: 999, overflow: "hidden", background: "var(--color-border-tertiary)" }}>
      {parts.map(p => p.value > 0 && <div key={p.label} title={`${p.label}: ${p.value}`} style={{ width: `${(100 * p.value) / total}%`, background: p.color }} />)}
    </div>
  );
}
