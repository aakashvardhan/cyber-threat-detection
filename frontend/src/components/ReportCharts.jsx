// SVG charts for the reports. Reports are printed on white paper (and saved as PDF), so the colours are fixed
// rather than theme variables.

export const PAPER = {
  ink: '#1b2430', muted: '#5f6b7a', line: '#d5dbe3', soft: '#eef2f6',
  red: '#d64545', amber: '#e3a23a', blue: '#2f7fc1', green: '#2e9e6b', violet: '#7a6fd0', coral: '#d0683f', grey: '#9aa5b1',
};
const f2 = (v) => (v == null ? '—' : Number(v).toFixed(2));
const short = (s, n = 22) => (s && s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** Half-circle gauge for a 0-1 value. */
export function Gauge({ value, label, color = PAPER.red }) {
  const v = Math.max(0, Math.min(1, Number(value) || 0));
  const a = Math.PI * (1 - v);
  const x = 50 + 40 * Math.cos(a), y = 50 - 40 * Math.sin(a);
  return (
    <svg viewBox="0 0 100 58" width="110" role="img" aria-label={`${label ?? 'Value'} ${f2(v)}`}>
      <path d="M10 50 A40 40 0 0 1 90 50" fill="none" stroke={PAPER.soft} strokeWidth="9" />
      {v > 0 && <path d={`M10 50 A40 40 0 0 1 ${x.toFixed(2)} ${y.toFixed(2)}`} fill="none" stroke={color} strokeWidth="9" />}
      <text x="50" y="50" textAnchor="middle" fontSize="15" fontWeight="600" fill={PAPER.ink}>{v >= 0.995 ? '>0.99' : f2(v)}</text>
    </svg>
  );
}

/** Horizontal bars: rows of { label, value, note? }; max defaults to the largest value. */
export function HBars({ rows, color = PAPER.blue, max, format = (v) => v, labelWidth = 170 }) {
  if (!rows?.length) return null;
  const top = max ?? Math.max(...rows.map((r) => r.value), 1);
  const h = 22;
  return (
    <svg viewBox={`0 0 520 ${rows.length * h + 4}`} width="100%" role="img" aria-label={rows.map((r) => `${r.label} ${format(r.value)}`).join(', ')}>
      {rows.map((r, i) => (
        <g key={`${r.label}-${i}`} transform={`translate(0 ${i * h})`}>
          <text x="0" y="14" fontSize="11.5" fill={PAPER.ink}>{short(r.label, 28)}</text>
          <rect x={labelWidth} y="4" width={520 - labelWidth - 50} height="12" rx="3" fill={PAPER.soft} />
          <rect x={labelWidth} y="4" width={Math.max(2, ((520 - labelWidth - 50) * r.value) / top)} height="12" rx="3" fill={r.color ?? color} />
          <text x="516" y="14" fontSize="11.5" textAnchor="end" fill={PAPER.muted}>{format(r.value)}</text>
        </g>
      ))}
    </svg>
  );
}

/** Source -> services -> hosts, line width by connections. */
export function AttackFlow({ source, ports, targets }) {
  const rows = (ports ?? []).slice(0, 5);
  if (!rows.length) return null;
  const h = Math.max(150, rows.length * 46 + 10);
  const maxA = Math.max(...rows.map((p) => p.attempts), 1);
  const cy = h / 2;
  return (
    <svg viewBox={`0 0 640 ${h}`} width="100%" role="img" aria-label={`${source} to ${targets} hosts`}>
      {rows.map((p, i) => {
        const y = 10 + i * 46 + 18;
        return (
          <g key={`${p.port}-${i}`}>
            <path d={`M150 ${cy} C 225 ${cy} 225 ${y} 300 ${y}`} fill="none" stroke={p.flagged ? PAPER.red : PAPER.grey}
              strokeOpacity="0.8" strokeWidth={1.5 + (6 * p.attempts) / maxA} />
            <rect x="300" y={y - 18} width="140" height="36" rx="6" fill="#fbe9e2" stroke={PAPER.coral} />
            <text x="370" y={y + 4} textAnchor="middle" fontSize="12" fontWeight="600" fill={PAPER.ink}>
              {p.port != null ? `:${p.port}` : 'no port'}{p.service ? ` ${String(p.service).toUpperCase()}` : ''}
            </text>
            <line x1="440" y1={y} x2="480" y2={y} stroke={PAPER.grey} />
            <rect x="480" y={y - 18} width="150" height="36" rx="6" fill={PAPER.soft} stroke={PAPER.line} />
            <text x="555" y={y - 1} textAnchor="middle" fontSize="12" fill={PAPER.ink}>{p.hosts} host{p.hosts === 1 ? '' : 's'}</text>
            <text x="555" y={y + 12} textAnchor="middle" fontSize="10" fill={PAPER.muted}>{p.attempts} connection{p.attempts === 1 ? '' : 's'}</text>
          </g>
        );
      })}
      <rect x="10" y={cy - 26} width="140" height="52" rx="8" fill="#fbe4e4" stroke={PAPER.red} strokeWidth="1.5" />
      <text x="80" y={cy - 3} textAnchor="middle" fontSize="13" fontWeight="600" fill={PAPER.ink} fontFamily="monospace">{source}</text>
      <text x="80" y={cy + 14} textAnchor="middle" fontSize="10.5" fill={PAPER.muted}>source · {targets} targets</text>
    </svg>
  );
}

/** Flagged edges per window. */
export function WindowBars({ rows }) {
  if (!rows?.length) return null;
  const n = rows.length, w = Math.min(28, 480 / n), max = Math.max(...rows.map((r) => r.edges), 1);
  const peak = rows.reduce((a, b) => (b.edges > a.edges ? b : a));
  const hm = (r) => (r.seen_at || r.window_start).slice(11, 19);   // arrival time on the live feed
  return (
    <svg viewBox="0 0 520 130" width="100%" role="img" aria-label={`Flagged edges per batch, peak ${peak.edges} at ${hm(peak)}`}>
      <line x1="20" y1="104" x2="510" y2="104" stroke={PAPER.line} />
      {rows.map((r, i) => {
        const bh = Math.max(2, (r.edges / max) * 90);
        return <rect key={`${r.window_start}-${i}`} x={20 + i * w} y={104 - bh} width={Math.max(1, w - 2)} height={bh} rx="1.5"
          fill={r.max_probability >= 0.8 ? PAPER.red : PAPER.amber} />;
      })}
      <text x="20" y="120" fontSize="10.5" fill={PAPER.muted}>{hm(rows[0])}</text>
      {n > 1 && <text x={20 + (n - 1) * w + w} y="120" fontSize="10.5" textAnchor="end" fill={PAPER.muted}>{hm(rows[n - 1])}</text>}
      <text x="510" y="12" fontSize="10.5" textAnchor="end" fill={PAPER.muted}>peak {peak.edges} at {hm(peak)}</text>
    </svg>
  );
}

const STEP_LABEL = { new: 'Detected', confirmed: 'Confirmed', investigating: 'Investigating', contained: 'Contained', closed: 'Closed', dismissed: 'Dismissed' };

/** Status changes left to right, with who and when (minutes after the first). */
export function StatusTimeline({ steps }) {
  const rows = [{ status: 'new' }, ...(steps ?? []).filter((s) => s.status !== 'new')];
  if (rows.length < 2) return <p className="small" style={{ color: PAPER.muted }}>No status changes yet.</p>;
  const start = rows[1]?.at ? new Date(rows[1].at).getTime() : null;
  const gap = 420 / Math.max(rows.length - 1, 1);
  return (
    <svg viewBox="0 0 520 110" width="100%" role="img" aria-label={rows.map((r) => STEP_LABEL[r.status]).join(', then ')}>
      <line x1="50" y1="45" x2={50 + gap * (rows.length - 1)} y2="45" stroke={PAPER.line} strokeWidth="2" />
      {rows.map((r, i) => {
        const x = 50 + i * gap, up = i % 2 === 0;
        const mins = r.at && start != null ? Math.round((new Date(r.at).getTime() - start) / 60000) : null;
        return (
          <g key={i}>
            <circle cx={x} cy="45" r="7" fill={r.correction ? PAPER.amber : r.status === 'dismissed' ? PAPER.grey : PAPER.green} />
            <text x={x} y={up ? 26 : 70} textAnchor="middle" fontSize="11" fontWeight="600" fill={PAPER.ink}>{STEP_LABEL[r.status] ?? r.status}</text>
            <text x={x} y={up ? 12 : 84} textAnchor="middle" fontSize="10" fill={PAPER.muted}>
              {i === 0 ? 'by the model' : `${r.actor ?? ''}${mins != null ? ` · +${mins} min` : ''}`}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

/** Each model's attack probability on a 0.5-1 axis; blue when it names the live model's technique. */
export function ModelDots({ models, technique, nameOf = (n) => n }) {
  const rows = (models ?? []).filter((m) => m.attack_probability != null);
  if (!rows.length) return null;
  const x = (p) => 190 + Math.max(0, (Number(p) - 0.5) / 0.5) * 300;
  return (
    <svg viewBox={`0 0 520 ${rows.length * 22 + 26}`} width="100%" role="img" aria-label="Attack probability by model">
      <line x1="190" y1="4" x2="190" y2={rows.length * 22 + 6} stroke={PAPER.line} />
      <line x1="340" y1="4" x2="340" y2={rows.length * 22 + 6} stroke={PAPER.line} strokeDasharray="3 3" />
      {rows.map((m, i) => (
        <g key={m.model}>
          <text x="0" y={i * 22 + 16} fontSize="11.5" fill={PAPER.ink}>{short(nameOf(m.model), 30)}</text>
          <line x1="190" y1={i * 22 + 12} x2="490" y2={i * 22 + 12} stroke={PAPER.soft} />
          <circle cx={x(m.attack_probability)} cy={i * 22 + 12} r="6"
            fill={!m.technique_id || m.technique_id === technique ? PAPER.blue : PAPER.amber} />
          <text x="516" y={i * 22 + 16} fontSize="10.5" textAnchor="end" fill={PAPER.muted}>{m.technique_id ?? ''}</text>
        </g>
      ))}
      <text x="190" y={rows.length * 22 + 22} fontSize="10" fill={PAPER.muted}>0.5</text>
      <text x="340" y={rows.length * 22 + 22} fontSize="10" textAnchor="middle" fill={PAPER.muted}>0.75</text>
      <text x="490" y={rows.length * 22 + 22} fontSize="10" textAnchor="end" fill={PAPER.muted}>1.0</text>
    </svg>
  );
}

/** The technique in the middle, with who uses it, what follows, mitigations and reports around it. */
export function KgContext({ ctx, technique }) {
  if (!ctx) return null;
  const boxes = [
    ['user', 'Used by', 20, 10, PAPER.violet], ['next', 'Often next', 340, 10, PAPER.violet],
    ['mitigation', 'Mitigated by', 20, 110, PAPER.green], ['report', 'Described in', 340, 110, PAPER.blue],
  ].filter(([k]) => ctx[k]?.length);
  return (
    <svg viewBox="0 0 520 170" width="100%" role="img" aria-label={`Knowledge graph around ${technique}`}>
      {boxes.map(([k, , bx, by]) => <line key={`l-${k}`} x1="260" y1="85" x2={bx + 80} y2={by + 25} stroke={PAPER.grey} />)}
      <rect x="205" y="68" width="110" height="34" rx="6" fill="#fbe4e4" stroke={PAPER.red} />
      <text x="260" y="90" textAnchor="middle" fontSize="13" fontWeight="600" fill={PAPER.ink}>{technique}</text>
      {boxes.map(([k, title, bx, by, c]) => (
        <g key={k}>
          <rect x={bx} y={by} width="160" height="50" rx="6" fill="#fff" stroke={c} />
          <text x={bx + 8} y={by + 16} fontSize="10" fill={PAPER.muted}>{title}</text>
          <text x={bx + 8} y={by + 32} fontSize="11.5" fill={PAPER.ink}>{short(ctx[k].slice(0, 2).join(', '), 26)}</text>
          {ctx[k].length > 2 && <text x={bx + 8} y={by + 45} fontSize="10" fill={PAPER.muted}>+{ctx[k].length - 2} more</text>}
        </g>
      ))}
    </svg>
  );
}

/** Donut with a legend. parts: [{ label, value, color }] */
export function Donut({ parts, center }) {
  const total = parts.reduce((s, p) => s + p.value, 0) || 1;
  const r = 46, c = 2 * Math.PI * r;
  let acc = 0;
  return (
    <svg viewBox="0 0 320 130" width="100%" role="img" aria-label={parts.map((p) => `${p.label} ${p.value}`).join(', ')}>
      <g transform="translate(65 65) rotate(-90)">
        <circle r={r} fill="none" stroke={PAPER.soft} strokeWidth="22" />
        {parts.filter((p) => p.value > 0).map((p) => {
          const len = (p.value / total) * c;
          const el = <circle key={p.label} r={r} fill="none" stroke={p.color} strokeWidth="22" strokeDasharray={`${len} ${c - len}`} strokeDashoffset={-acc} />;
          acc += len;
          return el;
        })}
      </g>
      <text x="65" y="70" textAnchor="middle" fontSize="18" fontWeight="600" fill={PAPER.ink}>{center}</text>
      {parts.map((p, i) => (
        <g key={p.label} transform={`translate(150 ${14 + i * 20})`}>
          <rect width="10" height="10" rx="2" fill={p.color} />
          <text x="16" y="9.5" fontSize="11.5" fill={PAPER.ink}>{p.label} <tspan fill={PAPER.muted}>{p.value}</tspan></text>
        </g>
      ))}
    </svg>
  );
}

/** Incidents per day (all and high-confidence). */
export function DailyLine({ days }) {
  if (!days?.length) return null;
  const max = Math.max(...days.map((d) => d.incidents), 1);
  const n = days.length;
  const x = (i) => 30 + (n === 1 ? 230 : (i * 470) / (n - 1));
  const y = (v) => 110 - (v / max) * 95;
  const line = (k) => days.map((d, i) => `${x(i).toFixed(1)},${y(d[k]).toFixed(1)}`).join(' ');
  return (
    <svg viewBox="0 0 520 135" width="100%" role="img" aria-label={`Incidents per day, ${n} days`}>
      <line x1="30" y1="110" x2="505" y2="110" stroke={PAPER.line} />
      <text x="24" y="18" fontSize="10" textAnchor="end" fill={PAPER.muted}>{max}</text>
      <polyline points={line('incidents')} fill="none" stroke={PAPER.blue} strokeWidth="2" />
      <polyline points={line('high')} fill="none" stroke={PAPER.red} strokeWidth="2" />
      {n <= 40 && days.map((d, i) => <circle key={d.day} cx={x(i)} cy={y(d.incidents)} r="2.5" fill={PAPER.blue} />)}
      <text x="30" y="126" fontSize="10.5" fill={PAPER.muted}>{days[0].day}</text>
      <text x="505" y="126" fontSize="10.5" textAnchor="end" fill={PAPER.muted}>{days[n - 1].day}</text>
    </svg>
  );
}
