import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api/client.js';
import { bytes, dateTime, num, plural, prob } from '../utils/format.js';
import { ErrorNote } from './badges.jsx';

// The 5-minute window around an incident's source (GET /incidents/{id}/graph), in two views:
//   Summary: what happened, as a left-to-right flow (attacker -> targets -> where targets went next)
//   Network: who talked to whom, the graph GraphSAGE works on (two-hop part or the whole window)

const PORT_NAMES = { 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 135: 'RPC',
  139: 'NetBIOS', 143: 'IMAP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP',
  5432: 'Postgres', 5900: 'VNC', 8080: 'HTTP proxy' };
const MAX_GRID = 40;
const MAX_RING = 48;
const MAX_GROUPS = 12;

/* Hosts elsewhere in the window, split into groups of linked hosts: each group's busiest host is the
   hub, the rest are drawn around it. Busiest groups first. */
function otherGroups(ips, edges) {
  const set = new Set(ips), nb = Object.fromEntries(ips.map((ip) => [ip, new Set()]));
  for (const e of edges) {
    if (set.has(e.source_ip) && set.has(e.destination_ip)) { nb[e.source_ip].add(e.destination_ip); nb[e.destination_ip].add(e.source_ip); }
  }
  const seen = new Set(), groups = [];
  for (const ip of ips) {
    if (seen.has(ip)) continue;
    const members = [], stack = [ip];
    while (stack.length) { const x = stack.pop(); if (seen.has(x)) continue; seen.add(x); members.push(x); stack.push(...nb[x]); }
    const hub = members.reduce((a, b) => (nb[b].size > nb[a].size ? b : a));
    groups.push({ hub, leaves: members.filter((x) => x !== hub).sort((a, b) => ipKey(a).localeCompare(ipKey(b))) });
  }
  return groups.sort((a, b) => b.leaves.length - a.leaves.length);
}
const COLORS = { relied: '#4CB3E6', attack: '#FF4040', normal: '#5F7A96', answered: '#F5B14C', refused: '#8FA3B8', muted: '#9AA9BC', text: '#E6EDF3', bg: '#0E1621', panel: '#1B2838', border: '#2A3B50' };
const MONO = 'ui-monospace, Menlo, Consolas, monospace';
// Zeek connection outcomes (backend app/graph.py). "answered": the target replied (port open), then the connection was reset.
const OUTCOME_TEXT = { no_reply: 'never answered', refused: 'refused', answered: 'answered, then reset', completed: 'completed', unknown: 'unknown' };
const outcomeText = (o) => OUTCOME_TEXT[o] || String(o || 'unknown').replace('_', ' ');

const lastOctets = (ip, n = 1) => '.' + ip.split('.').slice(-n).join('.');
const ipKey = (ip) => ip.split('.').map((p) => p.padStart(3, '0')).join('.');
const portLabel = (p) => (p == null ? 'unknown port' : PORT_NAMES[p] ? `${p} (${PORT_NAMES[p]})` : String(p));
const commonPrefix = (ips) => {
  if (!ips.length) return '';
  const parts = ips.map((ip) => ip.split('.'));
  let k = 0;
  while (k < 3 && parts.every((p) => p[k] === parts[0][k])) k += 1;
  return k ? parts[0].slice(0, k).join('.') + '.x'.repeat(4 - k) : '';
};

function summarize(g) {
  const src = g.source_ip;
  const out = g.edges.filter((e) => e.source_ip === src).sort((a, b) => ipKey(a.destination_ip).localeCompare(ipKey(b.destination_ip)));
  const targets = new Set(out.map((e) => e.destination_ip));
  const count = (k) => out.filter((e) => e.outcome === k).length;
  const ports = {};
  for (const e of out) ports[e.port] = (ports[e.port] || 0) + e.connection_count;
  const topPorts = Object.entries(ports).sort((a, b) => b[1] - a[1]).map(([p]) => (p === 'null' ? null : Number(p)));
  const onward = g.edges.filter((e) => targets.has(e.source_ip) && e.destination_ip !== src);
  const inbound = g.edges.filter((e) => targets.has(e.destination_ip) && e.source_ip !== src && !targets.has(e.source_ip));
  const elsewhere = {};
  for (const e of g.edges.filter((x) => !x.in_two_hop && x.flagged)) {
    const s = (elsewhere[e.source_ip] ||= { hosts: new Set(), ports: new Set() });
    s.hosts.add(e.destination_ip);
    s.ports.add(e.port);
  }
  const twoHop = g.edges.filter((e) => e.in_two_hop);
  return {
    out, targets: [...targets], topPorts,
    noReply: count('no_reply'), refused: count('refused'), answered: count('answered'), completed: count('completed'),
    attempts: out.reduce((s, e) => s + e.connection_count, 0),
    sent: out.reduce((s, e) => s + e.orig_bytes, 0),
    flagged: twoHop.filter((e) => e.flagged).length, twoHop: twoHop.length,
    onward, inbound, elsewhere: Object.entries(elsewhere),
    prefix: commonPrefix([...targets]),
  };
}

function story(g, s) {
  const ports = s.topPorts.slice(0, 2).map(portLabel).join(' and ');
  const parts = [`${g.source_ip} contacted ${plural(s.targets.length, 'host')}${s.prefix ? ` in ${s.prefix}` : ''} on port ${ports} within 5 minutes.`];
  const res = [];
  if (s.noReply) res.push(`${num(s.noReply)} never answered`);
  if (s.refused) res.push(`${num(s.refused)} refused`);
  if (s.answered) res.push(`${num(s.answered)} answered and the connection was then reset`);
  if (s.completed) res.push(`${num(s.completed)} completed a connection`);
  if (res.length) parts.push(res.join(', ').replace(/, ([^,]*)$/, ' and $1') + '.');
  if (s.targets.length >= 10 && s.completed === 0) {
    parts.push(s.answered
      ? `A half-open scan pattern: many hosts probed and no data exchanged; the ${s.answered === 1 ? 'host that answered has' : `${num(s.answered)} hosts that answered have`} the port open.`
      : 'A scan pattern: many hosts tried, none answered.');
  }
  if (s.onward.length) {
    const e = s.onward[0];
    parts.push(`${s.onward.length === 1 ? 'One target' : `${s.onward.length} links from targets`}${s.onward.length === 1 ? `, ${e.source_ip},` : ''} then reached ${s.onward.length === 1 ? `${e.destination_ip} on port ${portLabel(e.port)}` : 'further hosts'}.`);
  }
  return parts.join(' ');
}

export default function WindowGraph({ inc, explained = null }) {
  const [view, setView] = useState('summary');
  const [scope, setScope] = useState('two_hop');
  const [windowStart, setWindowStart] = useState(null);
  const [g, setG] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    let live = true;
    api.incidentGraph(inc.incident_id, windowStart)
      .then((data) => { if (live) { setG(data); setError(null); } })
      .catch((e) => { if (live) setError(e.message); });
    return () => { live = false; };
  }, [inc.incident_id, inc.edge_count, windowStart]);

  const s = useMemo(() => (g ? summarize(g) : null), [g]);
  if (error) return <section className="panel"><div className="panel-body"><ErrorNote message={`Graph unavailable: ${error}`} /></div></section>;
  if (!g || !s) return <section className="panel"><p className="panel-body muted">Loading the window graph…</p></section>;

  return (
    <section className="panel" aria-label="Window graph">
      <div className="panel-head graph-head">
        <div style={{ minWidth: 0 }}>
          <h2>{view === 'summary' ? 'What happened in this 5-minute window' : 'Who talked to whom in this 5-minute window'}</h2>
          <p className="graph-story muted">{story(g, s)}</p>
        </div>
        <div className="graph-controls">
          <div className="seg" role="tablist" aria-label="Graph view">
            <button role="tab" aria-selected={view === 'summary'} onClick={() => setView('summary')}>Summary</button>
            <button role="tab" aria-selected={view === 'network'} onClick={() => setView('network')}>Network</button>
          </div>
          {g.windows.length > 1 && (
            <select className="ctl" value={g.window_start} onChange={(e) => setWindowStart(e.target.value)} aria-label="Window">
              {g.windows.map((w, i) => <option key={w} value={w}>{dateTime(g.seen_at?.[w] || w)} ({i + 1} of {g.windows.length})</option>)}
            </select>
          )}
          {g.windows.length === 1 && <span className="small muted">{dateTime(g.seen_at?.[g.window_start] || g.window_start)}</span>}
        </div>
      </div>
      <div className="graph-stats">
        <div><span>Hosts contacted</span><strong>{num(s.targets.length)}</strong></div>
        <div><span>Connection attempts</span><strong>{num(s.attempts)}</strong></div>
        <div><span>Targets that answered</span><strong>{num(s.answered + s.completed)} of {num(s.out.length)} links</strong></div>
        <div><span>Data sent</span><strong>{bytes(s.sent)}</strong></div>
        <div><span>Flagged by the model</span><strong style={{ color: s.flagged ? COLORS.attack : undefined }}>{num(s.flagged)} of {plural(s.twoHop, 'link')}</strong></div>
      </div>
      {view === 'summary' ? <SummaryFlow g={g} s={s} /> : <NetworkView g={g} scope={scope} setScope={setScope} explained={explained?.edge?.window_start === g.window_start ? explained : null} />}
      {g.truncated && <p className="small muted" style={{ padding: '0 20px 14px' }}>The window has {num(g.window_edge_count)} edges; showing the ones around this source and the most suspicious of the rest.</p>}
    </section>
  );
}

/* ---------------- Summary: attacker -> targets -> onward ---------------- */
function SummaryFlow({ g, s }) {
  const shown = s.out.slice(0, MAX_GRID);
  const cols = shown.length > 20 ? 8 : 5;
  const rows = Math.ceil(shown.length / cols);
  const cell = { w: 54, h: 34, gx: 8, gy: 10 };
  const gridX = 430, gridY = 70;
  const gridW = Math.max(cols * (cell.w + cell.gx) - cell.gx + 40, 440);
  const gridH = rows * (cell.h + cell.gy) + 90;
  const H = Math.max(300, gridY + gridH + 70);
  const midY = gridY + gridH / 2;
  const onwardSrc = new Set(s.onward.map((e) => e.source_ip));
  const firstOnward = s.onward[0];
  const idx = firstOnward ? shown.findIndex((e) => e.destination_ip === firstOnward.source_ip) : -1;
  const boxX = gridX + gridW + 90;
  const W = Math.max(1000, boxX + (firstOnward ? 220 : 0));
  return (
    <div className="graph-canvas">
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label={story(g, s)}>
        <defs><marker id="arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0L10,5L0,10z" fill={COLORS.attack} /></marker></defs>
        <rect x={30} y={midY - 48} width={200} height={96} rx={10} fill="rgba(255,64,64,.08)" stroke={COLORS.attack} strokeWidth={1.5} />
        <text x={130} y={midY - 16} textAnchor="middle" fill={COLORS.muted} fontSize={12}>SOURCE</text>
        <text x={130} y={midY + 10} textAnchor="middle" fill={COLORS.text} fontSize={17} fontFamily={MONO}>{g.source_ip}</text>
        <text x={130} y={midY + 32} textAnchor="middle" fill={COLORS.muted} fontSize={12}>{g.nodes.find((n) => n.ip === g.source_ip)?.internal ? 'internal host' : 'external host'}</text>
        <line x1={236} y1={midY} x2={gridX - 12} y2={midY} stroke={COLORS.attack} strokeWidth={4} markerEnd="url(#arrow-red)" />
        <text x={(236 + gridX) / 2} y={midY - 16} textAnchor="middle" fill={COLORS.text} fontSize={14} fontWeight={600}>{plural(s.attempts, 'attempt')} · port {s.topPorts[0] ?? '?'}</text>
        <text x={(236 + gridX) / 2} y={midY + 26} textAnchor="middle" fill={COLORS.muted} fontSize={12}>{bytes(s.sent)} sent</text>
        <rect x={gridX} y={gridY} width={gridW} height={gridH} rx={10} fill={COLORS.panel} stroke={COLORS.border} />
        <text x={gridX + 20} y={gridY + 28} fill={COLORS.text} fontSize={14} fontWeight={600}>{plural(s.targets.length, 'target')}{s.prefix ? ` in ${s.prefix}` : ''}</text>
        {shown.map((e, i) => {
          const x = gridX + 20 + (i % cols) * (cell.w + cell.gx), y = gridY + 44 + Math.floor(i / cols) * (cell.h + cell.gy);
          const refused = e.outcome === 'refused', answered = e.outcome === 'answered', done = e.outcome === 'completed', hi = onwardSrc.has(e.destination_ip);
          return (
            <g key={e.destination_ip}>
              <title>{`${e.destination_ip} · ${outcomeText(e.outcome)} (${e.connection_state || '?'}) · ${e.connection_count} attempts · port ${e.port ?? '?'} · p ${prob(e.attack_probability)}`}</title>
              <rect x={x} y={y} width={cell.w} height={cell.h} rx={6} fill={answered ? 'rgba(245,177,76,.16)' : refused ? 'rgba(143,163,184,.16)' : done ? 'rgba(255,64,64,.16)' : 'none'}
                stroke={hi ? COLORS.text : answered ? COLORS.answered : refused ? COLORS.refused : done ? COLORS.attack : COLORS.normal} strokeWidth={hi ? 2 : 1.2} strokeDasharray={answered || refused || done || hi ? '' : '4 3'} />
              <text x={x + cell.w / 2} y={y + 22} textAnchor="middle" fill={answered ? COLORS.answered : refused ? COLORS.refused : done ? COLORS.attack : COLORS.muted} fontSize={12} fontFamily={MONO}>{lastOctets(e.destination_ip, s.prefix.split('.x').length - 1 || 1)}</text>
            </g>
          );
        })}
        {s.out.length > MAX_GRID && <text x={gridX + gridW - 20} y={gridY + 28} textAnchor="end" fill={COLORS.muted} fontSize={12}>+{num(s.out.length - MAX_GRID)} more</text>}
        <g transform={`translate(${gridX + 20}, ${gridY + gridH - 26})`} fontSize={12} fill={COLORS.muted}>
          {[
            [s.noReply, 'never answered', { fill: 'none', stroke: COLORS.normal, strokeDasharray: '3 2' }],
            [s.refused, 'refused', { fill: 'rgba(143,163,184,.16)', stroke: COLORS.refused }],
            [s.answered, 'answered, then reset (port open)', { fill: 'rgba(245,177,76,.16)', stroke: COLORS.answered }],
            [s.completed, 'completed', { fill: 'rgba(255,64,64,.16)', stroke: COLORS.attack }],
          ].filter(([n]) => n > 0).map(([n, text, style], i, shownKeys) => (
            <g key={text} transform={`translate(${shownKeys.slice(0, i).reduce((x, k) => x + 60 + k[1].length * 7, 0)}, 0)`}>
              <rect width={14} height={12} rx={3} {...style} /><text x={20} y={10}>{num(n)} {text}</text>
            </g>
          ))}
        </g>
        {firstOnward && idx >= 0 && (() => {
          const cx = gridX + 20 + (idx % cols) * (cell.w + cell.gx), cy = gridY + 44 + Math.floor(idx / cols) * (cell.h + cell.gy);
          const gapX = cx + cell.w + cell.gx / 2, y = cy + cell.h / 2, outY = gridY + gridH + 30;
          return (
            <g>
              <path d={`M${cx + cell.w} ${y} H ${gapX} V ${outY} H ${boxX - 8}`} fill="none" stroke={COLORS.attack} strokeWidth={2.5} markerEnd="url(#arrow-red)" />
              <rect x={boxX} y={outY - 36} width={200} height={72} rx={10} fill={COLORS.panel} stroke={COLORS.normal} />
              <text x={boxX + 100} y={outY - 6} textAnchor="middle" fill={COLORS.text} fontSize={15} fontFamily={MONO}>{firstOnward.destination_ip}</text>
              <text x={boxX + 100} y={outY + 18} textAnchor="middle" fill={COLORS.muted} fontSize={12}>{plural(firstOnward.connection_count, 'attempt')} · port {portLabel(firstOnward.port)}</text>
              <text x={boxX - 14} y={outY - 10} textAnchor="end" fill={COLORS.answered} fontSize={12}>{lastOctets(firstOnward.source_ip)} reached further</text>
              {s.onward.length > 1 && <text x={boxX + 100} y={outY + 54} textAnchor="middle" fill={COLORS.muted} fontSize={12}>+{s.onward.length - 1} more onward links</text>}
            </g>
          );
        })()}
      </svg>
      {(s.elsewhere.length > 0 || s.inbound.length > 0) && (
        <p className="small muted" style={{ padding: '0 20px 14px', margin: 0 }}>
          {s.inbound.length > 0 && `${plural(s.inbound.length, 'other link')} also reached these targets. `}
          {s.elsewhere.length > 0 && `Elsewhere in the same window: ${s.elsewhere.slice(0, 2).map(([ip, v]) => `${ip} probed ${plural(v.hosts.size, 'host')} on port ${[...v.ports].slice(0, 3).join('/')}`).join('; ')}${s.elsewhere.length > 2 ? `, and ${s.elsewhere.length - 2} more` : ''}. Not connected to this source.`}
        </p>
      )}
    </div>
  );
}

/* ---------------- Network: radial graph ---------------- */
function NetworkView({ g, scope, setScope, explained }) {
  // links GNNExplainer says the model relied on, for the incident's top edge in this window
  const relied = useMemo(() => Object.fromEntries((explained?.neighbor_edges || []).map((n) => [`${n.source_ip}>${n.destination_ip}`, n.share])), [explained]);
  const [hover, setHover] = useState(null);
  const box = useRef(null);
  const at = (ev) => { const r = box.current.getBoundingClientRect(); return { x: ev.clientX - r.left, y: ev.clientY - r.top, w: r.width }; };
  const edges = scope === 'two_hop' ? g.edges.filter((e) => e.in_two_hop) : g.edges;
  const ips = new Set(edges.flatMap((e) => [e.source_ip, e.destination_ip]));
  const nodes = g.nodes.filter((n) => ips.has(n.ip));
  const H = 640, cx = 450, cy = 330;
  let W = 900;
  const pos = {}, centre = {}, labelAt = {};   // centre: the point a node's label points away from
  pos[g.source_ip] = [cx, cy];
  const ring = (list, r, offset = 0) => list.forEach((ip, i) => {
    const a = -Math.PI / 2 + offset + (2 * Math.PI * i) / Math.max(list.length, 1);
    pos[ip] = [cx + r * Math.cos(a), cy + r * Math.sin(a)];
  });
  const byRole = (r) => nodes.filter((n) => n.role === r).map((n) => n.ip).sort((a, b) => ipKey(a).localeCompare(ipKey(b)));
  const targets = byRole('target'), second = byRole('second_hop'), other = byRole('other');
  ring(targets.slice(0, MAX_RING), 190);
  // second-hop hosts next to the target they connect to
  second.forEach((ip, i) => {
    const e = edges.find((x) => (x.source_ip === ip && pos[x.destination_ip]) || (x.destination_ip === ip && pos[x.source_ip]));
    const [nx, ny] = e ? pos[e.source_ip === ip ? e.destination_ip : e.source_ip] : [cx, cy - 1];
    const a = Math.atan2(ny - cy, nx - cx) + (i % 2 ? 0.12 : -0.12);
    pos[ip] = [cx + 262 * Math.cos(a), cy + 262 * Math.sin(a)];
  });
  // hosts not connected to this source: draw each group of linked hosts as its own small cluster in a
  // column beside the source's star, so their links never cross it
  const groups = otherGroups(other, edges);
  if (groups.length) {
    const CELL = 230, rows = Math.max(1, Math.floor(H / CELL)), cols = Math.ceil(Math.min(groups.length, MAX_GROUPS) / rows);
    W = 900 + cols * CELL + 30;
    groups.slice(0, MAX_GROUPS).forEach(({ hub, leaves }, k) => {
      const gx = 900 + CELL * Math.floor(k / rows) + CELL / 2;
      const gy = (H - Math.min(groups.length, rows) * CELL) / 2 + CELL * (k % rows) + CELL / 2;
      const shown = leaves.slice(0, 12), r = shown.length > 6 ? 72 : 60;
      pos[hub] = [gx, gy];
      labelAt[hub] = [gx, gy - r - 24, 'middle'];
      shown.forEach((ip, i) => {
        const a = -Math.PI / 2 + (Math.PI * (2 * i + 1)) / shown.length;   // leave the top free for the hub's label
        pos[ip] = [gx + r * Math.cos(a), gy + r * Math.sin(a)]; centre[ip] = [gx, gy];
      });
    });
  }
  const outcomeOf = Object.fromEntries(g.edges.filter((e) => e.source_ip === g.source_ip).map((e) => [e.destination_ip, e.outcome]));
  const visible = edges.filter((e) => pos[e.source_ip] && pos[e.destination_ip]);
  const hidden = nodes.length - Object.keys(pos).length;

  return (
    <div className="graph-canvas graph-network">
      <div ref={box} style={{ position: 'relative', flex: '1 1 600px', minWidth: 0 }}>
        <div className="seg seg-sm" style={{ position: 'absolute', top: 10, left: 16 }}>
          <button aria-pressed={scope === 'two_hop'} onClick={() => setScope('two_hop')}>Around this source</button>
          <button aria-pressed={scope === 'window'} onClick={() => setScope('window')}>Whole window</button>
        </div>
        <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label="Network graph of the window">
          <defs>
            {[['r', COLORS.attack], ['g', COLORS.normal]].map(([k, c]) => (
              <marker key={k} id={`net-${k}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto"><path d="M0,0L10,5L0,10z" fill={c} /></marker>
            ))}
          </defs>
          {visible.map((e) => {
            const [x1, y1] = pos[e.source_ip], [x2, y2] = pos[e.destination_ip];
            const dx = x2 - x1, dy = y2 - y1, L = Math.hypot(dx, dy) || 1;
            const r1 = e.source_ip === g.source_ip ? 16 : 9;
            const on = hover?.edge === e;
            const col = e.flagged ? COLORS.attack : COLORS.normal;
            return (
              <g key={`${e.source_ip}>${e.destination_ip}`} onMouseEnter={(ev) => setHover({ edge: e, ...at(ev) })} onMouseLeave={() => setHover(null)}>
                <line x1={x1} y1={y1} x2={x2} y2={y2} stroke="transparent" strokeWidth={12} />
                {relied[`${e.source_ip}>${e.destination_ip}`] != null && (
                  <line x1={x1} y1={y1} x2={x2} y2={y2} stroke={COLORS.relied} strokeLinecap="round"
                    strokeWidth={5 + 7 * relied[`${e.source_ip}>${e.destination_ip}`]} strokeOpacity={0.35} />
                )}
                <line x1={x1 + (dx / L) * r1} y1={y1 + (dy / L) * r1} x2={x2 - (dx / L) * 12} y2={y2 - (dy / L) * 12}
                  stroke={col} strokeWidth={on ? 3.5 : Math.min(1 + Math.log2(1 + e.connection_count) * 0.6, 4)} strokeOpacity={on ? 1 : e.in_two_hop ? 0.8 : 0.35} markerEnd={`url(#net-${e.flagged ? 'r' : 'g'})`} />
              </g>
            );
          })}
          {nodes.filter((n) => pos[n.ip]).map((n) => {
            const [x, y] = pos[n.ip];
            if (n.role === 'source') return null;
            const out = outcomeOf[n.ip];
            const [ox, oy] = centre[n.ip] || [cx, cy];
            const a = Math.atan2(y - oy, x - ox);
            const anchor = Math.cos(a) > 0.3 ? 'start' : Math.cos(a) < -0.3 ? 'end' : 'middle';
            return (
              <g key={n.ip}>
                <title>{n.ip}{out ? ` · ${outcomeText(out)}` : ''}</title>
                {n.role === 'target'
                  ? (out === 'answered' ? <circle cx={x} cy={y} r={8} fill={COLORS.answered} />
                    : out === 'refused' ? <circle cx={x} cy={y} r={8} fill={COLORS.refused} />
                    : out === 'completed' ? <circle cx={x} cy={y} r={8} fill={COLORS.attack} />
                    : <circle cx={x} cy={y} r={7} fill={COLORS.bg} stroke={COLORS.muted} strokeWidth={2} strokeDasharray="3 2" />)
                  : <circle cx={x} cy={y} r={n.role === 'second_hop' ? 8 : 6} fill={COLORS.normal} fillOpacity={n.role === 'other' ? 0.6 : 1} />}
                <text x={labelAt[n.ip]?.[0] ?? x + 20 * Math.cos(a)} y={labelAt[n.ip]?.[1] ?? y + 20 * Math.sin(a) + 4}
                  textAnchor={labelAt[n.ip]?.[2] ?? anchor} fill={n.role === 'second_hop' ? COLORS.text : COLORS.muted} fontSize={11} fontFamily={MONO}>
                  {n.role === 'target' ? lastOctets(n.ip) : centre[n.ip] ? lastOctets(n.ip, 2) : n.ip}
                </text>
              </g>
            );
          })}
          {W > 900 && (
            <g>
              <line x1={905} y1={40} x2={905} y2={H - 40} stroke={COLORS.border} strokeDasharray="4 4" />
              <text x={920} y={24} fill={COLORS.muted} fontSize={13}>Elsewhere in this window</text>
              <text x={920} y={42} fill={COLORS.muted} fontSize={11}>not connected to this source</text>
            </g>
          )}
          <circle cx={cx} cy={cy} r={16} fill={COLORS.attack} />
          <rect x={cx - 64} y={cy + 22} width={128} height={22} rx={4} fill={COLORS.bg} stroke={COLORS.attack} />
          <text x={cx} y={cy + 38} textAnchor="middle" fill={COLORS.text} fontSize={13} fontFamily={MONO}>{g.source_ip}</text>
        </svg>
        {hover && (
          <div className="graph-tip" style={{ left: Math.min(hover.x + 14, hover.w - 300), top: hover.y + 14 }}>
            <div className="mono">{hover.edge.source_ip} → {hover.edge.destination_ip}</div>
            <div>{plural(hover.edge.connection_count, 'connection')} · {outcomeText(hover.edge.outcome)} ({hover.edge.connection_state || '?'})</div>
            <div>{hover.edge.service || 'unknown service'} · port {hover.edge.port ?? '?'} · {bytes(hover.edge.orig_bytes)} sent</div>
            <div>Attack probability <strong style={{ color: hover.edge.flagged ? COLORS.attack : undefined }}>{prob(hover.edge.attack_probability)}</strong> (threshold {g.threshold})</div>
          </div>
        )}
        {hidden > 0 && <p className="small muted" style={{ padding: '0 16px' }}>{plural(hidden, 'host')} not drawn to keep the graph readable.</p>}
      </div>
      <div className="graph-legend small">
        <strong>Hosts</strong>
        <span><svg width="16" height="16"><circle cx="8" cy="8" r="7" fill={COLORS.attack} /></svg>Source of the incident</span>
        <span><svg width="16" height="16"><circle cx="8" cy="8" r="6" fill="none" stroke={COLORS.muted} strokeWidth="2" strokeDasharray="3 2" /></svg>Target that never answered</span>
        <span><svg width="16" height="16"><circle cx="8" cy="8" r="6" fill={COLORS.answered} /></svg>Target that answered, then reset (port open)</span>
        <span><svg width="16" height="16"><circle cx="8" cy="8" r="6" fill={COLORS.refused} /></svg>Target that refused</span>
        <span><svg width="16" height="16"><circle cx="8" cy="8" r="6" fill={COLORS.attack} /></svg>Target that completed a connection</span>
        <span><svg width="16" height="16"><circle cx="8" cy="8" r="6" fill={COLORS.normal} /></svg>One step further from the source</span>
        <span><svg width="16" height="16"><circle cx="8" cy="8" r="6" fill={COLORS.normal} fillOpacity="0.6" /></svg>Elsewhere in the window (Whole window only)</span>
        <strong style={{ marginTop: 6 }}>Links</strong>
        <span><svg width="26" height="10"><line x1="0" y1="5" x2="26" y2="5" stroke={COLORS.attack} strokeWidth="2" /></svg>Flagged by the model (p ≥ {g.threshold})</span>
        <span><svg width="26" height="10"><line x1="0" y1="5" x2="26" y2="5" stroke={COLORS.normal} strokeWidth="2" /></svg>Not flagged</span>
        <span><svg width="26" height="10"><line x1="0" y1="5" x2="26" y2="5" stroke={COLORS.attack} strokeOpacity="0.35" strokeWidth="2" /></svg>Faded: link not connected to this source</span>
        {Object.keys(relied).length > 0 && (
          <span><svg width="26" height="12"><line x1="2" y1="6" x2="24" y2="6" stroke={COLORS.relied} strokeOpacity="0.45" strokeWidth="9" strokeLinecap="round" /></svg>Relied on by the model (GNNExplainer)</span>
        )}
        <p className="muted" style={{ margin: '6px 0 0' }}>"Around this source" is what the model looks at for this source's links: every link that touches the source or one of its targets. Hover a link for details.</p>
      </div>
    </div>
  );
}
