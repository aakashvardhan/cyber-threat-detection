import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import ReplayBar from '../components/ReplayBar.jsx';
import { ErrorNote, SeverityChip } from '../components/badges.jsx';
import { SearchIcon, WarnTriangle } from '../components/icons.jsx';
import { useReplay } from '../state/ReplayContext.jsx';
import { Bump, useFlash } from '../components/Motion.jsx';
import { hms, num, pct, plural } from '../utils/format.js';
import { byPriority, hasSeverity, isOpen, isUrgent, urgentProbability, techniqueOf } from '../utils/incidents.js';

const RECENT = 72;   // the Traffic panel shows the latest 72 batches

export default function Overview() {
  const { data, incidents, error, refresh, clearError, alert } = useReplay();
  const navigate = useNavigate();
  const [ip, setIp] = useState('');

  const stats = useMemo(() => {
    const windows = [...(data?.windows ?? [])].sort((a, b) => (a.batch ?? 0) - (b.batch ?? 0));
    // totals over every batch so far (the list holds only the latest ones)
    let events = data?.replay?.events_total;
    let attack = data?.replay?.attack_edges_total;
    if (events == null) {
      events = 0; attack = 0;
      for (const w of windows) { events += w.events; attack += w.attack_edges; }
    }
    const open = incidents.filter(isOpen);
    const awaiting = incidents.filter((i) => i.status === 'new');
    const urgent = open.filter(isUrgent);
    const byTech = new Map();
    for (const inc of open) {
      const id = techniqueOf(inc);
      const cur = byTech.get(id) || { id, name: inc.technique_name, n: 0 };
      cur.n += 1;
      byTech.set(id, cur);
    }
    const tech = [...byTech.values()].sort((a, b) => b.n - a.n).slice(0, 5);
    return {
      events, attack, normal: events - attack, open, awaiting, urgent, tech,
      needsReview: [...awaiting].sort(byPriority).slice(0, 6),
      recent: windows.slice(-RECENT),
      rated: hasSeverity(incidents),
    };
  }, [data, incidents]);

  const onSearch = (e) => {
    e.preventDefault();
    navigate(`/incidents?ip=${encodeURIComponent(ip.trim())}`);
  };

  return (
    <>
      <ReplayBar />
      <div className="page">
        <header className="page-head">
          <div>
            <h1>Overview</h1>
            <p>What detection has found so far. Updates as every batch of traffic arrives.</p>
          </div>
          <form onSubmit={onSearch} className="search">
            <label htmlFor="ip-search" className="sr-only">Search by IP</label>
            <SearchIcon />
            <input id="ip-search" type="search" className="ctl mono" placeholder="Search by IP" value={ip} onChange={(e) => setIp(e.target.value)} />
          </form>
        </header>

        <ErrorNote message={error} onRetry={() => { clearError(); refresh().catch(() => {}); }} />

        <section className="panel kpis" aria-label="Key numbers">
          <Link to="/incidents" className="kpi">
            <span className="kpi-label">Awaiting review</span>
            <Bump value={stats.awaiting.length} className="kpi-value">{num(stats.awaiting.length)}</Bump>
            <span className="kpi-sub" style={{ color: 'var(--accent)' }}>Incidents not yet triaged</span>
          </Link>
          <div className="kpi">
            <span className="kpi-label">{stats.rated ? 'High severity, unresolved' : `High-confidence incidents (p ≥ ${urgentProbability().toFixed(2)})`}</span>
            <Bump value={stats.urgent.length} className="kpi-value" style={{ color: 'var(--sev-high)' }}>
              {stats.urgent.length > 0 && <WarnTriangle size={26} />}
              {num(stats.urgent.length)}
            </Bump>
            {stats.rated ? (
              <span className="kpi-sub" style={{ color: stats.urgent.length ? 'var(--sev-high)' : 'var(--muted)', fontWeight: 500 }}>
                {stats.urgent.length ? 'Review these first' : 'Nothing urgent right now'}
              </span>
            ) : (
              <span className="kpi-sub muted">Unresolved; no severity rating yet, so ranked by attack probability</span>
            )}
          </div>
          <div className="kpi">
            <span className="kpi-label"><span className="dot" style={{ background: 'var(--sev-medium)' }} />Flagged as attack</span>
            <Bump value={stats.attack} className="kpi-value" style={{ color: 'var(--sev-medium)' }}>{num(stats.attack)}</Bump>
            <span className="kpi-sub muted">
              {stats.events ? pct(stats.attack / stats.events) : '—'} of edges, in {plural(incidents.length, 'incident')}
              {data?.threshold != null && ` · model threshold ${Number(data.threshold).toFixed(2)}`}
            </span>
          </div>
          <div className="kpi">
            <span className="kpi-label"><span className="dot" style={{ background: 'var(--normal)' }} />Normal traffic</span>
            <span className="kpi-value">{num(stats.normal)}</span>
            <span className="kpi-sub muted">{stats.events ? pct(stats.normal / stats.events) : '—'} of {num(stats.events)} edges analyzed</span>
          </div>
        </section>

        <div className="row-wrap">
          <section className="panel" style={{ flex: '3 1 560px', minWidth: 0, paddingBottom: 6 }}>
            <div className="panel-head"><h2>Needs review</h2><Link to="/incidents">All incidents</Link></div>
            {stats.needsReview.length === 0 ? (
              <p className="empty">{data?.replay?.batch ? 'No incidents waiting for review.' : 'Press Start to begin detecting.'}</p>
            ) : (
              <div className="table-scroll">
                <div style={{ minWidth: 640 }}>
                  <div className="ov-cols thead"><span>Severity</span><span>Incident</span><span>Source</span><span>Targets</span><span>Last seen</span></div>
                  {stats.needsReview.map((r) => (
                    <Link key={r.incident_id} to={`/incidents/${r.incident_id}`} className="ov-cols trow">
                      <span><SeverityChip severity={r.severity} /></span>
                      <span className="cell-stack">
                        <span style={{ fontWeight: 500 }}>{r.technique_name}</span>
                        <span className="small muted">{r.incident_id} · {r.tactic}</span>
                      </span>
                      <span className="mono">{r.source_ip}</span>
                      <span>{plural(r.target_count, 'host')}</span>
                      <span className="mono muted">{hms(r.last_seen)}</span>
                    </Link>
                  ))}
                </div>
              </div>
            )}
          </section>

          <div style={{ flex: '2 1 380px', minWidth: 0, display: 'flex', flexDirection: 'column', gap: 24 }}>
            <TrafficPanel windows={stats.recent} alertKey={alert?.key} />
            <section className="panel">
              <div className="panel-head"><h2>Unresolved incidents by technique</h2></div>
              <div className="panel-body tech-list">
                {stats.tech.length === 0 && <p className="muted">None yet.</p>}
                {stats.tech.map((t) => (
                  <div key={t.id} className="tech-row">
                    <span className="mono muted">{t.id}</span>
                    <span>{t.name}</span>
                    <span className="bar-track"><span className="bar-fill" style={{ width: `${(t.n / stats.tech[0].n) * 100}%`, background: 'var(--accent)' }} /></span>
                    <span className="mono" style={{ textAlign: 'right' }}>{num(t.n)}</span>
                  </div>
                ))}
              </div>
            </section>
          </div>
        </div>
      </div>
    </>
  );
}

/** Flagged bar: red bottom part for high-confidence edges, yellow for the rest (older backends: all yellow). */
function flaggedFill(w) {
  if (w.high_confidence_edges == null || !w.attack_edges) return 'var(--sev-medium)';
  const red = Math.round((w.high_confidence_edges / w.attack_edges) * 100);
  return `linear-gradient(to top, var(--sev-high) 0 ${red}%, var(--sev-medium) ${red}% 100%)`;
}

function TrafficPanel({ windows, alertKey }) {
  const [hover, setHover] = useState(null);
  const flash = useFlash(alertKey);

  const t = useMemo(() => {
    if (!windows.length) return null;
    return {
      maxN: Math.max(1, ...windows.map((w) => w.events - w.attack_edges)),
      maxA: Math.max(1, ...windows.map((w) => w.attack_edges)),
      avgN: Math.round(windows.reduce((sum, w) => sum + w.events - w.attack_edges, 0) / windows.length),
      anyNormal: windows.some((w) => w.events > w.attack_edges),
      anyFlagged: windows.some((w) => w.attack_edges > 0),
    };
  }, [windows]);

  const lane = (value, max, color, height) => (
    <div className="bars" style={{ height }}>
      {Array.from({ length: Math.max(0, RECENT - windows.length) }, (_, i) => <span key={`pad-${i}`} style={{ flex: 1 }} />)}
      {windows.map((w) => (
        <span key={w.batch} className="bar" style={{ flex: 1, height: `${(value(w) / max) * 100}%`, background: typeof color === 'function' ? color(w) : color, opacity: hover && hover.batch !== w.batch ? 0.55 : 1 }}
          onMouseEnter={() => setHover(w)} onMouseLeave={() => setHover(null)} />
      ))}
    </div>
  );
  const ticks = windows.length ? [windows[0], windows[Math.floor(windows.length / 3)], windows[Math.floor((2 * windows.length) / 3)], windows[windows.length - 1]] : [];

  return (
    <section className={`panel${flash ? ' is-alert' : ''}`}>
      <div className="panel-head"><h2>Traffic</h2><span className="small muted">Latest {RECENT} batches, as they arrived</span></div>
      <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 12, position: 'relative' }}>
        {!t ? <p className="muted">No traffic yet. Press Start on the live feed.</p> : (
          <>
            <div className="lanes-clip">
            <div className="lanes-flow">
            <div className="lane">
              <span className="lane-head small"><span className="muted">Normal</span>{t.avgN > 0 && <span className="mono small muted">about {num(t.avgN)} {t.avgN === 1 ? 'edge' : 'edges'} per batch</span>}</span>
              {t.anyNormal
                ? lane((w) => w.events - w.attack_edges, t.maxN, 'var(--normal)', 56)
                : <p className="small muted" style={{ margin: 0, padding: '10px 0', borderBottom: '1px solid var(--border)' }}>No normal traffic in these batches: every edge was flagged.</p>}
            </div>
            <div className="lane">
              <span className="lane-head small">
                <span className="lane-key">
                  <span style={{ color: 'var(--sev-medium)' }}><i className="key" style={{ background: 'var(--sev-medium)' }} />Flagged as attack</span>
                  <span style={{ color: 'var(--sev-high)' }}><i className="key" style={{ background: 'var(--sev-high)' }} />of which p ≥ {urgentProbability().toFixed(2)}</span>
                </span>
                {t.anyFlagged && <span className="mono small muted">peak {num(t.maxA)} {t.maxA === 1 ? 'edge' : 'edges'} per batch</span>}
              </span>
              {t.anyFlagged
                ? lane((w) => w.attack_edges, t.maxA, flaggedFill, 84)
                : <p className="small muted" style={{ margin: 0, padding: '10px 0', borderBottom: '1px solid var(--border)' }}>No edges flagged in these batches.</p>}
            </div>
            </div>
            </div>
            <div className="mono small muted" style={{ display: 'flex', justifyContent: 'space-between' }}>
              {ticks.map((w, i) => <span key={`${w.batch}-${i}`}>{hms(w.seen_at)}</span>)}
            </div>
            <div className="traffic-readout small" aria-live="polite">
              {hover
                ? <><span className="mono">{hms(hover.seen_at)} UTC</span> · Normal <strong>{num(hover.events - hover.attack_edges)}</strong> · Flagged <strong style={{ color: 'var(--sev-medium)' }}>{num(hover.attack_edges)}</strong> edges{hover.high_confidence_edges != null && hover.attack_edges > 0 && <>, <strong style={{ color: 'var(--sev-high)' }}>{num(hover.high_confidence_edges)}</strong> with p ≥ {urgentProbability().toFixed(2)}</>}</>
                : <span className="muted">Hover a bar to see that batch.</span>}
            </div>
            <p className="small muted" style={{ margin: 0 }} title={`Each row has its own scale. Red: edges at p ≥ ${urgentProbability().toFixed(2)}.`}>
              Rows use their own scale. One batch is 5 minutes of network traffic.
            </p>
          </>
        )}
      </div>
    </section>
  );
}
