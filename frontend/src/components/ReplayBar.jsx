import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { SPEED_LABEL, useReplay } from '../state/ReplayContext.jsx';
import { dateTime, hhmm, num, prob, shortDate } from '../utils/format.js';
import { PauseIcon, PlayIcon } from './icons.jsx';
import { LiveClock, useConveyor, useFlash } from './Motion.jsx';

// The Overview's top bar: the live feed (Start/Pause, speed, the current time) and a traffic strip that keeps
// scrolling left as windows arrive. Drag it (or scroll sideways) to look back; click a bar to see the Overview as it
// was then. Replay-only tools (step, attack scenarios, jump to a day, reset) sit in "Demo controls", closed by default.

const ZOOM = [
  { key: '4h', label: '4h', windows: 48 },       // 48 five-minute windows fill the strip
  { key: '24h', label: '24h', windows: 288 },
  { key: 'all', label: 'All', windows: null },   // every processed window fits
];
const SCENARIO_LABEL = {
  any: 'Any attack',
  Reconnaissance: 'Scanning (Reconnaissance)',
  'Credential Access': 'Brute force (Credential Access)',
  'Initial Access': 'Initial access',
  'Defense Evasion': 'Defense evasion',
  Exfiltration: 'Exfiltration',
  'Lateral Movement': 'Lateral movement',
  Discovery: 'Discovery',
  Execution: 'Execution',
  'Resource Development': 'Resource development',
  'Privilege Escalation': 'Privilege escalation',
  Persistence: 'Persistence',
};
const t = (iso) => new Date(iso).getTime();
const DEMO_KEY = 'console.demoControls';

function readDemoOpen() {
  try { return localStorage.getItem(DEMO_KEY) === 'open'; } catch { return false; }
}

function statusOf({ playing, finished, asOf }) {
  if (asOf) return { text: 'Reviewing the past', tone: 'review' };
  if (finished) return { text: 'Feed finished', tone: 'idle' };
  if (playing) return { text: 'Live', tone: 'live' };
  return { text: 'Paused', tone: 'idle' };
}

/** The scrolling traffic strip. */
function Timeline({ windows, asOf, playing, onPick, onLive, speed, alert }) {
  const box = useRef(null);
  const track = useRef(null);
  const flash = useFlash(alert?.key);
  const [width, setWidth] = useState(900);
  const [zoomKey, setZoomKey] = useState('4h');
  const [start, setStart] = useState(null);           // first window shown when looking back; null = follow live
  const zoom = ZOOM.find((z) => z.key === zoomKey);
  const n = windows.length;
  const bar = zoom.windows ? Math.max(2, width / zoom.windows) : Math.max(1, width / Math.max(n, 1));
  const gap = bar >= 8 ? 2 : bar >= 3 ? 1 : 0;
  const unit = bar + gap;
  const perPage = Math.max(1, Math.floor(width / unit));
  const full = zoom.windows != null && n > perPage;
  const following = start == null;
  const maxN = useMemo(() => Math.max(1, ...windows.map((w) => w.events - w.attack_edges)), [windows]);
  const maxA = useMemo(() => Math.max(1, ...windows.map((w) => w.attack_edges)), [windows]);
  const at = asOf ? t(asOf) : null;

  useEffect(() => {
    const el = box.current;
    if (!el) return undefined;
    const ro = new ResizeObserver(() => setWidth(el.clientWidth || 900));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  useEffect(() => { if (!asOf) setStart(null); }, [asOf]);
  // reviewing a past window: keep it in view
  useEffect(() => {
    if (at == null || !full) return;
    const i = windows.findIndex((w) => t(w.window_start) === at);
    if (i >= 0) setStart((s) => (s != null && i >= s && i < s + perPage ? s : Math.max(0, Math.min(n - perPage, i - Math.floor(perPage / 2)))));
  }, [at]); // eslint-disable-line react-hooks/exhaustive-deps

  // live and full: the conveyor moves the strip; otherwise it stands still (left-aligned until full, or a page)
  const conveyor = playing && following && !asOf && full;
  useConveyor(track, { count: n, unit, viewport: width, active: conveyor, nominalRate: Math.max(speed || 1, 1) / 300 });
  useLayoutEffect(() => {
    if (conveyor || !track.current) return;
    const first = !full ? 0 : following ? n - perPage : Math.max(0, Math.min(start, n - perPage));
    track.current.style.transition = 'none';
    track.current.style.transform = `translateX(${(-first * unit).toFixed(2)}px)`;
  });

  const page = (dir) => {
    const cur = following ? n - perPage : start;
    const next = Math.max(0, Math.min(n - perPage, cur + dir * Math.max(1, Math.floor(perPage / 2))));
    setStart(dir > 0 && next >= n - perPage ? null : next);
  };
  const onKey = (e) => {
    if (!n || !['ArrowLeft', 'ArrowRight'].includes(e.key)) return;
    e.preventDefault();
    const i = at == null ? n : windows.findIndex((w) => t(w.window_start) === at);
    const next = e.key === 'ArrowLeft' ? Math.max(0, (i < 0 ? n : i) - 1) : Math.min(n - 1, i + 1);
    onPick(windows[next].window_start);
  };
  const backToLatest = () => { setStart(null); onLive(); };

  // day labels under the bars, at least 70 px apart
  const labels = [];
  let lastX = -999;
  windows.forEach((w, i) => {
    const day = w.window_start.slice(0, 10);
    if (i === 0 || day !== windows[i - 1].window_start.slice(0, 10)) {
      const x = i * unit;
      if (x - lastX >= 70) { labels.push({ x, text: shortDate(w.window_start) }); lastX = x; }
    }
  });
  const canBack = full && (following ? n > perPage : start > 0);
  const canForward = full && !following;

  return (
    <div className={`timeline${flash ? ' is-alert' : ''}${playing && !asOf ? ' is-live' : ''}`}>
      <div className="tl-head small">
        <span className="tl-legend"><i className="tl-key normal" />All traffic <i className="tl-key attack" />Flagged as attack</span>
        <span className="tl-tools">
          {(!following || asOf) && (
            <button className="btn btn-sm" onClick={backToLatest}>{playing || !asOf ? 'Back to live' : 'Back to the latest window'}</button>
          )}
          <span className="seg" role="group" aria-label="Zoom">
            {ZOOM.map((z) => (
              <button key={z.key} type="button" aria-pressed={zoomKey === z.key} onClick={() => { setZoomKey(z.key); setStart(null); }}>{z.label}</button>
            ))}
          </span>
        </span>
      </div>
      <div className="tl-row">
        <button type="button" className="tl-arrow" onClick={() => page(-1)} disabled={!canBack} aria-label="Earlier windows">◀</button>
        <div ref={box} className="tl-view" tabIndex={0} onKeyDown={onKey}
          role="group" aria-label="Traffic timeline. Click a bar to review that moment; the arrow buttons show earlier or later windows.">
          <div ref={track} className="tl-track" style={{ width: n * unit }}>
            {windows.map((w) => {
              const ts = t(w.window_start);
              const later = at != null && ts > at;
              const chosen = at != null && ts === at;
              const high = w.high_confidence_edges ?? 0;
              const share = w.attack_edges ? Math.round((high / w.attack_edges) * 100) : 0;
              return (
                <button key={w.window_start} type="button" tabIndex={-1} onClick={() => onPick(w.window_start)}
                  className={`tl-col${chosen ? ' is-chosen' : ''}${later ? ' is-later' : ''}`}
                  style={{ width: bar, marginRight: gap }}
                  title={`${dateTime(w.window_start)} · ${num(w.events)} edges, ${num(w.attack_edges)} flagged`}>
                  <span className="tl-normal" style={{ height: `${3 + ((w.events - w.attack_edges) / maxN) * 13}px` }} />
                  <span className="tl-attack" style={{
                    height: `${2 + (w.attack_edges / maxA) * 20}px`,
                    background: w.attack_edges && high ? `linear-gradient(to top, var(--sev-high) 0 ${share}%, var(--sev-medium) ${share}% 100%)` : undefined,
                  }} />
                </button>
              );
            })}
            <div className="tl-days">{labels.map((l) => <span key={l.x} style={{ left: l.x }}>{l.text}</span>)}</div>
          </div>
        </div>
        <button type="button" className="tl-arrow" onClick={() => page(1)} disabled={!canForward} aria-label="Later windows">▶</button>
      </div>
      {following && !asOf && <span className={`tl-now${playing ? ' is-live' : ''}`} aria-hidden="true">Now</span>}
      {flash && alert && <span className="tl-alert" role="status"><span aria-hidden="true">⚠</span> {alert.text}</span>}
    </div>
  );
}

/** Replay-only tools for a demo: step, attack scenarios, jump to a day, reset. Closed by default. */
function DemoControls() {
  const replay = useReplay();
  const { data, finished, scenarios } = replay;
  const [kind, setKind] = useState('any');
  const [note, setNote] = useState(null);
  const days = data?.replay?.day_starts ?? [];
  const years = useMemo(() => [...new Set(days.map((d) => d.slice(0, 4)))], [days]);
  const remaining = scenarios.find((s) => s.kind === kind)?.remaining ?? 0;
  const playNext = async () => {
    const out = await replay.nextAttack(kind);
    if (out) {
      setNote(`${out.skipped_windows ? `Skipped ahead ${num(out.skipped_windows)} windows. ` : ''}`
        + `The ${SCENARIO_LABEL[out.kind] ?? out.kind} episode starts at ${dateTime(out.attack_window_start)}; playing from ${hhmm(out.start_window_start)}`
        + `${out.slowed_to ? ` at ${out.slowed_to}× so it can be followed` : ''}.`);
      setTimeout(() => setNote(null), 9000);
    }
  };
  return (
        <div className="demo-controls" id="demo-controls" role="group" aria-label="Demo controls">
          <button className="btn btn-sm" onClick={replay.step} disabled={finished}>Step one window</button>
          {scenarios.length > 0 && (
            <span className="scenario" title="Skips to just before the next labelled attack in the test data. The labels only choose where to play; the model still has to detect the attack.">
              <select className="ctl" value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Attack scenario">
                {scenarios.filter((s) => s.remaining > 0 || s.kind === kind).map((s) => (
                  <option key={s.kind} value={s.kind}>{SCENARIO_LABEL[s.kind] ?? s.kind} ({num(s.remaining)} ahead)</option>
                ))}
              </select>
              <button className="btn btn-sm" onClick={playNext} disabled={!remaining}>Play next attack</button>
            </span>
          )}
          {days.length > 0 && (
            <select className="ctl" value="" aria-label="Jump to a day" onChange={(e) => e.target.value && replay.jumpTo(e.target.value)}>
              <option value="">Jump to a day</option>
              {years.length > 1
                ? years.map((y) => (
                  <optgroup key={y} label={y}>
                    {days.filter((d) => d.startsWith(y)).map((d) => <option key={d} value={d}>{shortDate(d)}, {y}, {hhmm(d)}</option>)}
                  </optgroup>
                ))
                : days.map((d) => <option key={d} value={d}>{shortDate(d)}, {hhmm(d)}</option>)}
            </select>
          )}
          <button className="btn btn-sm btn-ghost" onClick={replay.restart} title="Clear all incidents and start again from the first window">Reset</button>
          {note && <span className="small demo-note" role="status">{note}</span>}
        </div>
  );
}

/** Live feed controls and the traffic strip (Overview). */
export default function ReplayBar() {
  const replay = useReplay();
  const { data, playing, finished, asOf, speed, speeds } = replay;
  const pos = data?.replay;
  const [demoOpen, setDemoOpen] = useState(readDemoOpen);
  const status = statusOf({ playing, finished, asOf });
  const windows = useMemo(() => {
    const head = pos?.window_start;
    return (data?.windows ?? []).filter((w) => !head || t(w.window_start) <= t(head))
      .sort((a, b) => t(a.window_start) - t(b.window_start));
  }, [data, pos?.window_start]);
  const toggleDemo = () => setDemoOpen((o) => {
    try { localStorage.setItem(DEMO_KEY, o ? 'closed' : 'open'); } catch { /* storage off */ }
    return !o;
  });
  const incidentsThen = replay.viewIncidents.length;

  return (
    <section className="replay" aria-label="Live detection">
      <div className="replay-controls">
        <button className="btn btn-primary" onClick={replay.togglePlay} disabled={finished}
          aria-label={playing ? 'Pause the live feed' : 'Start the live feed'}>
          {playing ? <PauseIcon /> : <PlayIcon />}{playing ? 'Pause' : asOf ? 'Resume' : 'Start'}
        </button>
        <label className="replay-speed">
          <span className="muted">Speed</span>
          <select className="ctl" value={speed} onChange={(e) => replay.setSpeed(Number(e.target.value))}>
            {speeds.map((s) => <option key={s} value={s}>{SPEED_LABEL[s] ?? `${s}×`}</option>)}
          </select>
        </label>
        <div className="replay-clock" aria-live="polite">
          <span className={`live-status live-${status.tone}`}><span className="dot" />{status.text}</span>
          <strong>{pos?.window_start
            ? (asOf ? dateTime(pos.window_start) : <LiveClock tick={replay.tick} playing={playing} speed={speed} />)
            : 'Press Start to begin monitoring'}</strong>
        </div>
        <div className="replay-right">
          <button className="btn btn-ghost btn-sm demo-toggle" aria-expanded={demoOpen} aria-controls="demo-controls" onClick={toggleDemo}>
            Demo controls {demoOpen ? '▴' : '▾'}
          </button>
        </div>
      </div>
      {demoOpen && <DemoControls />}

      {asOf && (
        <div className="review-banner" role="status">
          <span>
            <strong>Viewing {dateTime(asOf)}</strong> · {num(incidentsThen)} incident{incidentsThen === 1 ? '' : 's'} by then
          </span>
          <button className="btn btn-sm" onClick={replay.backToLive}>{finished ? 'Back to the latest window' : 'Back to live'}</button>
        </div>
      )}

      {windows.length > 0 && (
        <Timeline windows={windows} asOf={asOf} playing={playing} onPick={replay.review} speed={speed} alert={replay.alert}
          onLive={() => { if (asOf) replay.backToLive(); }} />
      )}
    </section>
  );
}

/** One-line live status for the other pages: no replay progress, only the status and the current time. */
export function ReplayStrip() {
  const { data, playing, finished, asOf, togglePlay, tick, speed } = useReplay();
  const pos = data?.replay;
  const status = statusOf({ playing, finished, asOf: null });
  return (
    <section className="replay replay-strip" aria-label="Detection status">
      <span className={`live-status live-${status.tone}`}><span className="dot" /><strong>{status.text}</strong></span>
      {pos?.window_start && <span className="muted"><LiveClock tick={tick} playing={playing} speed={speed} /></span>}
      <span style={{ flex: 1 }} />
      {asOf && <Link to="/" className="small">Reviewing on the Overview</Link>}
      <button className="btn btn-sm" onClick={togglePlay} disabled={finished}>{playing ? 'Pause' : 'Start'}</button>
    </section>
  );
}

export function IncidentToasts() {
  const { toasts, dismissToast } = useReplay();
  if (!toasts.length) return null;
  return (
    <div className="toasts" aria-live="polite">
      {toasts.map((i) => (i.note ? (
        <div key={i.key} className="toast toast-ok" role="status">
          <span className="toast-dot" />
          <span className="toast-text">{i.note}{i.to && <> · <Link to={i.to} onClick={() => dismissToast(i.key)}>{i.action ?? 'Open'}</Link></>}</span>
          <button className="btn btn-sm btn-ghost" onClick={() => dismissToast(i.key)} aria-label="Dismiss">×</button>
        </div>
      ) : (
        <div key={i.key} className="toast">
          <span className="toast-dot" />
          <Link to={`/incidents/${i.incident_id}`} onClick={() => dismissToast(i.key)}>
            <strong>New incident {i.incident_id}</strong>
            <span>{i.technique_name || i.technique_id} · {i.source_ip} · p {prob(i.max_attack_probability)}</span>
          </Link>
          <button className="btn btn-sm btn-ghost" onClick={() => dismissToast(i.key)} aria-label="Dismiss">×</button>
        </div>
      )))}
    </div>
  );
}
