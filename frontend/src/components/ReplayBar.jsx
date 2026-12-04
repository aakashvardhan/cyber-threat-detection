import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { SPEED_LABEL, useReplay } from '../state/ReplayContext.jsx';
import { useAuth } from '../state/AuthContext.jsx';
import { hms, num, prob } from '../utils/format.js';
import { PauseIcon, PlayIcon } from './icons.jsx';
import { LiveClock, useConveyor, useFlash } from './Motion.jsx';
import { onSoundUnlock, playAlert, soundUnlocked } from '../utils/alertSound.js';

// The Overview's top bar: the live feed (Start / Pause, speed, the current time, Next attack, alert sound) and a
// traffic strip that keeps scrolling left as batches arrive. The arrow buttons page back through the latest batches.

const ZOOM = [
  { key: 's', label: '60', batches: 60 },        // the latest 60 batches fill the strip
  { key: 'm', label: '240', batches: 240 },
  { key: 'all', label: 'All', batches: null },   // every batch the console has (the latest 720)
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

function statusOf({ playing }) {
  return playing ? { text: 'Live', tone: 'live' } : { text: 'Paused', tone: 'idle' };
}

/** The scrolling traffic strip: one bar per batch, placed by batch number, so it slides as batches arrive. */
function Timeline({ windows, latest, playing, speed, alert }) {
  const box = useRef(null);
  const track = useRef(null);
  const flash = useFlash(alert?.key);
  const [width, setWidth] = useState(900);
  const [zoomKey, setZoomKey] = useState('s');
  const [end, setEnd] = useState(null);               // last batch shown when looking back; null = follow live
  const zoom = ZOOM.find((z) => z.key === zoomKey);
  const first = windows.length ? windows[0].batch : 1;
  const span = Math.max(1, latest - first + 1);
  const bar = zoom.batches ? Math.max(2, width / zoom.batches) : Math.max(1, width / span);
  const gap = bar >= 8 ? 2 : bar >= 3 ? 1 : 0;
  const unit = bar + gap;
  const perPage = Math.max(1, Math.floor(width / unit));
  const full = span > perPage;
  const following = end == null;
  const maxN = useMemo(() => Math.max(1, ...windows.map((w) => w.events - w.attack_edges)), [windows]);
  const maxA = useMemo(() => Math.max(1, ...windows.map((w) => w.attack_edges)), [windows]);

  useEffect(() => {
    const el = box.current;
    if (!el) return undefined;
    const ro = new ResizeObserver(() => setWidth(el.clientWidth || 900));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // live and full: the conveyor moves the strip; otherwise it stands still (left-aligned until full, or a page)
  const conveyor = playing && following && full;
  useConveyor(track, { count: latest, unit, viewport: width, active: conveyor, nominalRate: Math.max(speed || 1, 1) });
  useLayoutEffect(() => {
    if (conveyor || !track.current) return;
    const right = !full ? null : following ? latest : Math.min(Math.max(end, first + perPage - 1), latest);
    const x = right == null ? -(first - 1) * unit : width - right * unit;
    track.current.style.transition = 'none';
    track.current.style.transform = `translateX(${x.toFixed(2)}px)`;
  });

  const page = (dir) => {
    const cur = following ? latest : end;
    const next = Math.max(first + perPage - 1, Math.min(latest, cur + dir * Math.max(1, Math.floor(perPage / 2))));
    setEnd(dir > 0 && next >= latest ? null : next);
  };
  const canBack = full && (following ? latest - perPage >= first : end - perPage >= first);
  const canForward = full && !following;

  // time labels under the bars, about every 110 px
  const step = Math.max(1, Math.round(110 / unit));
  const labels = windows.filter((w) => w.seen_at && w.batch % step === 0);

  return (
    <div className={`timeline${flash ? ' is-alert' : ''}${playing ? ' is-live' : ''}`}>
      <div className="tl-head small">
        <span className="tl-legend"><i className="tl-key normal" />All traffic <i className="tl-key attack" />Flagged as attack</span>
        <span className="tl-tools">
          {!following && <button className="btn btn-sm" onClick={() => setEnd(null)}>Back to live</button>}
          <span className="small muted">Batches</span>
          <span className="seg" role="group" aria-label="Batches shown">
            {ZOOM.map((z) => (
              <button key={z.key} type="button" aria-pressed={zoomKey === z.key} onClick={() => { setZoomKey(z.key); setEnd(null); }}>{z.label}</button>
            ))}
          </span>
        </span>
      </div>
      <div className="tl-row">
        <button type="button" className="tl-arrow" onClick={() => page(-1)} disabled={!canBack} aria-label="Earlier batches">◀</button>
        <div ref={box} className="tl-view" role="img"
          aria-label={`Traffic per batch: ${num(windows.length)} recent batches. The arrow buttons show earlier or later batches.`}>
          <div ref={track} className="tl-track" style={{ width: latest * unit, position: 'relative' }}>
            {windows.map((w) => {
              const high = w.high_confidence_edges ?? 0;
              const share = w.attack_edges ? Math.round((high / w.attack_edges) * 100) : 0;
              return (
                <span key={w.batch} className="tl-col"
                  style={{ width: bar, position: 'absolute', left: (w.batch - 1) * unit, top: 0, bottom: 18 }}
                  title={`${hms(w.seen_at)} · ${num(w.events)} edges, ${num(w.attack_edges)} flagged`}>
                  <span className="tl-normal" style={{ height: `${3 + ((w.events - w.attack_edges) / maxN) * 13}px` }} />
                  <span className="tl-attack" style={{
                    height: `${2 + (w.attack_edges / maxA) * 20}px`,
                    background: w.attack_edges && high ? `linear-gradient(to top, var(--sev-high) 0 ${share}%, var(--sev-medium) ${share}% 100%)` : undefined,
                  }} />
                </span>
              );
            })}
            <div className="tl-days">{labels.map((w) => <span key={w.batch} style={{ left: (w.batch - 1) * unit }}>{hms(w.seen_at)}</span>)}</div>
          </div>
        </div>
        <button type="button" className="tl-arrow" onClick={() => page(1)} disabled={!canForward} aria-label="Later batches">▶</button>
        {/* "Now" sits on the newest bar, at the right end of the strip */}
        {following && <span className={`tl-now${playing ? ' is-live' : ''}`} aria-hidden="true">Now</span>}
      </div>
      {flash && alert && <span className="tl-alert" role="status"><span aria-hidden="true">⚠</span> {alert.text}</span>}
    </div>
  );
}

/** "Next attack": skip to just before the next labelled attack in the data and keep playing (for a demo). */
function NextAttack() {
  const replay = useReplay();
  const { scenarios } = replay;
  const [kind, setKind] = useState('any');
  const [note, setNote] = useState(null);
  const run = async () => {
    const out = await replay.nextAttack(kind);
    if (out) {
      setNote(`${SCENARIO_LABEL[out.kind] ?? out.kind} traffic is coming in`);
      setTimeout(() => setNote(null), 6000);
    }
  };
  if (!scenarios.length) return null;
  return (
    <span className="scenario" title="Skips the quiet traffic to just before the next attack in the stream. The model still has to detect it on its own.">
      <select className="ctl" value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Attack type">
        {scenarios.map((s) => <option key={s.kind} value={s.kind}>{SCENARIO_LABEL[s.kind] ?? s.kind}</option>)}
      </select>
      <button className="btn btn-sm" onClick={run}>Next attack</button>
      {note && <span className="small demo-note" role="status">{note}</span>}
    </span>
  );
}

function SoundToggle() {
  const { muted, toggleMuted } = useReplay();
  const [unlocked, setUnlocked] = useState(soundUnlocked);
  useEffect(() => onSoundUnlock(setUnlocked), []);
  if (!muted && !unlocked) {
    // the browser blocks sound until the first click on the page: say so, and this click enables it
    return (
      <button type="button" className="btn btn-sm sound-toggle sound-locked" onClick={() => setTimeout(playAlert, 200)}
        title="Browsers only play sound after you click on the page">
        <span aria-hidden="true">🔈</span> Click to enable sound
      </button>
    );
  }
  return (
    <button type="button" className="btn btn-sm btn-ghost sound-toggle" onClick={toggleMuted} aria-pressed={!muted}
      title={muted ? 'Alert sound is off' : 'Alert sound is on: a new incident at or above your alert threshold plays a sound'}>
      <span aria-hidden="true">{muted ? '🔇' : '🔔'}</span> {muted ? 'Sound off' : 'Sound on'}
    </button>
  );
}

/** Live feed controls and the traffic strip (Overview). */
export default function ReplayBar() {
  const replay = useReplay();
  const { data, playing, speed, speeds } = replay;
  const status = statusOf({ playing });
  const windows = useMemo(() => [...(data?.windows ?? [])].filter((w) => w.batch != null).sort((a, b) => a.batch - b.batch), [data]);
  const latest = data?.replay?.batch ?? (windows.length ? windows[windows.length - 1].batch : 0);

  return (
    <section className="replay" aria-label="Live detection">
      <div className="replay-controls">
        <button className="btn btn-primary" onClick={replay.togglePlay}
          aria-label={playing ? 'Pause the live feed' : 'Start the live feed'}>
          {playing ? <PauseIcon /> : <PlayIcon />}{playing ? 'Pause' : 'Start'}
        </button>
        <label className="replay-speed">
          <span className="muted">Speed</span>
          <select className="ctl" value={speed} onChange={(e) => replay.setSpeed(Number(e.target.value))}>
            {speeds.map((s) => <option key={s} value={s}>{SPEED_LABEL[s] ?? `×${s}`}</option>)}
          </select>
        </label>
        <div className="replay-clock" aria-live="off">
          <span className={`live-status live-${status.tone}`}><span className="dot" />{status.text}</span>
          <strong><LiveClock /></strong>
        </div>
        <div className="replay-right">
          <NextAttack />
          <SoundToggle />
        </div>
      </div>

      {windows.length > 0 && (
        <Timeline windows={windows} latest={latest} playing={playing} speed={speed} alert={replay.alert} />
      )}
    </section>
  );
}

/** One-line live status for the other analyst pages: the status, the current time, the alert sound and Start / Pause.
    Not shown to admins: their pages are about the system, not the live feed. */
export function ReplayStrip() {
  const { playing, togglePlay } = useReplay();
  const { role } = useAuth();
  if (role === 'admin') return null;
  const status = statusOf({ playing });
  return (
    <section className="replay replay-strip" aria-label="Detection status">
      <span className={`live-status live-${status.tone}`}><span className="dot" /><strong>{status.text}</strong></span>
      <span className="muted"><LiveClock /></span>
      <span style={{ flex: 1 }} />
      <SoundToggle />
      <button className="btn btn-sm" onClick={togglePlay}>{playing ? 'Pause' : 'Start'}</button>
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
