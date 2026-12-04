import { Fragment, useCallback, useEffect, useMemo, useState } from 'react';
import { api } from '../api/client.js';
import Modal from '../components/Modal.jsx';
import { ReplayStrip } from '../components/ReplayBar.jsx';
import { MODELS, ModelLogo, ORDER, modelInfo } from '../models/catalog.jsx';
import { useReplay } from '../state/ReplayContext.jsx';
import { dateTime } from '../utils/format.js';

// Models page: the six detection models as cards (the live one glows in the middle), the chosen model's details,
// the comparison on the full test split (metrics.json "full_split") and the alert level (GET/PUT /settings).

const COLS = [
  ['binary_f1', 'Binary F1'], ['binary_micro_f1', 'Binary micro-F1'], ['binary_macro_f1', 'Binary macro-F1'], ['pr_auc', 'PR-AUC'],
  ['tactic_micro_f1', 'Tactic micro-F1'], ['tactic_macro_f1', 'Tactic macro-F1'],
  ['technique_micro_f1', 'Technique micro-F1'], ['technique_macro_f1', 'Technique macro-F1'],
];
const ABLATION = 'GraphRAG retrieval only';
const f3 = (v) => (v == null ? 'NA' : Number(v).toFixed(3));

function useMetrics() {
  const [metrics, setMetrics] = useState(null);
  useEffect(() => { api.metrics().then(setMetrics).catch(() => setMetrics({ models: [] })); }, []);
  return metrics;
}

// ---- the card fan: the chosen card in front, the others behind it on both sides ----
function CardFan({ ids, models, center, onCenter }) {
  const n = ids.length;
  const rel = (k) => { let d = (k - center + n) % n; if (d > n / 2) d -= n; return d; };
  const onKey = (e) => {
    if (e.key === 'ArrowLeft') { e.preventDefault(); onCenter((center - 1 + n) % n); }
    if (e.key === 'ArrowRight') { e.preventDefault(); onCenter((center + 1) % n); }
  };
  return (
    <div className="fan" tabIndex={0} onKeyDown={onKey} role="listbox" aria-label="Detection models. Use the left and right arrow keys to browse."
      aria-activedescendant={`model-card-${ids[center]}`}>
      <div className="fan-stage">
        {ids.map((id, k) => {
          const m = models[id];
          const info = modelInfo(id, m?.name);
          const d = rel(k);
          const a = Math.abs(d);
          const hidden = a > 2;
          return (
            <button key={id} id={`model-card-${id}`} type="button" role="option" aria-selected={d === 0}
              className={`fan-card${d === 0 ? ' is-center' : ''}${m?.active ? ' is-live' : ''}`}
              style={{
                transform: `translateX(${d * 165}px) translateZ(${-a * 170}px) rotateY(${-d * 26}deg)`,
                zIndex: 10 - a, opacity: hidden ? 0 : 1 - a * 0.2,
                filter: d === 0 ? 'none' : `brightness(${1 - a * 0.22}) saturate(0.75)`,
                pointerEvents: hidden ? 'none' : 'auto',
              }}
              tabIndex={-1} onClick={() => onCenter(k)}>
              <span className={`fan-badge${m?.active ? ' is-live' : m?.live ? ' is-ready' : ''}`}>
                {m?.active ? 'In use' : m?.live ? (m.available ? 'Live' : 'Not installed') : 'Offline'}
              </span>
              <span className="fan-logo"><ModelLogo icon={info.icon} size={30} /></span>
              {info.no && <span className="fan-no">MODEL {info.no}</span>}
              <span className="fan-name">{info.name}</span>
              <span className="fan-kind">{info.kind}</span>
              <span className="fan-short">{info.short}</span>
            </button>
          );
        })}
      </div>
      <div className="fan-nav">
        <button className="btn btn-sm" onClick={() => onCenter((center - 1 + n) % n)} aria-label="Previous model">‹</button>
        <span className="fan-dots" aria-hidden="true">{ids.map((id, k) => <i key={id} className={k === center ? 'on' : ''} />)}</span>
        <button className="btn btn-sm" onClick={() => onCenter((center + 1) % n)} aria-label="Next model">›</button>
      </div>
    </div>
  );
}

// ---- details of the chosen model ----
function Details({ id, model, scores, onUse, busy }) {
  const info = modelInfo(id, model?.name);
  const tiles = [['binary_f1', 'Binary F1'], ['pr_auc', 'PR-AUC'], ['tactic_micro_f1', 'Tactic micro-F1'], ['technique_micro_f1', 'Technique micro-F1']];
  return (
    <section className="panel model-detail" aria-label={`${info.name} details`}>
      <div className="model-detail-head">
        <span className="fan-logo small"><ModelLogo icon={info.icon} size={24} /></span>
        <div style={{ flex: 1, minWidth: 0 }}>
          <h2 style={{ margin: 0 }}>{info.no ? `Model ${info.no} · ` : ''}{info.name}</h2>
          <span className="small muted">{info.kind} · {info.short}</span>
        </div>
        {model?.active ? <span className="tag tag-live">Live model</span>
          : model?.live ? (
            <button className="btn btn-primary" onClick={onUse} disabled={!model.available || busy}>
              {model.available ? 'Use as live model' : 'Not installed'}
            </button>
          ) : <span className="tag">Offline only</span>}
      </div>
      {scores && (
        <div className="model-tiles">
          {tiles.map(([k, l]) => <div key={k}><span>{l}</span><b>{f3(scores[k])}</b></div>)}
        </div>
      )}
      <dl className="model-facts">
        <dt>Base model</dt><dd>{info.base}</dd>
        {info.input && <><dt>Input</dt><dd>{info.input}</dd></>}
        {info.trainedOn && <><dt>Trained on</dt><dd>{info.trainedOn}</dd></>}
        {info.params.map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd>{v}</dd></Fragment>)}
        <dt>Runs</dt><dd>{model?.live ? 'Live in the console, on CPU, every window' : 'Offline; its predictions are on each incident\'s Research tab'}</dd>
      </dl>
      {info.pending && <p className="small muted" style={{ margin: 0 }}>{info.pending}.</p>}
    </section>
  );
}

// ---- comparison on the full test split ----
function Comparison({ metrics, chosen }) {
  const byName = Object.fromEntries((metrics?.models ?? []).filter((m) => m.full_split).map((m) => [m.model, m.full_split]));
  const rows = [...ORDER.map((id) => ({ id, label: `${MODELS[id].no} · ${MODELS[id].name}`, s: byName[MODELS[id].metrics] })),
    { id: 'ablation', label: 'GraphRAG retrieval only', s: byName[ABLATION] }].filter((r) => r.s);
  if (!rows.length) return null;
  const best = Object.fromEntries(COLS.map(([k]) => [k, Math.max(...rows.filter((r) => r.id !== 'ablation').map((r) => r.s[k] ?? -1))]));
  const notes = [...new Set(rows.map((r) => r.s.note).filter(Boolean))];   // one mark per distinct note
  const mark = (r) => (r.s.note ? '*'.repeat(notes.indexOf(r.s.note) + 1) : '');
  return (
    <section className="panel" aria-label="Evaluation on the full test split">
      <div className="panel-head">
        <h2>Evaluation · full test split</h2>
        <span className="small muted">69,161 edges · best in blue</span>
      </div>
      <div className="panel-body" style={{ overflowX: 'auto' }}>
        <table className="eval-table compare">
          <thead><tr><th scope="col">Model</th>{COLS.map(([, l]) => <th key={l} className="num">{l}</th>)}</tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id} className={`${r.id === chosen ? 'is-chosen' : ''}${r.id === 'ablation' ? ' is-ablation' : ''}`}>
                <th scope="row">{r.label}{mark(r)}</th>
                {COLS.map(([k]) => (
                  <td key={k} className={`num mono${r.id !== 'ablation' && r.s[k] != null && r.s[k] === best[k] ? ' best' : ''}`}>{f3(r.s[k])}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        {notes.length > 0 && (
          <div className="small muted compare-notes">
            {notes.map((n, i) => <div key={n}>{'*'.repeat(i + 1)} {n}</div>)}
          </div>
        )}
      </div>
    </section>
  );
}

// ---- alert level (the high-confidence level; was the Settings page) ----
function AlertLevel() {
  const { data, refresh } = useReplay();
  const [saved, setSaved] = useState(null);
  const [value, setValue] = useState(null);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => { api.settings().then((s) => { setSaved(s); setValue(s.high_confidence); }).catch((e) => setError(e.message)); }, []);
  const save = async (next) => {
    setSaving(true); setMessage(null);
    try {
      const s = await api.saveSettings({ high_confidence: next });
      setSaved(s); setValue(s.high_confidence);
      await refresh();
      setMessage(`Saved: high-confidence at ${s.high_confidence.toFixed(2)}.`);
      setError(null);
    } catch (e) {
      setError(e.message);
    } finally {
      setSaving(false);
    }
  };
  if (error && !saved) return <section className="panel empty" role="alert">{error}</section>;
  if (!saved) return null;
  const [lo, hi] = saved.high_confidence_range ?? [0.5, 0.98];
  const open = (data?.incidents ?? []).filter((i) => !['contained', 'closed', 'dismissed'].includes(i.status));
  const would = open.filter((i) => (i.severity ? i.severity === 'high' : i.max_attack_probability >= value)).length;
  return (
    <section className="panel settings-panel" aria-label="Alert level">
      <div className="panel-head">
        <h2>Alert level</h2>
        <span className="small muted">Unresolved incidents at or above it count as high-confidence. Detection does not change.</span>
      </div>
      <div className="panel-body settings-body">
        <label className="settings-slider">
          <span className="small muted">High-confidence at</span>
          <input type="range" min={lo} max={hi} step={0.01} value={value} disabled={saving}
            onChange={(e) => setValue(Number(e.target.value))} aria-label="High-confidence level" />
          <input type="number" className="ctl" min={lo} max={hi} step={0.01} value={value} disabled={saving}
            onChange={(e) => setValue(Math.min(hi, Math.max(lo, Number(e.target.value) || lo)))} aria-label="High-confidence level value" />
        </label>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          <button className="btn btn-primary" disabled={value === saved.high_confidence || saving} onClick={() => save(value)}>Save</button>
          <button className="btn" disabled={saving || saved.high_confidence === saved.default_high_confidence}
            onClick={() => save(saved.default_high_confidence)}>Reset to {saved.default_high_confidence.toFixed(2)}</button>
          <span className="small muted">{would} of {open.length} unresolved incidents at {value.toFixed(2)}.</span>
          {message && <span className="small" role="status">{message}</span>}
          {error && <span className="small warn-text" role="alert">{error}</span>}
        </div>
        {saved.updated_at && <p className="small muted" style={{ margin: 0 }}>Last changed {dateTime(saved.updated_at)}{saved.updated_by ? ` by ${saved.updated_by}` : ''}.</p>}
      </div>
    </section>
  );
}

function sourceText(r) {
  if (!r?.window_count) return null;
  const my = (iso) => new Date(iso).toLocaleDateString('en-US', { month: 'short', year: 'numeric', timeZone: 'UTC' });
  return `Traffic: ${r.window_count.toLocaleString('en-US')} held-out test windows from the UWF-ZeekData24 captures`
    + `${r.first_window_start ? ` (${my(r.first_window_start)} to ${my(r.last_window_start)})` : ''}, never seen in training.`;
}

export default function Models() {
  const { data, switchModel, notify } = useReplay();
  const metrics = useMetrics();
  const [list, setList] = useState(null);
  const [center, setCenter] = useState(null);
  const [confirm, setConfirm] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const load = useCallback(() => api.models().then((r) => { setList(r); return r; }).catch((e) => setError(e.message)), []);
  useEffect(() => { load(); }, [load, data?.primary_model]);

  const byId = useMemo(() => Object.fromEntries((list?.models ?? []).map((m) => [m.id, m])), [list]);
  const ids = useMemo(() => {
    const known = ORDER.filter((id) => byId[id]);
    const extra = Object.keys(byId).filter((id) => !ORDER.includes(id));
    return [...extra, ...known];
  }, [byId]);
  useEffect(() => {
    if (center == null && list) setCenter(Math.max(0, ids.indexOf(list.active)));
  }, [list, ids, center]);

  const chosen = ids[center ?? 0];
  const model = byId[chosen];
  const scores = (metrics?.models ?? []).find((m) => m.model === modelInfo(chosen).metrics)?.full_split;

  const doSwitch = async () => {
    const name = modelInfo(confirm).name;
    setBusy(true); setError(null);
    try {
      await switchModel(confirm);
      await load();
      setConfirm(null);
      notify(`Live model changed to ${name}`);
    } catch (e) {
      setError(e.message);
      setConfirm(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <ReplayStrip />
      <div className="page">
        <header className="page-head">
          <div>
            <h1>Models</h1>
            <p>Choose the live detection model and compare all six on the full test split.</p>
          </div>
        </header>
        {error && <section className="panel empty" role="alert">{error}</section>}
        {list && center != null && (
          <>
            <CardFan ids={ids} models={byId} center={center} onCenter={setCenter} />
            <Details id={chosen} model={model} scores={scores} busy={busy} onUse={() => setConfirm(chosen)} />
          </>
        )}
        <Comparison metrics={metrics} chosen={chosen} />
        <AlertLevel />
        {sourceText(data?.replay) && <p className="small muted" style={{ margin: '4px 0 0' }}>{sourceText(data.replay)}</p>}
      </div>
      {confirm && (
        <Modal title="Change the live model?" onClose={() => !busy && setConfirm(null)}
          footer={(
            <>
              <button className="btn" onClick={() => setConfirm(null)} disabled={busy}>Cancel</button>
              <button className="btn btn-primary" onClick={doSwitch} disabled={busy}>{busy ? 'Switching…' : 'Switch'}</button>
            </>
          )}>
          <p style={{ margin: 0 }}>
            Switch the live model to <strong>{modelInfo(confirm).name}</strong>? Detection resets: the current incidents are cleared
            and the feed starts again from the first window.
          </p>
        </Modal>
      )}
    </>
  );
}
