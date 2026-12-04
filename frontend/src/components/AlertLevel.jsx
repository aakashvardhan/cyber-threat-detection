import { useEffect, useState } from 'react';
import { api } from '../api/client.js';
import { useReplay } from '../state/ReplayContext.jsx';
import { dateTime } from '../utils/format.js';

/** Your alert threshold (My account): unresolved incidents at or above it count as high-confidence for you, and a new
    one plays the alert sound. Saved on your account; other analysts keep theirs. Detection does not change. */
export default function AlertLevel() {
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
      setMessage(`Saved: your alert threshold is ${s.high_confidence.toFixed(2)}.`);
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
    <section className="panel settings-panel" aria-label="Alert threshold">
      <div className="panel-head">
        <h2>Alert threshold</h2>
        <span className="small muted">New incidents at or above it alert you (sound and red counts). Only for you; detection does not change.</span>
      </div>
      <div className="panel-body settings-body">
        <label className="settings-slider">
          <span className="small muted">Alert at attack probability</span>
          <input type="range" min={lo} max={hi} step={0.01} value={value} disabled={saving}
            onChange={(e) => setValue(Number(e.target.value))} aria-label="Alert threshold" />
          <input type="number" className="ctl" min={lo} max={hi} step={0.01} value={value} disabled={saving}
            onChange={(e) => setValue(Math.min(hi, Math.max(lo, Number(e.target.value) || lo)))} aria-label="Alert threshold value" />
        </label>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          <button className="btn btn-primary" disabled={value === saved.high_confidence || saving} onClick={() => save(value)}>Save</button>
          <button className="btn" disabled={saving || saved.high_confidence === saved.default_high_confidence}
            onClick={() => save(saved.default_high_confidence)}>Reset to {saved.default_high_confidence.toFixed(2)}</button>
          <span className="small muted">{would} of {open.length} unresolved incidents at {value.toFixed(2)}.</span>
          {message && <span className="small" role="status">{message}</span>}
          {error && <span className="small warn-text" role="alert">{error}</span>}
        </div>
        {saved.updated_at && <p className="small muted" style={{ margin: 0 }}>{saved.personal ? 'You changed it' : 'Console default, last changed'} {dateTime(saved.updated_at)}{!saved.personal && saved.updated_by ? ` by ${saved.updated_by}` : ''}.</p>}
      </div>
    </section>
  );
}

