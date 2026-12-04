import { useCallback, useEffect, useState } from 'react';
import { api } from '../api/client.js';
import { ErrorNote } from '../components/badges.jsx';
import { dateTime } from '../utils/format.js';

// Admins: is every part of the system working (GET /system). The live feed itself is the analysts' (Overview).

const TONE = { ok: 'var(--ok)', degraded: 'var(--sev-medium)', stopped: 'var(--sev-medium)', off: 'var(--muted)', error: 'var(--sev-high)' };
const WORD = { ok: 'Working', degraded: 'Degraded', stopped: 'Stopped', off: 'Off', error: 'Error' };
const REFRESH_MS = 10000;

export default function SystemStatus() {
  const [status, setStatus] = useState(null);
  const [error, setError] = useState(null);

  const load = useCallback(() => api.system().then((s) => { setStatus(s); setError(null); }).catch((e) => setError(e.message)), []);
  useEffect(() => {
    load();
    const t = setInterval(load, REFRESH_MS);
    return () => clearInterval(t);
  }, [load]);

  const problems = (status?.components ?? []).filter((c) => c.status !== 'ok').length;

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>System status</h1>
          <p>Every part of the console and whether it is working. Refreshes every 10 seconds.</p>
        </div>
        <button className="btn btn-sm" onClick={load}>Check now</button>
      </header>
      <ErrorNote message={error} onRetry={load} />

      {status && (
        <section className="panel" aria-label="Components">
          <div className="panel-head">
            <h2>{problems ? `${problems} part${problems === 1 ? '' : 's'} need attention` : 'All parts are working'}</h2>
            <span className="small muted">Checked {dateTime(status.checked_at)}</span>
          </div>
          <div className="panel-body sys-grid">
            {status.components.map((c) => (
              <div key={c.name} className="sys-card">
                <span className="sys-dot" style={{ background: TONE[c.status] ?? 'var(--muted)' }} aria-hidden="true" />
                <span className="sys-name">{c.name}</span>
                <span className="sys-state" style={{ color: TONE[c.status] }}>{WORD[c.status] ?? c.status}</span>
                {c.detail && <span className="small muted sys-detail">{c.detail}</span>}
              </div>
            ))}
          </div>
        </section>
      )}

    </div>
  );
}
