import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { api } from '../api/client.js';
import { ReplayStrip } from '../components/ReplayBar.jsx';
import { useReplay } from '../state/ReplayContext.jsx';
import { dateTime, num, prob } from '../utils/format.js';
import { STATUSES, STATUS_LABEL, byPriority } from '../utils/incidents.js';

// GET/POST /reports. A report is a saved snapshot of the chosen incidents (see backend app/reports.py).
const MAX_INCIDENTS = 20;
const TYPE_LABEL = { incident: 'Incident report', summary: 'Summary report' };

/** Generate a report and open it; used here, on an incident and for selected incidents in the list. */
export async function generateReport(navigate, body) {
  const report = await api.createReport(body);
  navigate(`/reports/${report.report_id}`);
  return report;
}

function NewReport() {
  const { incidents } = useReplay();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [type, setType] = useState(params.get('type') === 'summary' ? 'summary' : 'incident');
  const [picked, setPicked] = useState(() => (params.get('ids') || '').split(',').filter(Boolean));
  const [scope, setScope] = useState('all');           // summary: all incidents, or chosen statuses
  const [statuses, setStatuses] = useState(['new', 'confirmed', 'investigating']);
  const [title, setTitle] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState('');

  const ranked = useMemo(() => [...incidents].sort(byPriority), [incidents]);
  const shown = ranked.filter((i) => !filter.trim() || `${i.incident_id} ${i.source_ip} ${i.technique_id} ${i.technique_name}`
    .toLowerCase().includes(filter.trim().toLowerCase())).slice(0, 200);
  const toggle = (id) => setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : p.length >= MAX_INCIDENTS ? p : [...p, id]));
  // "Select all" takes the shown (filtered) incidents in ranked order, up to the limit; unticking clears them
  const shownIds = shown.map((i) => i.incident_id);
  const allShown = shownIds.length > 0 && shownIds.slice(0, MAX_INCIDENTS).every((id) => picked.includes(id));
  const toggleAll = () => setPicked((p) => (allShown
    ? p.filter((id) => !shownIds.includes(id))
    : [...p, ...shownIds.filter((id) => !p.includes(id))].slice(0, MAX_INCIDENTS)));
  const toggleStatus = (s) => setStatuses((p) => (p.includes(s) ? p.filter((x) => x !== s) : [...p, s]));

  const ready = type === 'incident' ? picked.length > 0 : scope === 'all' || statuses.length > 0;
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const body = type === 'incident'
        ? { type, incident_ids: picked }
        : { type, ...(picked.length ? { incident_ids: picked } : {}), ...(scope === 'status' ? { statuses } : {}) };
      await generateReport(navigate, { ...body, ...(title.trim() ? { title: title.trim() } : {}) });
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  };

  return (
    <section className="panel">
      <div className="panel-head"><h2>New report</h2><span className="small muted">Saved as a snapshot: later edits to the incidents do not change it</span></div>
      <div className="panel-body report-form">
        <div className="seg" role="group" aria-label="Report type">
          <button type="button" aria-pressed={type === 'incident'} onClick={() => setType('incident')}>Incident report</button>
          <button type="button" aria-pressed={type === 'summary'} onClick={() => setType('summary')}>Summary report</button>
        </div>
        <p className="small muted" style={{ margin: 0 }}>
          {type === 'incident'
            ? `One section per incident (up to ${MAX_INCIDENTS}): detection evidence, the cited explanation and its sources, the knowledge-graph context, mitigations, the analyst's activity and chat, and every model's prediction.`
            : 'Counts by status, technique, tactic and source, the most active sources, mitigations applied and a short overview, over the chosen incidents or all of them.'}
        </p>
        {type === 'summary' && (
          <div className="report-scope">
            <label><input type="radio" name="scope" checked={scope === 'all'} onChange={() => setScope('all')} /> {picked.length ? `The ${picked.length} selected incidents` : `All incidents of the live model (${num(incidents.length)})`}</label>
            <label><input type="radio" name="scope" checked={scope === 'status'} onChange={() => setScope('status')} /> Only these statuses:</label>
            <div className="report-statuses">
              {STATUSES.map((s) => (
                <label key={s} className="small"><input type="checkbox" disabled={scope !== 'status'} checked={statuses.includes(s)} onChange={() => toggleStatus(s)} /> {STATUS_LABEL[s]}</label>
              ))}
            </div>
          </div>
        )}
        {type === 'incident' && (
          <div className="report-pick">
            <input className="ctl" placeholder="Filter by ID, IP or technique" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter incidents" />
            <div className="report-pick-bar">
              <label className="small">
                <input type="checkbox" checked={allShown} onChange={toggleAll} disabled={shownIds.length === 0} />{' '}
                {allShown ? 'Clear selection' : `Select all${filter.trim() ? ' shown' : ''} (${shownIds.length})`}
              </label>
              {shownIds.length > MAX_INCIDENTS && !allShown && (
                <span className="small muted">Takes the first {MAX_INCIDENTS} in list order</span>
              )}
              <span className="small muted">{picked.length} of {MAX_INCIDENTS} chosen{picked.length ? `: ${picked.join(', ')}` : ''}</span>
            </div>
            <div className="report-pick-list">
              {shown.length === 0 && <p className="small muted" style={{ margin: 8 }}>No incidents yet. Start the replay on the Overview.</p>}
              {shown.map((i) => (
                <label key={i.incident_id} className="report-pick-row">
                  <input type="checkbox" checked={picked.includes(i.incident_id)} onChange={() => toggle(i.incident_id)}
                    disabled={!picked.includes(i.incident_id) && picked.length >= MAX_INCIDENTS} />
                  <span className="mono">{i.incident_id}</span>
                  <span>{i.technique_name || i.technique_id}</span>
                  <span className="mono small muted">{i.source_ip}</span>
                  <span className="mono small">p {prob(i.max_attack_probability)}</span>
                  <span className="small muted">{STATUS_LABEL[i.status]}</span>
                </label>
              ))}
            </div>
          </div>
        )}
        <label className="login-field" style={{ maxWidth: 480 }}>
          <span>Title (optional)</span>
          <input className="ctl" maxLength={120} value={title} onChange={(e) => setTitle(e.target.value)} placeholder={type === 'incident' ? 'e.g. Brute force on 143.88.12.12' : 'e.g. Shift report, 1 March'} />
        </label>
        <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
          <button className="btn btn-primary" disabled={!ready || busy} onClick={submit}>{busy ? 'Generating…' : 'Generate report'}</button>
          {busy && type === 'incident' && <span className="small muted">Waiting for explanations that are still being written (up to about 25 s)…</span>}
          {error && <span className="small" style={{ color: 'var(--sev-high)' }} role="alert">{error}</span>}
        </div>
      </div>
    </section>
  );
}

function SavedReports() {
  const [reports, setReports] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => { api.reports().then((r) => setReports(r.reports)).catch((e) => setError(e.message)); }, []);
  return (
    <section className="panel">
      <div className="panel-head"><h2>Saved reports</h2><span className="small muted">Newest first</span></div>
      {error && <p className="empty">{error}</p>}
      {reports && reports.length === 0 && <p className="empty">No reports yet.</p>}
      {reports && reports.length > 0 && (
        <div className="table-scroll">
          <table className="report-table">
            <thead><tr><th>Report</th><th>Title</th><th>Type</th><th>Incidents</th><th>Model</th><th>Created (UTC)</th></tr></thead>
            <tbody>
              {reports.map((r) => (
                <tr key={r.report_id}>
                  <td><Link className="mono" to={`/reports/${r.report_id}`}>{r.report_id}</Link></td>
                  <td><Link to={`/reports/${r.report_id}`}>{r.title}</Link></td>
                  <td>{TYPE_LABEL[r.type]}{r.kind && (
                    <span className={`tag${r.kind === 'final' && !r.superseded_by ? ' tag-final' : ''}`} style={{ marginLeft: 6 }}
                      title={r.superseded_by ? `Replaced by ${r.superseded_by}` : undefined}>
                      {r.superseded_by ? 'Superseded' : r.kind === 'final' ? `Final${r.version > 1 ? ` v${r.version}` : ''}` : 'Draft'}
                    </span>
                  )}</td>
                  <td className="mono">{num(r.incident_count)}</td>
                  <td>{r.model}</td>
                  <td className="small">{dateTime(r.created_at)}{r.created_by ? ` · ${r.created_by}` : ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export default function Reports() {
  return (
    <>
      <ReplayStrip />
      <div className="page">
        <header className="page-head">
          <div>
            <h1>Reports</h1>
            <p>Printable investigation and summary reports, saved as snapshots of the incident data.</p>
          </div>
        </header>
        <NewReport />
        <SavedReports />
      </div>
    </>
  );
}
