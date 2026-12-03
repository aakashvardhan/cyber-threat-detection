import { evidenceLabel } from '../utils/evidence.js';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api } from '../api/client.js';
import { ErrorNote, SeverityChip } from '../components/badges.jsx';
import EvidenceFunnel from '../components/EvidenceFunnel.jsx';
import WindowGraph from '../components/WindowGraph.jsx';
import KnowledgeGraph from '../components/KnowledgeGraph.jsx';
import IncidentChat from '../components/IncidentChat.jsx';
import Modal from '../components/Modal.jsx';
import { WarnTriangle } from '../components/icons.jsx';
import { fullName } from '../models/catalog.jsx';
import { useReplay } from '../state/ReplayContext.jsx';
import { downloadPdf, ReportDocument } from './ReportView.jsx';
import { bytes, dateTime, hhmm, num, pct, plural, prob, service, shortDate, timeSpan } from '../utils/format.js';
import { byPriority, STATUSES, STATUS_LABEL, techniqueOf } from '../utils/incidents.js';

// Incident detail. Three tabs: Attack and explanation (what happened and why it was flagged), Model analysis (the
// live model's own reasoning, then the other models) and Response, which opens once the analyst confirms the
// attack. The response workflow (app/workflow.py on the backend): confirm -> choose mitigations and describe what
// was done -> contained -> close with a conclusion, which writes the final report.

const POLL_MS = 2000;
const EDGE_PAGE = 10;
const SOURCE_LABEL = { mitre: 'MITRE', graph: 'Knowledge graph', procedure: 'Procedure', cti: 'CTI-HAL', cve: 'CVE' };
const LEVEL_LABEL = { tactic: 'Tactic fallback', procedure: 'Procedure', path: 'Relations', community: 'Community', history: 'Log context' };
const TABS = [['attack', 'Attack and explanation'], ['model', 'Model analysis'], ['response', 'Response']];
const OLD_TAB = { triage: 'attack', research: 'model' };
const DISMISS_REASONS = ['Known benign activity', 'Authorized test', 'Duplicate', 'Other'];
const STAGES = [['triage', 'Triage', ['new']], ['response', 'Response', ['confirmed', 'investigating']],
  ['contained', 'Contained', ['contained']], ['closed', 'Closed', ['closed']]];
const RESPONSE_OPEN = (s) => !['new', 'dismissed'].includes(s);

/** A note the analyst wrote while responding (step 2 of the response). */
const responseNotes = (inc) => (inc.activity || []).filter((a) => a.note && !a.report_id && ['confirmed', 'investigating'].includes(a.status));

export default function IncidentDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { data: replayData, incidents, refresh: refreshList, notify } = useReplay();
  const primaryModel = replayData?.primary_model ?? 'GraphSAGE';
  const [inc, setInc] = useState(null);
  const [loadError, setLoadError] = useState(null);
  const [actionError, setActionError] = useState(null);
  const [saving, setSaving] = useState(false);
  const [reporting, setReporting] = useState(false);
  const [dialog, setDialog] = useState(null);           // 'dismiss' | 'close' | 'correct'
  const [chatOpen, setChatOpen] = useState(false);
  const [asked, setAsked] = useState(0);
  const mx = useModelExplanation(id, inc?.edge_count);
  // The tab lives in the URL, so a refresh or a shared link opens the same tab.
  const [params, setParams] = useSearchParams();
  const raw = OLD_TAB[params.get('tab')] ?? params.get('tab');
  const tab = TABS.some(([k]) => k === raw) ? raw : 'attack';
  const setTab = (k) => setParams(k === 'attack' ? {} : { tab: k }, { replace: true });

  const load = useCallback(async (opts) => {
    try {
      const next = await api.getIncident(id, opts);
      setInc(next);
      setLoadError(null);
      return next;
    } catch (e) {
      setLoadError(e.status === 404 ? `${id} doesn't exist. The backend may have restarted, which clears incidents.` : e.message);
      return null;
    }
  }, [id]);

  useEffect(() => { setInc(null); setDialog(null); load(); }, [load]);

  // The explanation is written in the background; poll until it is ready.
  useEffect(() => {
    if (inc?.explanation?.status !== 'generating') return undefined;
    const t = setTimeout(load, POLL_MS);
    return () => clearTimeout(t);
  }, [inc, load]);

  // A final report still being written after its dialog was closed: say so in the corner when it is ready.
  const waiting = inc?.status === 'closed' && !inc.final_report_id && dialog !== 'close';
  useEffect(() => {
    if (!waiting) return undefined;
    let alive = true, timer;
    const poll = () => api.finalReport(id).then((r) => {
      if (!alive) return;
      if (r.status === 'ready') {
        notify(`Final report ${r.report_id} is ready`, { to: `/reports/${r.report_id}`, action: 'Download' });
        load();
      } else if (r.status === 'writing') timer = setTimeout(poll, 1500);
    }).catch(() => {});
    poll();
    return () => { alive = false; clearTimeout(timer); };
  }, [waiting, id, load, notify]);

  // Previous / next in the same order as the incident list.
  const order = useMemo(() => [...incidents].sort(byPriority).map((i) => i.incident_id), [incidents]);
  const pos = order.indexOf(id);

  async function update(change) {
    setSaving(true);
    setActionError(null);
    try {
      await api.updateIncident(id, change);
      await Promise.all([load(), refreshList()]);
      return true;
    } catch (e) {
      setActionError(e.message);
      return false;
    } finally {
      setSaving(false);
    }
  }

  if (loadError) {
    return <div className="page"><Breadcrumb id={id} /><ErrorNote message={loadError} onRetry={() => load()} /></div>;
  }
  if (!inc) return <div className="page"><Breadcrumb id={id} /><p className="muted">Loading {id}…</p></div>;

  const technique = techniqueOf(inc);
  const responseOpen = RESPONSE_OPEN(inc.status);
  const confirm = async () => { if (await update({ status: 'investigating' })) setTab('response'); };

  return (
    <div className={chatOpen ? 'with-drawer' : ''}>
      <section className="detail-head" aria-label="Incident summary and actions">
        <div className="detail-top">
          <Breadcrumb id={id} />
          <div style={{ display: 'flex', gap: 8 }}>
            {inc.final_report_id
              ? <Link className="btn btn-sm" to={`/reports/${inc.final_report_id}`}>View final report</Link>
              : (
                <button className="btn btn-sm" disabled={reporting} title="Save a draft report of this incident as it is now"
                  onClick={async () => {
                    setReporting(true);
                    try { const r = await api.createReport({ type: 'incident', incident_ids: [id] }); navigate(`/reports/${r.report_id}`); }
                    catch (e) { setActionError(e.message); setReporting(false); }
                  }}>{reporting ? 'Generating report…' : 'Generate report'}</button>
              )}
            <button className="btn btn-sm" disabled={pos <= 0} onClick={() => navigate(`/incidents/${order[pos - 1]}`)}>Previous</button>
            <button className="btn btn-sm" disabled={pos < 0 || pos >= order.length - 1} onClick={() => navigate(`/incidents/${order[pos + 1]}`)}>Next</button>
          </div>
        </div>
        <div className="detail-main">
          <div style={{ minWidth: 0 }}>
            <h1>{inc.technique_name}</h1>
            <p className="muted" style={{ marginTop: 6 }}>
              From <span className="mono" style={{ color: 'var(--text)' }}>{inc.source_ip}</span> to {plural(inc.target_count, 'host')}
              <span className="sep">{plural(inc.edge_count, 'edge')}</span>
              <span className="sep">{timeSpan(inc.first_seen, inc.last_seen)}</span>
            </p>
            <div className="chips">
              {inc.verdict === 'attack'
                ? <span className="sev sev-high"><WarnTriangle fill="var(--on-accent)" on="var(--sev-high)" />Attack</span>
                : <span className="sev sev-low">Normal</span>}
              <span className="tag">Attack probability <strong className="mono">{prob(inc.max_attack_probability)}</strong></span>
              <SeverityChip severity={inc.severity} long />
              <span className="tag" title="Borderline means the attack probability is within 0.10 of the model threshold">Model confidence <strong className={inc.low_confidence ? 'warn-text' : ''}>{inc.low_confidence ? 'borderline' : 'clear'}</strong></span>
            </div>
          </div>
          <div className="detail-actions">
            <label className="status" style={{ gap: 8 }}>
              <span className="muted">Technique</span>
              <select className="ctl" value={technique} disabled={saving}
                onChange={(e) => update({ technique_override: e.target.value === inc.technique_id ? null : e.target.value })}>
                {inc.mitre_candidates.map((c) => (
                  <option key={c.technique_id} value={c.technique_id}>{c.technique_id} {c.technique_id === inc.technique_id ? '(model)' : `(${prob(c.confidence)})`}</option>
                ))}
                {!inc.mitre_candidates.some((c) => c.technique_id === technique) && <option value={technique}>{technique} (analyst)</option>}
              </select>
            </label>
            <ol className="stepper stepper-ro" aria-label="Status">
              {inc.status === 'dismissed'
                ? <li className="is-current" aria-current="step">Dismissed</li>
                : STAGES.map(([k, label], i) => {
                  const at = STAGES.findIndex(([, , ss]) => ss.includes(inc.status));
                  return (
                    <li key={k} className={i === at ? 'is-current' : i < at ? 'is-done' : ''} aria-current={i === at ? 'step' : undefined}>
                      {i < at && <span aria-hidden="true">✓ </span>}{label}
                    </li>
                  );
                })}
            </ol>
            <button type="button" className="btn btn-sm btn-ghost" disabled={saving} onClick={() => setDialog('correct')}
              title="Correct the status, for example after a mistaken click">Change status…</button>
          </div>
        </div>
        <StageBar inc={inc} saving={saving} tab={tab}
          onConfirm={confirm} onDismiss={() => setDialog('dismiss')} onClose={() => setDialog('close')}
          onReopen={(to) => update({ status: to })} onGoResponse={() => setTab('response')} />
        <div role="tablist" className="tabs" style={{ borderBottom: 'none' }}>
          {TABS.map(([k, label]) => {
            const locked = k === 'response' && !responseOpen;
            return (
              <button key={k} role="tab" className={`tab${locked ? ' is-locked' : ''}`} aria-selected={tab === k}
                aria-disabled={locked || undefined}
                title={locked ? (inc.status === 'dismissed' ? 'Dismissed incidents have no response' : 'Confirm the attack to start the response') : undefined}
                onClick={() => !locked && setTab(k)}>
                {locked && <span aria-hidden="true">🔒︎ </span>}{label}
              </button>
            );
          })}
        </div>
      </section>

      <div className="page">
        <ErrorNote message={actionError} />
        {tab === 'attack' && <AttackTab inc={inc} mx={mx} onRegenerate={() => load({ refresh: true })} />}
        {tab === 'model' && (
          <ModelAnalysis inc={inc} mx={mx} primary={primaryModel} saving={saving}
            onUseTechnique={(t) => update({ technique_override: t === inc.technique_id ? null : t })} />
        )}
        {tab === 'response' && (responseOpen
          ? <Response inc={inc} saving={saving} update={update} />
          : (
            <section className="panel empty" role="status">
              {inc.status === 'dismissed' ? 'This incident was dismissed, so it has no response.' : 'Confirm the attack first: the response opens once the incident is confirmed.'}
            </section>
          ))}
      </div>

      {!chatOpen && (
        <button className="chat-fab" onClick={() => setChatOpen(true)}>
          <ChatIcon /> Ask about this incident{asked > 0 && <span className="chat-fab-n" aria-label={`${asked} asked`}>{asked}</span>}
        </button>
      )}
      <aside className={`chat-drawer${chatOpen ? ' is-open' : ''}`} aria-hidden={!chatOpen} aria-label="Ask about this incident">
        <IncidentChat incidentId={inc.incident_id} onCount={setAsked} onClose={() => setChatOpen(false)} />
      </aside>

      {dialog === 'dismiss' && (
        <DismissDialog saving={saving} onCancel={() => setDialog(null)}
          onDismiss={async (reason, note) => { if (await update({ status: 'dismissed', reason, ...(note ? { note } : {}) })) setDialog(null); }} />
      )}
      {dialog === 'correct' && (
        <CorrectDialog inc={inc} saving={saving} onCancel={() => setDialog(null)}
          onCorrect={async (status, reason) => { if (await update({ status, correction: true, reason })) setDialog(null); }} />
      )}
      {dialog === 'close' && (
        <CloseDialog inc={inc} onCancel={() => setDialog(null)} update={update} saving={saving} error={actionError} />
      )}
    </div>
  );
}

function ChatIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M4 5h16v11H9l-5 4z" /><path d="M8 9.5h8M8 12.5h5" />
    </svg>
  );
}

function Breadcrumb({ id }) {
  return <div className="small"><Link to="/incidents">Incidents</Link><span className="muted"> / </span><span className="mono">{id}</span></div>;
}

/** The one thing to do next, under the title. */
function StageBar({ inc, saving, tab, onConfirm, onDismiss, onClose, onReopen, onGoResponse }) {
  const s = inc.status;
  if (s === 'new') {
    return (
      <div className="stage-bar">
        <span><strong>Is this a real attack?</strong> <span className="muted">Confirm it to start the response, or dismiss it as a false positive.</span></span>
        <span className="stage-actions">
          <button className="btn" disabled={saving} onClick={onDismiss}>Dismiss…</button>
          <button className="btn btn-primary" disabled={saving} onClick={onConfirm}>Confirm attack</button>
        </span>
      </div>
    );
  }
  if (s === 'confirmed' || s === 'investigating') {
    const n = (inc.mitigations_applied?.length || 0) + (inc.custom_mitigations?.length || 0);
    const noted = responseNotes(inc).length > 0;
    return (
      <div className="stage-bar is-response">
        <span><strong>Response open.</strong> <span className="muted">
          {n === 0 ? 'Choose the mitigations to apply.' : !noted ? 'Describe what was done.' : 'Ready to mark contained.'}
        </span></span>
        <span className="stage-actions">
          <button className="btn btn-ghost" disabled={saving} onClick={onDismiss}>Dismiss as false positive…</button>
          {tab !== 'response' && <button className="btn btn-primary" onClick={onGoResponse}>Go to response</button>}
        </span>
      </div>
    );
  }
  if (s === 'contained') {
    return (
      <div className="stage-bar is-contained">
        <span><strong>Contained.</strong> <span className="muted">Close it with a conclusion; the final report is written then.</span></span>
        <span className="stage-actions">
          <button className="btn btn-ghost" disabled={saving} onClick={() => onReopen('investigating')}>Back to response</button>
          <button className="btn btn-primary" disabled={saving} onClick={onClose}>Close incident</button>
        </span>
      </div>
    );
  }
  if (s === 'closed') {
    return (
      <div className="stage-bar is-closed">
        <span><strong>Closed.</strong> <span className="muted">{inc.conclusion}</span></span>
        <span className="stage-actions">
          {!inc.final_report_id && <span className="small muted"><span className="pulse" /> Writing the final report…</span>}
          <button className="btn btn-ghost" disabled={saving} onClick={() => onReopen('investigating')}>Reopen</button>
        </span>
      </div>
    );
  }
  return (
    <div className="stage-bar is-dismissed">
      <span><strong>Dismissed as a false positive.</strong> <span className="muted">{inc.dismiss_reason}</span></span>
      <span className="stage-actions"><button className="btn" disabled={saving} onClick={() => onReopen('new')}>Reopen</button></span>
    </div>
  );
}

function DismissDialog({ saving, onCancel, onDismiss }) {
  const [reason, setReason] = useState('');
  const [note, setNote] = useState('');
  const [err, setErr] = useState(null);
  const go = () => {
    if (!reason) return setErr('Choose a reason');
    if (reason === 'Other' && !note.trim()) return setErr('Say why it is not an attack');
    onDismiss(reason === 'Other' ? note.trim() : reason, reason === 'Other' ? null : note.trim() || null);
    return null;
  };
  return (
    <Modal title="Dismiss as a false positive" onClose={onCancel}
      footer={<><button className="btn" onClick={onCancel}>Cancel</button><button className="btn btn-primary" disabled={saving} onClick={go}>Dismiss</button></>}>
      <fieldset className="dialog-field">
        <legend className="small muted">Why is it not an attack?</legend>
        {DISMISS_REASONS.map((r) => (
          <label key={r} className="check-row"><input type="radio" name="reason" checked={reason === r} onChange={() => { setReason(r); setErr(null); }} />{r}</label>
        ))}
      </fieldset>
      <label className="dialog-field">
        <span className="small muted">{reason === 'Other' ? 'Reason' : 'Details (optional)'}</span>
        <textarea className="ctl" rows={3} value={note} onChange={(e) => { setNote(e.target.value); setErr(null); }}
          placeholder="The IT team's weekly vulnerability scan" />
      </label>
      {err && <p className="small warn-text" role="alert" style={{ margin: 0 }}>{err}</p>}
      <p className="small muted" style={{ margin: 0 }}>The reason is kept in the activity log and counted in summary reports. Reopen brings it back to triage.</p>
    </Modal>
  );
}

function CorrectDialog({ inc, saving, onCancel, onCorrect }) {
  const [status, setStatus] = useState('');
  const [reason, setReason] = useState('');
  const [err, setErr] = useState(null);
  const go = () => {
    if (!status) return setErr('Choose a status');
    if (!reason.trim()) return setErr('A correction needs a reason');
    onCorrect(status, reason.trim());
    return null;
  };
  return (
    <Modal title="Correct the status" onClose={onCancel}
      footer={<><button className="btn" onClick={onCancel}>Cancel</button><button className="btn btn-primary" disabled={saving} onClick={go}>Correct</button></>}>
      <p className="small muted" style={{ margin: 0 }}>For fixing a mistake. The normal steps are the buttons under the title; a correction skips their checks and is marked in the activity log.</p>
      <label className="dialog-field">
        <span className="small muted">New status</span>
        <select className="ctl" value={status} onChange={(e) => { setStatus(e.target.value); setErr(null); }}>
          <option value="">Choose…</option>
          {STATUSES.filter((s) => s !== inc.status).map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
        </select>
      </label>
      <label className="dialog-field">
        <span className="small muted">Reason</span>
        <input className="ctl" value={reason} onChange={(e) => { setReason(e.target.value); setErr(null); }} placeholder="Closed by mistake" />
      </label>
      {err && <p className="small warn-text" role="alert" style={{ margin: 0 }}>{err}</p>}
    </Modal>
  );
}

const WRITING_STEPS = ['Collecting the response record', 'Writing the explanation and charts', 'Laying out the report'];

/** Close: conclusion -> the final report being written -> a preview with Download PDF. */
function CloseDialog({ inc, onCancel, update, saving, error }) {
  const [phase, setPhase] = useState(inc.status === 'closed' ? 'writing' : 'form');
  const [conclusion, setConclusion] = useState('');
  const [err, setErr] = useState(null);
  const [elapsed, setElapsed] = useState(0);
  const [report, setReport] = useState(null);
  const [pdfBusy, setPdfBusy] = useState(false);
  const doc = useRef(null);

  useEffect(() => {
    if (phase !== 'writing') return undefined;
    let alive = true, timer;
    const t0 = Date.now();
    const tick = setInterval(() => setElapsed((Date.now() - t0) / 1000), 300);
    const poll = () => api.finalReport(inc.incident_id).then(async (r) => {
      if (!alive) return;
      if (r.status === 'ready') {
        const full = await api.report(r.report_id);
        if (alive) { setReport(full); setPhase('ready'); }
      } else if (r.status === 'error') {
        setErr(r.message); setPhase('error');
      } else timer = setTimeout(poll, 1000);
    }).catch((e) => { if (alive) { setErr(e.message); setPhase('error'); } });
    poll();
    return () => { alive = false; clearTimeout(timer); clearInterval(tick); };
  }, [phase, inc.incident_id]);

  const submit = async () => {
    if (!conclusion.trim()) return setErr('Write a one-line conclusion');
    if (await update({ status: 'closed', conclusion: conclusion.trim() })) setPhase('writing');
    return null;
  };
  const retry = async () => {
    setErr(null);
    try { await api.rewriteFinalReport(inc.incident_id); setPhase('writing'); } catch (e) { setErr(e.message); }
  };
  const pdf = async () => {
    setPdfBusy(true);
    try { await downloadPdf(doc.current, report); } catch (e) { setErr(`The PDF couldn't be made: ${e.message}`); } finally { setPdfBusy(false); }
  };

  if (phase === 'form') {
    return (
      <Modal title={`Close ${inc.incident_id}`} onClose={onCancel}
        footer={<><button className="btn" onClick={onCancel}>Cancel</button><button className="btn btn-primary" disabled={saving} onClick={submit}>Close and write report</button></>}>
        <label className="dialog-field">
          <span className="small muted">Conclusion</span>
          <textarea className="ctl" rows={3} value={conclusion} autoFocus onChange={(e) => { setConclusion(e.target.value); setErr(null); }}
            placeholder="External reconnaissance; source blocked, no follow-up logins found" />
        </label>
        {(err || error) && <p className="small warn-text" role="alert" style={{ margin: 0 }}>{err || error}</p>}
        <p className="small muted" style={{ margin: 0 }}>Closing writes the final report with the attack graph, the response timeline and the charts.</p>
      </Modal>
    );
  }
  if (phase === 'writing' || phase === 'error') {
    const at = elapsed < 2 ? 0 : elapsed < 6 ? 1 : 2;
    return (
      <Modal title={phase === 'error' ? 'The final report failed' : 'Writing the final report'} onClose={onCancel}
        footer={phase === 'error'
          ? <><button className="btn" onClick={onCancel}>Close</button><button className="btn btn-primary" onClick={retry}>Try again</button></>
          : <button className="btn" onClick={onCancel}>Hide; tell me when it's ready</button>}>
        {phase === 'error' ? <p className="small warn-text" role="alert" style={{ margin: 0 }}>{err}</p> : (
          <ol className="writing-steps" aria-live="polite">
            {WRITING_STEPS.map((s, i) => (
              <li key={s} className={i < at ? 'is-done' : i === at ? 'is-current' : ''}>
                <span className="writing-mark" aria-hidden="true">{i < at ? '✓' : i === at ? <span className="pulse" /> : ''}</span>{s}
              </li>
            ))}
          </ol>
        )}
        <p className="small muted" style={{ margin: 0 }}>{inc.incident_id} is closed. The report usually takes 5 to 15 seconds.</p>
      </Modal>
    );
  }
  return (
    <Modal wide title={`Final report ${report.report_id} is ready`} onClose={onCancel}
      footer={(
        <>
          {err && <span className="small warn-text" role="alert" style={{ marginRight: 'auto' }}>{err}</span>}
          <Link className="btn" to={`/reports/${report.report_id}`}>Open in Reports</Link>
          <button className="btn btn-primary" disabled={pdfBusy} onClick={pdf}>{pdfBusy ? 'Making the PDF…' : 'Download PDF'}</button>
        </>
      )}>
      <div className="report-preview"><ReportDocument report={report} docRef={doc} /></div>
    </Modal>
  );
}

/* ---------------- Attack and explanation ---------------- */

function AttackTab({ inc, mx, onRegenerate }) {
  const active = new Set();
  const evidenceNo = Object.fromEntries(inc.evidence.map((e, i) => [e.evidence_id, i + 1]));
  return (
    <>
      <WindowGraph inc={inc} explained={mx?.status === 'ready' ? mx : null} />
      <div className="row-wrap">
        <WhyPanel inc={inc} onRegenerate={onRegenerate} />
        <div style={{ flex: '1 1 320px', minWidth: 0, display: 'flex', flexDirection: 'column', gap: 24 }}>
          <TrafficSummary edges={inc.edges} />
        </div>
      </div>
      <KnowledgeGraph trace={inc.retrieval_trace} active={active} evidenceNo={evidenceNo} />
      <EdgesTable edges={inc.edges} />
    </>
  );
}

/** The explanation layer: cited explanation sentences and their evidence. */
function WhyPanel({ inc, onRegenerate }) {
  const [selected, setSelected] = useState(0);
  const ex = inc.explanation || {};
  const sentences = ex.sentences || [];
  const cited = sentences.filter((s) => s.citations?.length).length;
  const active = new Set(sentences[selected]?.citations || []);
  const evidenceNo = Object.fromEntries(inc.evidence.map((e, i) => [e.evidence_id, i + 1]));
  return (
        <section className="panel" style={{ flex: '3 1 620px', minWidth: 0 }} aria-label="Why it was flagged">
          <div className="panel-head">
            <h2>Why it was flagged</h2>
            {ex.status === 'ready' && <span className="small muted">{cited} of {sentences.length} sentences cite evidence{ex.groundedness != null && ` · groundedness ${ex.groundedness.toFixed(2)}`}</span>}
          </div>
          <div className="panel-body">
            {ex.stale && (
              <div className="note note-warn" style={{ marginBottom: 14, display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
                <span>This incident gained {num(inc.edge_count - (ex.based_on_edge_count ?? inc.edge_count))} edges or changed technique after the explanation was written.</span>
                <button className="btn btn-sm" onClick={onRegenerate}>Regenerate</button>
              </div>
            )}
            {ex.status === 'error' && <div className="note note-error" style={{ marginBottom: 14 }}>The explanation couldn't be written: {ex.message || 'unknown error'}. <button className="btn btn-sm btn-ghost" onClick={onRegenerate}>Try again</button></div>}
            <div className="why">
              <div className="why-text">
                {ex.status === 'generating' && (
                  <div className="generating">
                    <span className="pulse" />Writing the explanation from {plural(inc.evidence.length, 'retrieved source')}. You can confirm or dismiss now; the evidence is on the right.
                  </div>
                )}
                {sentences.map((s, i) => (
                  <button key={i} className={`sentence ${i === selected ? 'is-selected' : ''}`} onClick={() => setSelected(i)} aria-pressed={i === selected}>
                    {s.text}{' '}
                    {s.citations?.length
                      ? <span className="mono cite">{s.citations.map((c) => `[${evidenceNo[c] ?? c}]`).join(' ')}</span>
                      : i === 0 && ex.mode === 'llm'
                        ? <span className="from-data">From the incident data</span>
                        : <span className="no-cite">No evidence cited</span>}
                  </button>
                ))}
                {ex.status === 'ready' && (
                  <p className="small muted" style={{ padding: '6px 12px 0' }}>
                    {ex.mode === 'llm' ? `Written by ${ex.model || 'the LLM'} from ${plural(inc.evidence.length, 'retrieved source')}.` : 'Evidence-only summary: no LLM is configured on the backend.'} Select a sentence to see its sources.
                  </p>
                )}
              </div>
              <div className="why-evidence">
                <span className="small muted">Evidence</span>
                {inc.evidence.map((e) => (
                  <article key={e.evidence_id} className={`evidence ${active.has(e.evidence_id) ? 'is-active' : ''}`}>
                    <div className="evidence-meta small">
                      <span className="mono" style={{ color: 'var(--accent)' }}>[{evidenceNo[e.evidence_id]}]</span>
                      <span className="tag">{evidenceLabel(e, SOURCE_LABEL)}</span>
                      {(() => {
                        const level = LEVEL_LABEL[e.level] || 'Technique';
                        return level !== evidenceLabel(e, SOURCE_LABEL) && <span className={`tag ${e.level === 'tactic' ? 'warn-text' : ''}`}>{level}</span>;
                      })()}
                      {e.score != null && e.source !== 'graph' && <span className="muted" style={{ marginLeft: 'auto' }} title="Similarity between the incident and this source (1 = exact technique match)">relevance <span className="mono">{e.score.toFixed(2)}</span></span>}
                    </div>
                    <strong>{e.url ? <a href={e.url} target="_blank" rel="noreferrer">{e.title}</a> : e.title}</strong>
                    <p className="small muted clamp">{e.text}</p>
                  </article>
                ))}
                <p className="small muted">{inc.cve_status === 'applicable' ? 'CVE records were searched for this technique.' : 'No CVE applies to this technique.'}</p>
              </div>
            </div>
            <details className="trace">
              <summary>How the evidence was found</summary>
              <EvidenceFunnel trace={inc.retrieval_trace} explanation={ex} evidenceCount={inc.evidence.length} />
            </details>
          </div>
        </section>
  );
}

function MitrePanel({ inc }) {
  const top = inc.mitre_candidates[0];
  return (
    <section className="panel">
      <div className="panel-head"><h2>MITRE ATT&amp;CK</h2></div>
      <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        {inc.mitre_candidates.map((c) => (
          <div key={c.technique_id} style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <span style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
              <span><span className="mono muted">{c.technique_id}</span> {c.name}</span>
              <span className="mono">{prob(c.confidence)}</span>
            </span>
            <span className="bar-track"><span className="bar-fill" style={{ width: pct(c.confidence, 0), background: 'var(--accent)' }} /></span>
          </div>
        ))}
        <div className="divider" />
        <span style={{ display: 'flex', justifyContent: 'space-between' }}>
          <span className="muted">Tactic</span>
          <span>{inc.tactic_prediction?.label ?? inc.tactic} <span className="mono muted">{prob(inc.tactic_prediction?.confidence)}</span></span>
        </span>
        {inc.technique_override && <span className="small muted">Analyst changed the technique to <span className="mono">{inc.technique_override}</span>.</span>}
        {top && <a href={`https://attack.mitre.org/techniques/${top.technique_id.replace('.', '/')}`} target="_blank" rel="noreferrer">{top.technique_id} on MITRE ATT&amp;CK</a>}
      </div>
    </section>
  );
}

/** Techniques the traffic pattern itself matches, searched over all of ATT&CK without the model's technique. */
function BehaviorPanel({ inc, saving, onUse }) {
  const check = inc.retrieval_trace?.behavior_check;
  if (!check) return null;            // older backend without the behaviour check
  if (!check.candidates?.length) {
    return (
      <section className="panel" aria-label="Behaviour check">
        <div className="panel-head"><h2>Behaviour check</h2></div>
        <p className="panel-body small muted">No distinctive traffic pattern (scan, logins, web requests, large transfer) to compare with the model's technique.</p>
      </section>
    );
  }
  const current = techniqueOf(inc);
  const alt = check.candidates[0];
  return (
    <section className="panel" aria-label="Behaviour check">
      <div className="panel-head"><h2>Behaviour check</h2><span className="small muted">Traffic pattern vs all of ATT&amp;CK</span></div>
      <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {check.agrees_with_detector === false ? (
          <div className="note note-warn">
            The traffic looks more like <strong>{alt.technique_id} {alt.name}</strong> than the model's {inc.technique_id}. Verify before acting.
          </div>
        ) : (
          <span className="small" style={{ color: 'var(--ok)' }}>The traffic pattern agrees with the model's technique.</span>
        )}
        <ul className="reading small muted">{check.reading.map((r) => <li key={r}>{r}</li>)}</ul>
        <ol className="check-list">
          {check.candidates.slice(0, 3).map((c) => (
            <li key={c.technique_id}>
              <span><span className="mono muted">{c.technique_id}</span> {c.name}
                {c.technique_id === inc.technique_id && <span className="tag" style={{ marginLeft: 6 }}>model</span>}</span>
              {c.technique_id !== current && (
                <button className="btn btn-sm btn-ghost" disabled={saving} onClick={() => onUse(c.technique_id)}
                  aria-label={`Use ${c.technique_id} as the technique`}>Use</button>
              )}
            </li>
          ))}
        </ol>
        <details className="small muted">
          <summary>Traffic facts searched</summary>
          <p className="mono small" style={{ marginTop: 6 }}>{check.facts}</p>
        </details>
      </div>
    </section>
  );
}

/** GNNExplainer result for the incident's top edge; polls while the backend is computing it. */
function useModelExplanation(id, edgeCount) {
  const [mx, setMx] = useState(null);
  useEffect(() => {
    let alive = true, timer;
    const load = () => api.modelExplanation(id)
      .then((r) => { if (!alive) return; setMx(r); if (r.status === 'computing') timer = setTimeout(load, 1000); })
      .catch((e) => { if (alive) setMx(e.status === 404 ? null : { status: 'error', message: e.message }); });
    load();
    return () => { alive = false; clearTimeout(timer); };
  }, [id, edgeCount]);
  return mx;
}

function ImportanceList({ items, showValue }) {
  return (
    <ul className="imp-list">
      {items.map((f) => (
        <li key={f.feature}>
          <span className="imp-label">{f.label}{showValue && f.value != null && !f.label.includes(`= ${f.value}`) && <span className="mono imp-value"> {typeof f.value === 'number' ? num(f.value) : f.value}</span>}</span>
          <span className="bar-track"><span className="bar-fill" style={{ width: `${Math.max(4, f.share * 100)}%`, background: 'var(--accent)' }} /></span>
        </li>
      ))}
    </ul>
  );
}

function ModelExplanationPanel({ mx, model }) {
  if (!mx || mx.status === 'unavailable') return null;     // other detectors, or an older backend
  const head = (
    <div className="panel-head"><h2>Model explanation</h2><span className="small muted">Why {model} flagged the top edge</span></div>
  );
  if (mx.status === 'computing') {
    return (
      <section className="panel" aria-label="Model explanation">{head}
        <div className="panel-body"><div className="generating small"><span className="pulse" />Analysing which links and features the model relied on…</div></div>
      </section>
    );
  }
  if (mx.status === 'error') {
    return (
      <section className="panel" aria-label="Model explanation">{head}
        <div className="panel-body"><div className="note note-error small">The model explanation failed: {mx.message}</div></div>
      </section>
    );
  }
  const f = mx.faithfulness;
  const drop = f && f.probability_before - f.probability_after;
  const others = mx.neighbor_edges.filter((n) => !n.is_explained_edge);
  return (
    <section className="panel" aria-label="Model explanation">{head}
      <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div className="small">
          <span className="mono">{mx.edge.source_ip} → {mx.edge.destination_ip}</span>
          <span className="muted"> · attack probability </span><strong className="mono">{prob(mx.edge.attack_probability)}</strong>
          <span className="muted"> · {hhmm(mx.edge.window_start)}</span>
        </div>
        <div>
          <h3 className="mini-head">This connection's features <span className="muted" style={{ fontWeight: 400 }}>· bars relative to the strongest</span></h3>
          <ImportanceList items={mx.edge_features} showValue />
        </div>
        {f && (
          <div className="faith">
            <span className="small muted">Attack probability with these five set to typical values</span>
            <span className="faith-row"><strong className="mono">{prob(f.probability_before)}</strong><span aria-hidden="true">→</span><strong className="mono" style={{ color: drop >= 0.1 ? 'var(--ok)' : undefined }}>{prob(f.probability_after)}</strong></span>
            <span className="small">{drop >= 0.1 ? 'These features drive the decision.' : 'Barely changes: how the two hosts behave in this window drives the decision (below).'}</span>
          </div>
        )}
        {others.length === 0 && (
          <p className="small muted" style={{ margin: 0 }}>No other link changed this prediction. {model} builds each host's picture from the links coming into it, and here this is the only one entering these two hosts.</p>
        )}
        {others.length > 0 && (
          <div>
            <h3 className="mini-head">Neighbouring links it relied on</h3>
            <ul className="imp-list">
              {others.slice(0, 4).map((n) => (
                <li key={`${n.source_ip}>${n.destination_ip}`}>
                  <span className="imp-label mono small">{n.source_ip} → {n.destination_ip}</span>
                  <span className="bar-track"><span className="bar-fill" style={{ width: `${Math.max(4, n.share * 100)}%`, background: 'var(--accent)' }} /></span>
                </li>
              ))}
            </ul>
            <p className="small muted" style={{ margin: '6px 0 0' }}>Highlighted in the network graph below.</p>
          </div>
        )}
        <details className="small muted" open={!f || drop < 0.1}>
          <summary>Host behaviour the model weighed</summary>
          <div style={{ marginTop: 8 }}><ImportanceList items={mx.node_features} /></div>
        </details>
        <p className="small muted" style={{ margin: 0 }}>{mx.method}.</p>
      </div>
    </section>
  );
}

function TrafficSummary({ edges }) {
  const t = useMemo(() => {
    const s = { conn: 0, out: 0, in: 0, tcp: 0, udp: 0, icmp: 0 };
    for (const e of edges) {
      const f = e.traffic_features || {};
      s.conn += f.connection_count || 0;
      s.out += f.total_orig_bytes || 0;
      s.in += f.total_resp_bytes || 0;
      s.tcp += f.tcp_count || 0;
      s.udp += f.udp_count || 0;
      s.icmp += f.icmp_count || 0;
    }
    s.proto = s.tcp + s.udp + s.icmp;
    return s;
  }, [edges]);
  const parts = [['TCP', t.tcp, 'var(--accent)'], ['UDP', t.udp, 'var(--normal)'], ['ICMP', t.icmp, 'var(--sev-low)']].filter((p) => p[1] > 0);

  return (
    <section className="panel">
      <div className="panel-head"><h2>Traffic</h2><span className="small muted">All edges in this incident</span></div>
      <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        <div className="stat-grid">
          <div><span className="small muted">Connections</span><strong className="stat">{num(t.conn)}</strong></div>
          <div><span className="small muted">Per edge</span><strong className="stat">{edges.length ? num(Math.round(t.conn / edges.length)) : '—'}</strong></div>
          <div><span className="small muted">Bytes out / in</span><span className="mono">{bytes(t.out)} / {bytes(t.in)}</span></div>
          <div><span className="small muted">Bytes per connection</span><span className="mono">{t.conn ? bytes(t.out / t.conn) : '—'}</span></div>
        </div>
        {t.proto > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <span className="small muted">Protocol</span>
            <span className="stack-bar">{parts.map(([k, v, c]) => <span key={k} style={{ width: `${(v / t.proto) * 100}%`, background: c }} />)}</span>
            <span className="small muted" style={{ display: 'flex', gap: 12 }}>{parts.map(([k, v]) => <span key={k}>{k} {pct(v / t.proto, 0)}</span>)}</span>
          </div>
        )}
      </div>
    </section>
  );
}

function EdgesTable({ edges }) {
  const [shown, setShown] = useState(EDGE_PAGE);
  const newest = useMemo(() => [...edges].reverse(), [edges]);
  return (
    <section className="panel">
      <div className="panel-head"><h2>Edges in this incident</h2><span className="small muted">{plural(edges.length, 'edge')}, newest first</span></div>
      <div className="table-scroll">
        <div style={{ minWidth: 760 }}>
          <div className="edge-cols thead"><span>Window (UTC)</span><span>Target</span><span>Service</span><span>Connections</span><span>Bytes out / in</span><span>p</span></div>
          {newest.slice(0, shown).map((e) => (
            <div key={e.event_id} className="edge-cols trow mono">
              <span className="muted">{shortDate(e.window_start)} {hhmm(e.window_start)}</span>
              <span>{e.destination_ip}</span>
              <span>{service(e)}</span>
              <span>{num(e.traffic_features?.connection_count)}</span>
              <span>{bytes(e.traffic_features?.total_orig_bytes)} / {bytes(e.traffic_features?.total_resp_bytes)}</span>
              <span>{prob(e.attack_probability)}</span>
            </div>
          ))}
        </div>
      </div>
      {newest.length > EDGE_PAGE && (
        <div style={{ padding: 16, display: 'flex', gap: 8 }}>
          {shown < newest.length
            ? <button className="btn" onClick={() => setShown(newest.length)}>Show all {num(newest.length)} edges</button>
            : <button className="btn btn-ghost" onClick={() => setShown(EDGE_PAGE)}>Show the first {EDGE_PAGE}</button>}
          <span className="small muted" style={{ alignSelf: 'center' }}>Showing {num(Math.min(shown, newest.length))} of {num(newest.length)}</span>
        </div>
      )}
    </section>
  );
}

/* ---------------- Response ---------------- */

function Response({ inc, saving, update }) {
  const editable = ['confirmed', 'investigating'].includes(inc.status);
  const [note, setNote] = useState('');
  const [own, setOwn] = useState('');
  const [missing, setMissing] = useState(null);
  // Show the tick at once; the server copy replaces it when the save returns.
  const [applied, setApplied] = useState(() => new Set(inc.mitigations_applied || []));
  useEffect(() => { setApplied(new Set(inc.mitigations_applied || [])); }, [inc.mitigations_applied]);
  const custom = inc.custom_mitigations || [];
  const chosen = applied.size + custom.length;
  const notes = responseNotes(inc);
  useEffect(() => { setMissing(null); }, [chosen, notes.length]);

  const toggle = (m) => {
    const nextSet = new Set(applied);
    nextSet.has(m) ? nextSet.delete(m) : nextSet.add(m);
    setApplied(nextSet);
    update({ mitigations_applied: [...nextSet] });
  };
  const addOwn = (e) => {
    e.preventDefault();
    const v = own.trim();
    if (!v) return;
    update({ custom_mitigations: [...custom, v] });
    setOwn('');
  };
  const removeOwn = (m) => update({ custom_mitigations: custom.filter((x) => x !== m) });
  const saveNote = async (e) => {
    e.preventDefault();
    if (!note.trim()) return;
    if (await update({ note: note.trim() })) setNote('');
  };
  const contain = () => {
    if (!chosen) return setMissing('Choose or add at least one mitigation first.');
    if (!notes.length) return setMissing('Describe what was done first (step 2).');
    update({ status: 'contained' });
    return null;
  };

  return (
    <div className="row-wrap">
      <div style={{ flex: '3 1 560px', minWidth: 0, display: 'flex', flexDirection: 'column', gap: 24 }}>
        <section className="panel" aria-label="Response steps">
          <div className="panel-head">
            <h2>Response</h2>
            <span className="small muted">{editable ? 'Both steps are needed before the incident can be marked contained' : `${STATUS_LABEL[inc.status]}: read only`}</span>
          </div>
          <div className="panel-body resp-steps">
            <div className={`resp-step${chosen ? ' is-done' : ''}`}>
              <span className="resp-num" aria-hidden="true">{chosen ? '✓' : '1'}</span>
              <div style={{ flex: 1, minWidth: 0 }}>
                <h3>Choose mitigations <span className="small muted">{chosen} chosen</span></h3>
                <p className="small muted" style={{ margin: '0 0 8px' }}>Recommended by MITRE ATT&amp;CK for {techniqueOf(inc)}; tick the ones applied.</p>
                {inc.mitigations.length === 0 && <p className="small muted">ATT&amp;CK lists no mitigations for this technique; add your own below.</p>}
                {inc.mitigations.map((m) => (
                  <label key={m.mitigation_id} className="check-row">
                    <input type="checkbox" checked={applied.has(m.mitigation_id)} disabled={saving || !editable} onChange={() => toggle(m.mitigation_id)} />
                    <span><span className="mono muted">{m.mitigation_id}</span> {m.name}</span>
                  </label>
                ))}
                {custom.map((m) => (
                  <div key={m} className="check-row">
                    <input type="checkbox" checked readOnly disabled aria-label={`${m} (your own)`} />
                    <span style={{ flex: 1 }}>{m} <span className="tag">Custom</span></span>
                    {editable && <button className="btn btn-sm btn-ghost" disabled={saving} onClick={() => removeOwn(m)} aria-label={`Remove ${m}`}>×</button>}
                  </div>
                ))}
                {editable && (
                  <form className="status" style={{ gap: 8, marginTop: 8 }} onSubmit={addOwn}>
                    <label htmlFor="own" className="sr-only">Add your own mitigation</label>
                    <input id="own" className="ctl" style={{ flex: 1 }} maxLength={200} value={own} onChange={(e) => setOwn(e.target.value)}
                      placeholder={`Block ${inc.source_ip} at the firewall`} />
                    <button className="btn" disabled={saving || !own.trim()}>Add</button>
                  </form>
                )}
              </div>
            </div>
            <div className={`resp-step${notes.length ? ' is-done' : ''}${!chosen ? ' is-waiting' : ''}`}>
              <span className="resp-num" aria-hidden="true">{notes.length ? '✓' : '2'}</span>
              <div style={{ flex: 1, minWidth: 0 }}>
                <h3>Describe what was done</h3>
                {notes.length > 0 && (
                  <ul className="resp-notes">
                    {notes.map((n, i) => <li key={i}><span className="mono small muted">{dateTime(n.at)}</span> {n.note}</li>)}
                  </ul>
                )}
                {editable && (
                  <form onSubmit={saveNote} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <label htmlFor="note" className="sr-only">Describe what was done</label>
                    <textarea id="note" className="ctl" rows={3} value={note} disabled={!chosen} onChange={(e) => setNote(e.target.value)}
                      placeholder={chosen ? 'Blocked the source, checked the targeted hosts for follow-up logins' : 'Choose a mitigation first'} />
                    <button className="btn" style={{ alignSelf: 'flex-start' }} disabled={saving || !chosen || !note.trim()}>Save note</button>
                  </form>
                )}
              </div>
            </div>
            {editable && (
              <div className="resp-contain">
                <button className="btn btn-primary" disabled={saving} onClick={contain}>Mark contained</button>
                {missing && <span className="small warn-text" role="alert">{missing}</span>}
                {!missing && chosen > 0 && notes.length > 0 && <span className="small" style={{ color: 'var(--ok)' }}>Both steps done.</span>}
              </div>
            )}
          </div>
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Suggested next steps</h2><span className="small muted">Written with the explanation</span></div>
          <div className="panel-body">
            {inc.explanation?.next_steps?.length
              ? <ol className="steps">{inc.explanation.next_steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
              : <p className="muted">{inc.explanation?.status === 'generating' ? 'Being written…' : 'None suggested.'}</p>}
          </div>
        </section>
      </div>
      <div style={{ flex: '2 1 360px', minWidth: 0, display: 'flex', flexDirection: 'column', gap: 24 }}>
        <section className="panel">
          <div className="panel-head"><h2>Related incidents</h2><span className="small muted">Same source or shared targets</span></div>
          <div className="panel-body" style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
            {inc.related_incident_ids.length === 0 && <p className="muted">None.</p>}
            {inc.related_incident_ids.map((r) => <Link key={r} to={`/incidents/${r}`} className="tag mono">{r}</Link>)}
          </div>
        </section>
        <section className="panel" aria-label="Activity">
          <div className="panel-head"><h2>Activity</h2></div>
          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {(inc.activity || []).length === 0 && <p className="small muted">No activity yet.</p>}
            {describeActivity(inc).reverse().map((a, i) => (
              <div key={i} className="activity">
                <span className="mono small muted">{dateTime(a.at)}</span>
                {a.lines.map((l, j) => <span key={j}>{l}</span>)}
                {a.note && <span className="muted">Note: {a.note}</span>}
                {a.report && <Link to={`/reports/${a.report}`}>Open {a.report}</Link>}
              </div>
            ))}
            {(inc.activity || []).length > 0 && <p className="small muted">Times are when the analyst acted, not traffic time.</p>}
          </div>
        </section>
      </div>
    </div>
  );
}

/** Turns the activity log into what actually changed in each entry.
    The API stores the full status on every entry, so compare each one with the state before it. */
function describeActivity(inc) {
  const names = Object.fromEntries(inc.mitigations.map((m) => [m.mitigation_id, m.name]));
  const label = (id) => `${id}${names[id] ? ` ${names[id]}` : ''}`;
  let status = 'new';
  let technique = null;
  let applied = [];
  let own = [];
  return (inc.activity || []).map((a) => {
    const lines = [];
    if (a.report_id) return { at: a.at, lines: [`Final report ${a.report_id} written`], report: a.report_id };
    if (a.status && a.status !== status) {
      const what = { confirm: 'Confirmed the attack', dismiss: 'Dismissed as a false positive', contain: 'Marked contained', close: 'Closed', reopen: 'Reopened' }[a.step];
      lines.push(a.correction ? `Corrected the status to ${STATUS_LABEL[a.status]}` : what ?? `Status changed to ${STATUS_LABEL[a.status] || a.status}`);
    }
    if (a.reason) lines.push(`Reason: ${a.reason}`);
    if (a.conclusion) lines.push(`Conclusion: ${a.conclusion}`);
    if (a.technique_override !== undefined && a.technique_override !== technique) {
      lines.push(a.technique_override ? `Technique set to ${a.technique_override}` : `Technique reset to the model's ${inc.technique_id}`);
      technique = a.technique_override;
    }
    if (Array.isArray(a.mitigations_applied)) {
      a.mitigations_applied.filter((m) => !applied.includes(m)).forEach((m) => lines.push(`Applied ${label(m)}`));
      applied.filter((m) => !a.mitigations_applied.includes(m)).forEach((m) => lines.push(`Unticked ${label(m)}`));
      applied = a.mitigations_applied;
    }
    if (Array.isArray(a.custom_mitigations)) {
      a.custom_mitigations.filter((m) => !own.includes(m)).forEach((m) => lines.push(`Added own action: ${m}`));
      own.filter((m) => !a.custom_mitigations.includes(m)).forEach((m) => lines.push(`Removed own action: ${m}`));
      own = a.custom_mitigations;
    }
    status = a.status || status;
    if (!lines.length && !a.note) lines.push('Updated');
    return { at: a.at, lines: lines.map((l) => `${a.actor ? `${a.actor}: ` : ''}${l}`), note: a.note };
  });
}

/* ---------------- Model analysis ---------------- */

const OTHER_MODELS = [
  { key: 'GraphSAGE', input: 'graph' },
  { key: 'HGT', input: 'graph' },
  { key: 'Mistral-7B multi-LoRA', input: 'text' },
  { key: 'Qwen2.5-7B QLoRA', input: 'text' },
  { key: 'Laya', input: 'text' },
  { key: 'GraphRAG detector (Llama 3.2 3B)', input: 'cases' },
];
const ABLATION = 'GraphRAG retrieval only';
const INPUT_LABEL = { graph: 'window graph', text: 'text summary', cases: 'similar past cases' };

function ModelAnalysis({ inc, mx, primary, saving, onUseTechnique }) {
  return (
    <>
      <h2 className="section-title" style={{ marginTop: 0 }}>Live model · {fullName(primary)}</h2>
      {mx && mx.status !== 'unavailable' ? (
        <div className="row-wrap">
          <div style={{ flex: '3 1 520px', minWidth: 0 }}><ModelExplanationPanel mx={mx} model={fullName(primary)} /></div>
          <div style={{ flex: '2 1 340px', minWidth: 0, display: 'flex', flexDirection: 'column', gap: 24 }}>
            <MitrePanel inc={inc} />
            <BehaviorPanel inc={inc} saving={saving} onUse={onUseTechnique} />
          </div>
        </div>
      ) : (
        <div className="row-wrap">
          <div style={{ flex: '1 1 380px', minWidth: 0 }}><MitrePanel inc={inc} /></div>
          <div style={{ flex: '1 1 380px', minWidth: 0 }}><BehaviorPanel inc={inc} saving={saving} onUse={onUseTechnique} /></div>
        </div>
      )}
      <OtherModels inc={inc} primary={primary} />
    </>
  );
}

function OtherModels({ inc, primary }) {
  const byModel = Object.fromEntries(inc.models.map((m) => [m.model, m]));
  const rows = OTHER_MODELS.filter((d) => d.key !== primary);
  const present = [primary, ...rows.map((d) => d.key)].filter((k) => byModel[k]);
  const attack = present.filter((k) => byModel[k].label === 'attack').length;
  const votes = {};
  present.forEach((k) => { const t = byModel[k].technique_id; if (t) votes[t] = (votes[t] || 0) + 1; });
  const ranked = Object.entries(votes).sort((a, b) => b[1] - a[1]);
  const live = inc.technique_id;
  const ablation = byModel[ABLATION];
  const na = (why) => <span className="muted" title={why}>n/a</span>;
  const x = (p) => `${Math.max(0, Math.min(1, (Number(p) - 0.5) / 0.5)) * 100}%`;
  return (
    <section className="panel" aria-label="Other models">
      <div className="panel-head">
        <h2>Other models</h2>
        {present.length > 0 && <span className="small muted">{attack} of {present.length} say attack · {votes[live] ?? 0} name {live}</span>}
      </div>
      <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        {ranked.length > 0 && (
          <div>
            <span className="small muted">Technique votes (all models, including the live one)</span>
            <div className="votes">
              {ranked.map(([t, n]) => (
                <span key={t} className={`vote${t === live ? ' is-live' : ''}`}>
                  <span className="mono">{t}</span><span className="vote-bar" style={{ width: `${(n / present.length) * 100}%` }} /><span className="mono">×{n}</span>
                </span>
              ))}
            </div>
          </div>
        )}
        <div className="dots" aria-label="Attack probability by model">
          <div className="dots-axis small muted"><span>0.5</span><span>0.75</span><span>1.0</span></div>
          {present.map((k) => (
            <div key={k} className="dots-row">
              <span className="dots-name">{fullName(k)}{k === primary && <span className="tag" style={{ marginLeft: 6 }}>live</span>}</span>
              <span className="dots-track">
                <span className={`dots-dot${byModel[k].technique_id && byModel[k].technique_id !== live ? ' is-other' : ''}`}
                  style={{ left: x(byModel[k].attack_probability) }} title={`${prob(byModel[k].attack_probability)} · ${byModel[k].technique_id ?? 'no technique'}`} />
              </span>
            </div>
          ))}
        </div>
        <div className="table-scroll">
          <div style={{ minWidth: 760 }}>
            <div className="model-cols thead"><span>Model</span><span>Verdict</span><span>Attack probability</span><span>Top technique</span><span>Confidence</span></div>
            {rows.map((def) => {
              const m = byModel[def.key];
              if (!m) {
                return (
                  <div key={def.key} className="model-cols trow is-missing">
                    <span className="model-name">{fullName(def.key)}</span>
                    <span className="small muted" style={{ gridColumn: '2 / -1' }}>
                      {def.input === 'text' ? 'Not evaluated: none of these edges are in the sample this model was scored on.' : 'No outputs loaded for this model.'}
                    </span>
                  </div>
                );
              }
              const differs = m.technique_id && live && m.technique_id !== live;
              return (
                <div key={def.key} className="model-cols trow">
                  <span className="model-name">{fullName(def.key)}<span className="small muted model-input">{INPUT_LABEL[def.input]}</span></span>
                  <span>{m.label === 'attack' ? <span style={{ color: 'var(--sev-high)', fontWeight: 600 }}>Attack</span> : 'Normal'}</span>
                  <span className="mono">{prob(m.attack_probability)}</span>
                  <span className="mono" style={differs ? { color: 'var(--sev-medium)', fontWeight: 600 } : undefined}
                    title={differs ? `The live model says ${live}` : undefined}>{m.technique_id ?? '—'}</span>
                  <span className="mono">{m.confidence != null ? prob(m.confidence) : na(def.input !== 'graph' ? 'Answers with labels, not per-technique scores' : 'No technique score for this edge')}</span>
                </div>
              );
            })}
          </div>
        </div>
        {ablation && (
          <details className="small muted">
            <summary>Ablation: GraphRAG retrieval only</summary>
            <p style={{ margin: '6px 0 0' }}>The GraphRAG detector's retrieval step without the LLM says <strong>{ablation.label}</strong> at {prob(ablation.attack_probability)}, technique <span className="mono">{ablation.technique_id ?? '—'}</span>.</p>
          </details>
        )}
        <details className="small muted">
          <summary>About these models</summary>
          <p style={{ margin: '6px 0 0' }}>GraphSAGE and the Hierarchical Graph Transformer read the 5-minute window graph; Mistral, Qwen and Laya read a text summary of each connection; the GraphRAG detector retrieves similar past attack cases and lets Llama 3.2 3B decide. Mistral and Qwen were scored on a 7,882-edge sample of the test set, so they only appear when the incident includes sampled edges. Full metrics and training details are on the Models page.</p>
        </details>
      </div>
    </section>
  );
}
