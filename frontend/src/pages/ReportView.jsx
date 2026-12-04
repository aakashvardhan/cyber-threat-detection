import { useEffect, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api } from '../api/client.js';
import { AttackFlow, DailyLine, Donut, Gauge, HBars, KgContext, PAPER, StatusTimeline, WindowBars } from '../components/ReportCharts.jsx';
import { evidenceLabel } from '../utils/evidence.js';
import { dateTime, num, prob } from '../utils/format.js';
import { STATUS_LABEL } from '../utils/incidents.js';

// One saved report (GET /reports/{id}), drawn as a white page of charts. Download PDF saves the page itself as a
// PDF file (html2pdf: the page is rendered to canvas, then to PDF pages), so no print dialog is needed.

const SOURCE_LABEL = { mitre: 'MITRE ATT&CK', graph: 'Knowledge graph', procedure: 'ATT&CK procedure', cti: 'CTI-HAL report', cve: 'CVE' };
const STATUS_COLOR = { closed: PAPER.green, contained: '#7cc7a3', investigating: PAPER.amber, confirmed: PAPER.coral, new: PAPER.blue, dismissed: PAPER.grey };

const minutesBetween = (a, b) => (a && b ? Math.max(0, Math.round((new Date(b) - new Date(a)) / 60000)) : null);

/** File name for the PDF, e.g. RPT-0012_INC-0006_Active-Scanning.pdf */
export function pdfName(r) {
  const s = r.sections?.[0];
  const tail = r.type === 'incident' && s ? `${s.incident_id}_${(s.technique_name || s.technique_id || '').replace(/[^A-Za-z0-9]+/g, '-')}` : 'Summary';
  return `${r.report_id}_${tail}.pdf`.replace(/-+\.pdf$/, '.pdf');
}

/** Save the rendered report element as a PDF file. */
export async function downloadPdf(el, report) {
  const { default: html2pdf } = await import('html2pdf.js');
  await html2pdf().set({
    margin: [10, 10, 12, 10],
    filename: pdfName(report),
    image: { type: 'jpeg', quality: 0.95 },
    html2canvas: { scale: 2, backgroundColor: '#ffffff', useCORS: true },
    jsPDF: { unit: 'mm', format: 'a4', orientation: 'portrait' },
    pagebreak: { mode: ['css', 'legacy'], avoid: ['.rp-block', 'tr'] },
  }).from(el).save();
}

function Kpi({ label, children, sub }) {
  return <div className="rp-kpi"><span>{label}</span>{children}{sub && <small>{sub}</small>}</div>;
}

function Block({ n, title, children, note, wide }) {
  return (
    <section className={`rp-block${wide ? ' rp-wide' : ''}`}>
      <h3>{n ? `${n}. ` : ''}{title}</h3>
      {children}
      {note && <p className="rp-note">{note}</p>}
    </section>
  );
}

function IncidentSection({ s, index, total, r }) {
  const ex = s.explanation || {};
  const me = s.model_explanation || {};
  // the top-k chunks the explanation is written from (older reports: everything but knowledge-graph facts)
  const evidence = (s.evidence || []).filter((e) => e.source !== 'graph');
  const timeline = s.timeline || [];
  const at = (st) => timeline.find((t) => t.status === st)?.at;
  const confirmAt = at('investigating') || at('confirmed');
  const contain = minutesBetween(confirmAt, at('contained'));
  const close = minutesBetween(confirmAt, at('closed'));
  const w = s.window || {};
  const applied = (s.mitigations || []).filter((m) => m.applied);
  const notApplied = (s.mitigations || []).filter((m) => !m.applied);
  const notes = (s.activity || []).filter((a) => a.note && !a.report_id);
  return (
    <section className="rp-section">
      {total > 1 && <h2>{index + 1}. {s.incident_id} · {s.technique_name || s.technique_id}</h2>}
      {(s.conclusion || s.dismiss_reason) && (
        <div className={`rp-conclusion${s.dismiss_reason ? ' is-dismissed' : ''}`}>
          {s.conclusion ? <>Conclusion: {s.conclusion}</> : <>Dismissed as a false positive: {s.dismiss_reason}</>}
        </div>
      )}
      <div className="rp-kpis">
        <Kpi label="Attack probability"><Gauge value={s.max_attack_probability} label="Attack probability" /></Kpi>
        <Kpi label="Hosts reached" sub={`${num(s.edge_count)} edges${w.top_ports?.length ? ` · ports ${w.top_ports.join(', ')}` : ''}`}><b>{num(s.target_count)}</b></Kpi>
        <Kpi label="Sources cited" sub="top retrieved chunks"><b>{num(evidence.length)}</b></Kpi>
        <Kpi label={contain != null ? 'Confirm → contain' : 'Status'} sub={close != null ? `closed after ${close} min` : r.kind === 'draft' ? 'draft report' : null}>
          <b>{contain != null ? `${contain} min` : STATUS_LABEL[s.status] || s.status}</b>
        </Kpi>
      </div>

      <div className="rp-grid">
        <Block n={1} title="Attack graph" wide
          note={w.targets != null ? `In the batch that arrived ${dateTime(w.seen_at || w.window_start)}, ${s.source_ip} made ${num(w.attempts)} connection attempts to ${num(w.targets)} hosts; the model flagged ${num(w.flagged_links)} of the ${num(w.links)} links around it. Line width is the number of connections; red lines were flagged.` : null}>
          {w.ports?.length ? <AttackFlow source={s.source_ip} ports={w.ports} targets={w.targets} />
            : <p className="rp-note">The per-port breakdown is in reports written by console v0.10 and later.</p>}
        </Block>
        <Block n={2} title="When it happened" note={`Flagged edges per batch (5 minutes of traffic each), ${dateTime(s.first_seen)} to ${dateTime(s.last_seen)}. Red: attack probability ≥ 0.80.`}>
          <WindowBars rows={s.traffic} />
        </Block>
        <Block n={3} title="Response timeline" note="Analyst time, not traffic time.">
          <StatusTimeline steps={timeline} />
        </Block>
        <Block n={4} title="Why it was flagged">
          <p className="rp-label">Technique the model chose</p>
          <HBars rows={(s.mitre_candidates || []).map((c) => ({ label: `${c.technique_id} ${c.name}`, value: c.confidence, color: c.rank === 1 ? PAPER.blue : '#9cc3e4' }))}
            max={1} format={(v) => Number(v).toFixed(2)} />
          {me.status === 'ready' && (
            <>
              <p className="rp-label">Features that drove the score (GNNExplainer)</p>
              <HBars rows={(me.edge_features || []).slice(0, 5).map((f) => ({ label: f.label, value: f.share }))} color={PAPER.amber} max={1}
                format={(v) => Number(v).toFixed(2)} />
            </>
          )}
          {ex.status === 'ready' && (
            <p className="rp-paragraph">{(ex.sentences || []).map((x, i) => <span key={i}>{x.text}{x.citations?.length > 0 && <span className="rp-cite"> [{x.citations.map((c) => c.replace(/^E/, '')).join('][')}]</span>}{' '}</span>)}</p>
          )}
        </Block>
        <Block n={5} title="Sources the explanation cites" note="The top retrieved chunks, in retrieval order; bar length is their similarity to the incident.">
          {evidence.length ? (
            <HBars rows={evidence.map((e, i) => ({ label: `[${i + 1}] ${e.source_label || evidenceLabel(e, SOURCE_LABEL)} · ${e.title}`.slice(0, 60), value: e.similarity ?? 0 }))}
              color={PAPER.blue} max={1} format={(v) => Number(v).toFixed(2)} />
          ) : <p className="rp-note">No sources were retrieved.</p>}
        </Block>
        <Block n={6} title="Mitigations">
          {applied.length + (s.custom_mitigations?.length || 0) === 0 && <p className="rp-note">None applied.</p>}
          <ul className="rp-checks">
            {applied.map((m) => <li key={m.mitigation_id} className="is-on">✓ {m.mitigation_id} {m.name}</li>)}
            {(s.custom_mitigations || []).map((m) => <li key={m} className="is-on">✓ {m} <span className="rp-tag">Custom</span></li>)}
            {notApplied.map((m) => <li key={m.mitigation_id}>– {m.mitigation_id} {m.name} <span className="rp-tag">not applied</span></li>)}
          </ul>
          {notes.length > 0 && <p className="rp-note">What was done: {notes[notes.length - 1].note}</p>}
        </Block>
        <Block n={7} title="Knowledge-graph context" wide>
          {s.kg_context ? <KgContext ctx={s.kg_context} technique={s.technique_id} /> : <p className="rp-note">No GraphRAG context for this incident.</p>}
          {ex.next_steps?.length > 0 && (<><p className="rp-label">Suggested next steps</p><ol className="rp-sentences">{ex.next_steps.map((x, i) => <li key={i}>{x}</li>)}</ol></>)}
        </Block>
      </div>

      <div className="rp-appendix">
        <h3>Appendix</h3>
        <h4>A. Evidence cited</h4>
        <ol className="rp-evidence">
          {evidence.map((e, i) => <li key={e.evidence_id}><strong>[{i + 1}] {e.source_label || evidenceLabel(e, SOURCE_LABEL)}: {e.title}</strong>{e.similarity != null ? ` · similarity ${Number(e.similarity).toFixed(2)}` : ''}{e.url ? ` · ${e.url}` : ''}<br /><span>{e.text}</span></li>)}
        </ol>
        <h4>B. Analyst activity</h4>
        {s.activity?.length ? (
          <table className="rp-table"><tbody>{s.activity.map((a, i) => (
            <tr key={i}><td className="mono">{dateTime(a.at)}</td><td>{a.actor}</td><td>{STATUS_LABEL[a.status] || a.status}{a.correction ? ' (correction)' : ''}</td>
              <td>{[a.reason && `Reason: ${a.reason}`, a.conclusion && `Conclusion: ${a.conclusion}`, a.note,
                a.custom_mitigations?.length && `Own actions: ${a.custom_mitigations.join('; ')}`].filter(Boolean).join(' · ')}</td></tr>
          ))}</tbody></table>
        ) : <p className="rp-note">No analyst activity.</p>}
        {s.chat?.length > 0 && (<><h4>C. Questions asked</h4>{s.chat.map((m, i) => <p key={i} className="rp-chat"><strong>{m.role === 'user' ? 'Q' : 'A'}:</strong> {m.text}</p>)}</>)}
        {s.edges?.length > 0 && (
          <>
            <h4>{s.chat?.length ? 'D' : 'C'}. Edges{s.edges.length < s.edge_count ? ` (first ${s.edges.length} of ${s.edge_count})` : ''}</h4>
            <table className="rp-table"><thead><tr><th>Window (UTC)</th><th>Target</th><th>p</th></tr></thead>
              <tbody>{s.edges.map((e) => <tr key={e.event_id}><td>{dateTime(e.seen_at || e.window_start)}</td><td className="mono">{e.destination_ip}</td><td className="mono">{prob(e.attack_probability)}</td></tr>)}</tbody></table>
          </>
        )}
      </div>
    </section>
  );
}

function SummarySection({ s }) {
  const handled = s.handled ?? (s.by_status.contained || 0) + (s.by_status.closed || 0) + (s.by_status.dismissed || 0);
  const order = ['closed', 'contained', 'investigating', 'confirmed', 'new', 'dismissed'];
  const parts = order.filter((k) => s.by_status[k]).map((k) => ({ label: STATUS_LABEL[k], value: s.by_status[k], color: STATUS_COLOR[k] }));
  const dismissed = s.by_status.dismissed || 0;
  return (
    <section className="rp-section">
      <div className="rp-kpis">
        <Kpi label="Incidents" sub={`${num(s.edges)} edges`}><b>{num(s.incident_count)}</b></Kpi>
        <Kpi label="High-confidence, open"><b>{num(s.high_confidence_open)}</b></Kpi>
        <Kpi label="False positives" sub={s.incident_count ? `${Math.round((dismissed / s.incident_count) * 100)}% dismissed` : null}><b>{num(dismissed)}</b></Kpi>
        <Kpi label="Median confirm → contain"><b>{s.median_minutes_to_contain != null ? `${s.median_minutes_to_contain} min` : '—'}</b></Kpi>
      </div>
      <ul className="rp-overview">{s.overview.map((x, i) => <li key={i}>{x}</li>)}</ul>
      <div className="rp-grid">
        <Block title="By status" note={`${num(handled)} of ${num(s.incident_count)} handled (contained, closed or dismissed).`}>
          <Donut parts={parts} center={num(s.incident_count)} />
        </Block>
        <Block title="Incidents per day" note="Blue: all incidents. Red: high-confidence. Traffic dates.">
          <DailyLine days={s.by_day} />
        </Block>
        <Block title="By tactic"><HBars rows={s.by_tactic.slice(0, 8).map((t) => ({ label: t.tactic, value: t.incidents }))} color={PAPER.violet} /></Block>
        <Block title="Top techniques"><HBars rows={s.by_technique.slice(0, 8).map((t) => ({ label: `${t.technique_id} ${t.name}`, value: t.incidents }))} color={PAPER.blue} /></Block>
        <Block title="Most active sources" note="Bar: incidents. Right: hosts targeted.">
          <HBars rows={s.top_sources.slice(0, 8).map((x) => ({ label: x.source_ip, value: x.incidents }))} color={PAPER.coral}
            format={(v) => v} />
        </Block>
        <Block title="Why incidents were dismissed">
          {s.dismiss_reasons?.length ? <HBars rows={s.dismiss_reasons.map((d) => ({ label: d.reason, value: d.incidents }))} color={PAPER.grey} />
            : <p className="rp-note">None dismissed.</p>}
        </Block>
        <Block title="Mitigations applied" wide>
          {s.mitigations_applied.length ? <HBars rows={s.mitigations_applied.slice(0, 10).map((m) => ({ label: m.mitigation_id, value: m.incidents }))} color={PAPER.green} labelWidth={240} />
            : <p className="rp-note">None applied yet.</p>}
        </Block>
      </div>
      <div className="rp-appendix">
        <h3>Appendix: incidents{s.incidents_listed < s.incident_count ? ` (top ${s.incidents_listed} by attack probability)` : ''}</h3>
        <table className="rp-table">
          <thead><tr><th>Incident</th><th>Technique</th><th>Source</th><th>Targets</th><th>p</th><th>Status</th></tr></thead>
          <tbody>{s.incidents.map((i) => (
            <tr key={i.incident_id}><td className="mono">{i.incident_id}</td><td>{i.technique_id} {i.technique_name}</td><td className="mono">{i.source_ip}</td>
              <td>{num(i.target_count)}</td><td className="mono">{prob(i.max_attack_probability)}</td><td>{STATUS_LABEL[i.status] || i.status}</td></tr>
          ))}</tbody>
        </table>
      </div>
    </section>
  );
}

/** The report as a white page (also used in the close dialog's preview). */
export function ReportDocument({ report: r, docRef }) {
  const s = r.sections?.[0];
  const kind = r.kind === 'final' ? `Final${r.version > 1 ? ` v${r.version}` : ''}` : r.kind === 'draft' ? 'Draft' : null;
  const headline = r.type === 'summary'
    ? `${num(r.summary.incident_count)} incidents, ${Math.round(((r.summary.handled ?? 0) / Math.max(1, r.summary.incident_count)) * 100)}% handled`
    : r.title;
  return (
    <article className="rp-doc" ref={docRef}>
      <header className="rp-head">
        <p className="rp-kicker">
          {r.report_id} · {r.type === 'incident' ? 'Incident report' : 'Summary report'}
          {kind && <span className={`rp-kind${r.kind === 'final' ? ' is-final' : ''}`}>{kind}</span>}
          {r.superseded_by && <span className="rp-kind">Superseded by {r.superseded_by}</span>}
          {' '}· {dateTime(r.created_at)}{r.created_by ? ` by ${r.created_by}` : ''}
        </p>
        <h1>{headline}</h1>
        <p className="rp-sub">
          {r.type === 'incident' && s ? <>{s.tactic} · from <span className="mono">{s.source_ip}</span> · {dateTime(s.first_seen)}</>
            : <>{r.title} · high-confidence at {Number(r.high_confidence).toFixed(2)}</>}
        </p>
      </header>
      {r.type === 'incident'
        ? r.sections.map((sec, i) => <IncidentSection key={sec.incident_id} s={sec} index={i} total={r.sections.length} r={r} />)
        : <SummarySection s={r.summary} />}
      <footer className="rp-foot">
        Threat Console · recorded UWF Zeek traffic · threshold {Number(r.threshold).toFixed(2)}. Explanations are written by an LLM from the
        cited evidence and should be checked against it; model scores are not calibrated probabilities.
      </footer>
    </article>
  );
}

export default function ReportView() {
  const { id } = useParams();
  const [r, setR] = useState(null);
  const [error, setError] = useState(null);
  const [saving, setSaving] = useState(false);
  const doc = useRef(null);
  useEffect(() => { setR(null); api.report(id).then(setR).catch((e) => setError(e.message)); }, [id]);
  const save = async () => {
    setSaving(true);
    try { await downloadPdf(doc.current, r); } catch (e) { setError(`The PDF couldn't be made: ${e.message}`); } finally { setSaving(false); }
  };

  return (
    <div className="page report-page">
      <div className="report-toolbar">
        <Link to="/reports">← Reports</Link>
        <button className="btn btn-primary" disabled={!r || saving} onClick={save}>{saving ? 'Making the PDF…' : 'Download PDF'}</button>
        {r && <span className="small muted">{pdfName(r)}</span>}
      </div>
      {error && <section className="panel empty" role="alert">{error}</section>}
      {r && <ReportDocument report={r} docRef={doc} />}
    </div>
  );
}
