import { useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { api } from '../api/client.js';
import { ReplayStrip } from '../components/ReplayBar.jsx';
import KnowledgeGraph from '../components/KnowledgeGraph.jsx';
import Modal from '../components/Modal.jsx';
import RagEvaluation from '../components/RagEvaluation.jsx';

// Everything the RAG pipeline can cite, by ATT&CK technique (GET /knowledge-base, /knowledge-base/{id}).
// The list starts with the techniques the live model predicts; "technique level" = procedure + CTI chunks
// linked to the technique itself; with none, retrieval falls back to other techniques of the same tactic.

const SOURCES = [
  { key: 'procedure', card: 'procedure', label: 'Procedures', title: 'ATT&CK procedures', unit: 'procedure chunks', what: 'Real examples of each technique' },
  { key: 'cti', card: 'cti', label: 'Reports', title: 'Threat reports', unit: 'report chunks', what: 'CTI-HAL and added reports, linked to techniques' },
  { key: 'cve', card: 'cve', label: 'CVE', title: 'CVE', unit: 'entries', what: 'Searched by product and weakness (CWE) for exploit techniques', linked: false },
];
const LEVEL = { procedure: 'Technique level', cti: 'Technique level', cve: 'Vulnerability' };

const techniqueLevel = (t) => (t.procedure || 0) + (t.cti || 0);
const fmt = (n) => (n ?? 0).toLocaleString('en-US');

function firstSentences(text, n = 2) {
  const parts = (text || '').match(/[^.!?]+[.!?]+/g) || [text || ''];
  return parts.slice(0, n).join('').trim();
}

function SourceCards({ kb }) {
  const by = Object.fromEntries(kb.sources.map((s) => [s.source, s]));
  // links counts sub-techniques too; older backends only send the catalog, which lists parent techniques
  const links = by.mitre?.links ?? kb.techniques.reduce((sum, t) => sum + t.mitigations, 0);
  const cards = [
    ...(kb.graph ? [{ key: 'graph', title: 'ATT&CK knowledge graph', n: kb.graph.nodes,
      unit: `nodes, ${fmt(kb.graph.relationships)} relationships, ${fmt(kb.graph.communities)} communities`,
      what: kb.graph.store === 'neo4j' ? 'GraphRAG retrieval, stored in Neo4j' : 'GraphRAG retrieval, held in memory' }] : []),
    { key: 'mitre', title: 'MITRE ATT&CK', n: by.mitre?.items, unit: `techniques and sub-techniques, ${fmt(links)} technique–mitigation links`, what: 'Definitions and mitigations' },
    ...SOURCES.map((s) => ({ key: s.key, title: s.title, n: by[s.card]?.items,
      unit: s.linked === false ? s.unit : `${s.unit}, linked to ${fmt(by[s.card]?.techniques_linked)} techniques`, what: s.what })),
  ];
  return (
    <div className="kb-cards">
      {cards.map((c) => (
        <section key={c.key} className="panel kb-card">
          <span className={`kb-card-title src-${c.key}`}>{c.title}</span>
          <strong className="kb-card-n">{fmt(c.n)}</strong>
          <span className="small muted">{c.unit}</span>
          <span className="kb-card-what">{c.what}</span>
        </section>
      ))}
    </div>
  );
}

// ---- Source map: how the ATT&CK knowledge graph is put together (node types, links, and the text evidence) ----
const MAP_COLOR = { mitre: '#A08CE0', cti: '#4FC3C8', seed: '#FF4040', text: '#E6EDF3', muted: '#9AA9BC', panel: '#1B2838', border: '#2A3B50', line: '#41566F' };
const TYPE_LABEL = { DataComponent: 'Data component', DetectionStrategy: 'Detection strategy' };
const MAP_BOXES = [
  { type: 'Tactic', x: 270, y: 16, unit: 'tactics' }, { type: 'Community', x: 530, y: 16, unit: 'communities' },
  { type: 'Group', x: 14, y: 110, w: 240, unit: 'threat groups' }, { type: 'Software', x: 14, y: 190, w: 240, unit: 'tools and malware' },
  { type: 'Campaign', x: 14, y: 270, w: 240, unit: 'campaigns' },
  { type: 'Mitigation', x: 750, y: 110, w: 236, unit: 'mitigations' }, { type: 'DetectionStrategy', x: 750, y: 190, w: 236, unit: 'strategies' },
  { type: 'DataComponent', x: 750, y: 270, w: 236, unit: 'data sources' },
  { type: 'Report', x: 335, y: 300, w: 330, unit: 'threat reports', source: 'cti' },
];
const MAP_W = 200, MAP_H = 56;
const wOf = (b) => b.w ?? MAP_W;
const TECH = { x: 400, y: 160, w: 200, h: 80 };

function SourceMap({ kb, onOpen }) {
  const g = kb.graph;
  if (!g?.node_types || !g?.relations) return null;
  const links = (type) => g.relations.filter((r) => r.source === type || r.target === type).reduce((n, r) => n + r.count, 0);
  const count = (s, rel, t) => g.relations.find((r) => r.source === s && r.relation === rel && r.target === t)?.count ?? 0;
  const by = Object.fromEntries(kb.sources.map((x) => [x.source, x]));
  const boxes = MAP_BOXES.filter((b) => g.node_types[b.type]);
  const at = Object.fromEntries(boxes.map((b) => [b.type, b]));
  const mid = (b) => ({ x: b.x + wOf(b) / 2, y: b.y + MAP_H / 2 });
  // what each box connects to: most link to the technique; detection data hangs off the detection strategies
  const target = (b) => (b.type === 'DataComponent' && at.DetectionStrategy ? at.DetectionStrategy : TECH);
  const edge = (b) => {
    const t = target(b);
    const a = mid(b);
    if (t !== TECH) return { x1: a.x, y1: b.y, x2: a.x, y2: t.y + MAP_H };
    const c = { x: TECH.x + TECH.w / 2, y: TECH.y + TECH.h / 2 };
    const x1 = b.x + wOf(b) < TECH.x ? b.x + wOf(b) : b.x > TECH.x + TECH.w ? b.x : a.x;
    const y1 = b.y + MAP_H < TECH.y ? b.y + MAP_H : b.y > TECH.y + TECH.h ? b.y : a.y;
    const x2 = x1 < TECH.x ? TECH.x : x1 > TECH.x + TECH.w ? TECH.x + TECH.w : c.x + (x1 - c.x) * 0.4;
    const y2 = y1 < TECH.y ? TECH.y : y1 > TECH.y + TECH.h ? TECH.y + TECH.h : c.y + (y1 - c.y) * 0.6;
    return { x1, y1, x2, y2 };
  };
  const uses = count('Group', 'USES', 'Technique') + count('Software', 'USES', 'Technique') + count('Campaign', 'USES', 'Technique');
  const added = g.added_reports ?? 0;
  const label = (b) => (b.type === 'Report'
    ? `${fmt(g.node_types.Report)} threat reports (${fmt(g.node_types.Report - added)} CTI-HAL, ${fmt(added)} added)`
    : `${fmt(g.node_types[b.type])} ${b.unit} · ${fmt(links(b.type))} links`);
  const open = (type) => (e) => {
    if (e.type === 'keydown' && e.key !== 'Enter' && e.key !== ' ') return;
    e.preventDefault();
    onOpen(type);
  };

  return (
    <section className="panel kb-map" aria-label="How the knowledge graph is built">
      <div className="panel-head">
        <h2>How the knowledge graph is built <span className="muted" style={{ fontWeight: 400 }}>· GraphRAG</span></h2>
        <span className="small muted">{fmt(g.nodes)} nodes and {fmt(g.relationships)} relationships, in {g.store === 'neo4j' ? 'Neo4j' : 'memory'}</span>
      </div>
      <div className="panel-body">
        <svg viewBox="0 0 1000 372" className="kg-svg" role="img"
          aria-label="Knowledge graph schema: threat groups, software and campaigns use techniques; techniques belong to tactics and communities, are mitigated and detected; threat reports describe techniques. Click a box to browse its nodes.">
          <defs>
            <marker id="kb-map-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M2 1L8 5L2 9" fill="none" stroke="context-stroke" strokeWidth="1.5" />
            </marker>
          </defs>
          {boxes.map((b) => {
            const e = edge(b);
            return <line key={`e-${b.type}`} {...e} stroke={MAP_COLOR.line} strokeWidth={1}
              strokeDasharray={b.type === 'Tactic' || b.type === 'Community' ? '3 3' : undefined} markerEnd="url(#kb-map-arrow)" />;
          })}
          <g className="kb-map-box" role="button" tabIndex={0} aria-label={`Browse ${fmt(g.node_types.Technique)} techniques`}
            onClick={open('Technique')} onKeyDown={open('Technique')}>
            <rect x={TECH.x} y={TECH.y} width={TECH.w} height={TECH.h} rx={8} fill="#3A1E24" stroke={MAP_COLOR.seed} strokeWidth={2} />
            <text x={TECH.x + TECH.w / 2} y={TECH.y + 26} fill={MAP_COLOR.text} fontSize={15} fontWeight={600} textAnchor="middle">Technique</text>
            <text x={TECH.x + TECH.w / 2} y={TECH.y + 46} fill={MAP_COLOR.muted} fontSize={11.5} textAnchor="middle">{fmt(g.node_types.Technique)} incl. sub-techniques</text>
            <text x={TECH.x + TECH.w / 2} y={TECH.y + 63} fill={MAP_COLOR.muted} fontSize={11.5} textAnchor="middle">{fmt(uses)} "uses" links</text>
          </g>
          {boxes.map((b) => {
            const color = b.source === 'cti' ? MAP_COLOR.cti : MAP_COLOR.mitre;
            return (
              <g key={b.type} className="kb-map-box" role="button" tabIndex={0} aria-label={`Browse ${label(b)}`}
                onClick={open(b.type)} onKeyDown={open(b.type)}>
                <title>{`${TYPE_LABEL[b.type] ?? b.type}: ${fmt(g.node_types[b.type])} nodes, ${fmt(links(b.type))} relationships. Click to browse.`}</title>
                <rect x={b.x} y={b.y} width={wOf(b)} height={MAP_H} rx={6} fill={MAP_COLOR.panel} stroke={MAP_COLOR.border} />
                <rect x={b.x} y={b.y + 8} width={3} height={MAP_H - 16} rx={1.5} fill={color} />
                <text x={b.x + 14} y={b.y + 23} fill={MAP_COLOR.text} fontSize={13} fontWeight={600}>{TYPE_LABEL[b.type] ?? b.type}</text>
                <text x={b.x + 14} y={b.y + 42} fill={MAP_COLOR.muted} fontSize={11.5}>{label(b)}</text>
              </g>
            );
          })}
        </svg>
        <div className="kb-map-foot small">
          <span><i style={{ background: MAP_COLOR.mitre }} />MITRE ATT&amp;CK (STIX)</span>
          <span><i style={{ background: MAP_COLOR.cti }} />Threat reports (CTI-HAL and added)</span>
          <span className="muted">
            Click a box to browse it. Text evidence: {fmt(by.procedure?.items)} procedure chunks, {fmt(by.cti?.items)} report chunks,
            {' '}{fmt(by.cve?.items)} CVE entries (CVE is text search only).
          </span>
        </div>
      </div>
    </section>
  );
}

// ---- Browse one node type of the graph (a source-map box), in a dialog ----
const NODE_ORIGIN = { 'cti-hal': 'CTI-HAL', upload: 'Uploaded', cisa: 'CISA auto sync' };
const PLURAL = { Tactic: 'Tactics', Community: 'Communities', Group: 'Threat groups', Software: 'Software', Campaign: 'Campaigns',
  Mitigation: 'Mitigations', DetectionStrategy: 'Detection strategies', DataComponent: 'Data components', Report: 'Threat reports', Technique: 'Techniques' };

function NodeDetail({ id, onTechnique }) {
  const [node, setNode] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    let live = true;
    setError(null);
    api.graphNode(id).then((n) => live && setNode(n)).catch((e) => live && setError(e.message));
    return () => { live = false; };
  }, [id]);
  if (error) return <p className="small muted">{error}</p>;
  if (!node) return <p className="small muted">Loading {id}…</p>;
  return (
    <div className={`kb-node-detail${node.id !== id ? ' is-stale' : ''}`} aria-busy={node.id !== id}>
      <span className="mono small muted">{node.id} · {TYPE_LABEL[node.type] ?? node.type}</span>
      <h3 style={{ margin: '2px 0 6px' }}>{node.name}</h3>
      {node.type === 'Report' && (
        <p className="small" style={{ margin: '0 0 8px' }}>
          <span className="tag">{NODE_ORIGIN[node.origin] ?? 'Report'}</span>
          {node.added_at && <span className="muted"> · added {when(node.added_at)}</span>}
        </p>
      )}
      {node.url && <a className="btn btn-sm" href={node.url} target="_blank" rel="noreferrer" style={{ marginBottom: 8 }}>Open source ↗</a>}
      {node.description && <p className="small" style={{ margin: '0 0 10px' }}>{firstSentences(node.description, 3)}</p>}
      <p className="small muted" style={{ margin: '0 0 6px' }}>
        {Object.entries(node.neighbours).map(([t, n]) => `${fmt(n)} ${TYPE_LABEL[t] ?? t}`).join(' · ') || 'No links'}
      </p>
      {node.technique_list.length > 0 && (
        <>
          <strong className="small">Linked techniques ({fmt(node.technique_list.length)})</strong>
          <ul className="kb-list kb-node-techs">
            {node.technique_list.map((t) => (
              <li key={t.technique_id}>
                <button type="button" className="linklike mono" onClick={() => onTechnique(t.technique_id)}>{t.technique_id}</button> {t.name}
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

function NodeBrowser({ type, onClose, onTechnique }) {
  const [q, setQ] = useState('');
  const [list, setList] = useState(null);
  const [error, setError] = useState(null);
  const [chosen, setChosen] = useState(null);
  useEffect(() => {
    let live = true;
    const timer = setTimeout(() => {
      api.graphNodes(type, q).then((r) => {
        if (!live) return;
        setList(r); setError(null);
        setChosen((c) => c ?? r.nodes[0]?.id ?? null);
      }).catch((e) => live && setError(e.message));
    }, q ? 200 : 0);
    return () => { live = false; clearTimeout(timer); };
  }, [type, q]);
  const isTech = type === 'Technique';
  return (
    <Modal wide title={`${PLURAL[type] ?? type}${list ? ` · ${fmt(list.total)}` : ''}`} onClose={onClose}>
      <div className="kb-browser">
        <div className="kb-browser-list">
          <input className="ctl" type="search" placeholder={`Search ${(PLURAL[type] ?? type).toLowerCase()} by name or ID`} value={q}
            onChange={(e) => setQ(e.target.value)} aria-label="Search nodes" autoFocus />
          {error && <p className="small muted">{error}</p>}
          {list && list.nodes.length === 0 && <p className="small muted">Nothing matches “{q}”.</p>}
          <ul role="listbox" aria-label={PLURAL[type] ?? type}>
            {(list?.nodes ?? []).map((n) => (
              <li key={n.id}>
                <button type="button" role="option" aria-selected={chosen === n.id} className={chosen === n.id ? 'is-on' : ''}
                  onClick={() => (isTech ? onTechnique(n.id) : setChosen(n.id))}>
                  <span className="kb-browser-name">{n.name}</span>
                  <span className="small muted mono">
                    {n.id}{n.type === 'Report' && n.origin ? ` · ${NODE_ORIGIN[n.origin]}` : ''}
                    {!isTech ? ` · ${fmt(n.techniques)} techniques` : ` · ${fmt(n.links)} links`}
                  </span>
                </button>
              </li>
            ))}
          </ul>
          {list && list.total > list.nodes.length && <p className="small muted">Showing {fmt(list.nodes.length)} of {fmt(list.total)}; search to narrow.</p>}
        </div>
        <div className="kb-browser-detail">
          {isTech ? <p className="small muted">Pick a technique to open it on this page.</p>
            : chosen ? <NodeDetail id={chosen} onTechnique={onTechnique} /> : null}
        </div>
      </div>
    </Modal>
  );
}

// ---- Threat reports added while running: upload or paste, CISA auto sync (app/library.py) ----
const ORIGIN_LABEL = { upload: 'Uploaded', cisa: 'CISA auto sync' };
const ACCEPT = '.pdf,.html,.htm,.md,.txt';
const MAX_FILE_MB = 15;

function readBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).split(',', 2)[1] || '');
    reader.onerror = () => reject(new Error('Could not read the file'));
    reader.readAsDataURL(file);
  });
}

function when(iso) {
  return iso ? new Date(iso).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—';
}

function AddedReports({ onChange, onSelectTechnique }) {
  const [docs, setDocs] = useState(null);
  const [sync, setSync] = useState(null);
  const [mode, setMode] = useState('file');
  const [file, setFile] = useState(null);
  const [title, setTitle] = useState('');
  const [url, setUrl] = useState('');
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(null);           // 'add' | 'sync' | doc id being removed
  const [message, setMessage] = useState(null);
  const [error, setError] = useState(null);
  const [confirm, setConfirm] = useState(null);

  const load = () => api.documents().then((r) => { setDocs(r.documents); setSync(r.sync); }).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  const add = async (e) => {
    e.preventDefault();
    setError(null); setMessage(null);
    if (mode === 'file' && !file) { setError('Choose a file first.'); return; }
    if (mode === 'text' && text.trim().length < 200) { setError('Paste at least 200 characters of the report.'); return; }
    if (mode === 'file' && file.size > MAX_FILE_MB * 1024 * 1024) { setError(`The file is larger than ${MAX_FILE_MB} MB.`); return; }
    setBusy('add');
    try {
      const body = mode === 'file'
        ? { filename: file.name, content_base64: await readBase64(file), title: title.trim() || undefined, url: url.trim() || undefined }
        : { text, title: title.trim() || undefined, url: url.trim() || undefined };
      const doc = await api.addDocument(body);
      setMessage(`Added ${doc.doc_id} "${doc.title}": ${doc.chunk_count} chunk${doc.chunk_count === 1 ? '' : 's'}, linked to ${doc.techniques.length ? doc.techniques.join(', ') : 'no technique'}`
        + `${doc.model_techniques.length ? ` (the model predicts ${doc.model_techniques.join(', ')})` : ''}. Explanations and the incident chat can cite it now.`);
      setFile(null); setTitle(''); setUrl(''); setText('');
      e.target.reset?.();
      await load();
      onChange();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(null);
    }
  };

  const syncNow = async () => {
    setError(null); setMessage(null); setBusy('sync');
    try {
      const r = await api.syncKnowledge();
      setSync(r.sync);
      setMessage(r.added.length
        ? `Synced: added ${r.added.map((d) => `${d.doc_id} "${d.title}"`).join(', ')}.`
        : `Synced: no new advisories about the model's techniques${r.skipped ? ` (${r.skipped} others skipped)` : ''}.`);
      if (r.errors.length) setError(r.errors[0]);
      await load();
      if (r.added.length) onChange();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(null);
    }
  };

  const remove = async (id) => {
    setBusy(id); setError(null); setMessage(null);
    try {
      await api.deleteDocument(id);
      setConfirm(null);
      await load();
      onChange();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(null);
    }
  };

  return (
    <section className="panel kb-added" aria-label="Threat reports added to the knowledge base">
      <div className="panel-head">
        <h2>Add threat intelligence</h2>
        <span className="small muted">New reports are chunked, linked to ATT&amp;CK techniques, embedded and added to the knowledge graph. Detection does not change.</span>
      </div>
      <div className="panel-body kb-added-body">
        <form className="kb-add-form" onSubmit={add}>
          <div className="seg" role="group" aria-label="How to add the report">
            <button type="button" aria-pressed={mode === 'file'} onClick={() => setMode('file')}>Upload a file</button>
            <button type="button" aria-pressed={mode === 'text'} onClick={() => setMode('text')}>Paste text</button>
          </div>
          {mode === 'file' ? (
            <label className="small kb-file">
              <span className="muted">PDF, HTML, Markdown or text, up to {MAX_FILE_MB} MB</span>
              <input type="file" accept={ACCEPT} aria-label="Report file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            </label>
          ) : (
            <textarea className="ctl" rows={6} placeholder="Paste the report text here" aria-label="Report text"
              value={text} onChange={(e) => setText(e.target.value)} />
          )}
          <div className="kb-add-row">
            <input className="ctl" placeholder={mode === 'file' ? 'Title (default: from the file)' : 'Title'} aria-label="Title" value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} />
            <input className="ctl" placeholder="Source link, e.g. https://www.cisa.gov/..." aria-label="Source link" value={url} onChange={(e) => setUrl(e.target.value)} maxLength={500} />
            <button className="btn btn-primary" type="submit" disabled={busy === 'add'}>{busy === 'add' ? 'Adding…' : 'Add to knowledge base'}</button>
          </div>
        </form>

        <div className="kb-sync">
          <div>
            <strong>CISA advisories</strong>
            <span className="small muted">
              {sync?.enabled ? ` Auto sync every ${sync.every_hours} h` : ' Auto sync off'}
              {' · '}last sync {when(sync?.last_sync)}
              {sync?.last_error ? <span className="warn-text" title={sync.last_error}> · last attempt failed: {sync.last_error.length > 140 ? `${sync.last_error.slice(0, 140)}…` : sync.last_error}</span> : null}
            </span>
            <span className="small muted">Adds new CISA cybersecurity advisories that mention a technique the live model can predict.</span>
          </div>
          <button className="btn" onClick={syncNow} disabled={busy === 'sync' || sync?.running}>{busy === 'sync' ? 'Syncing…' : 'Sync now'}</button>
        </div>

        {message && <div className="note small" role="status">{message}</div>}
        {error && <div className="note note-warn small" role="alert">{error}</div>}

        {docs && docs.length > 0 && (
          <ul className="kb-docs">
            {docs.map((d) => (
              <li key={d.doc_id} className="kb-doc">
                <div className="kb-doc-main">
                  <span className="mono small muted">{d.doc_id}</span>
                  {d.url ? <a href={d.url} target="_blank" rel="noreferrer"><strong>{d.title}</strong></a> : <strong>{d.title}</strong>}
                  <span className="tag">{ORIGIN_LABEL[d.origin] ?? d.origin}</span>
                </div>
                <div className="small muted">
                  Added {when(d.added_at)} by {d.added_by} · {d.chunk_count} chunk{d.chunk_count === 1 ? '' : 's'}
                  {d.published ? ` · published ${when(d.published)}` : ''}
                </div>
                <div className="kb-doc-techs">
                  {d.techniques.length === 0 && <span className="small muted">No technique found in the text</span>}
                  {d.techniques.map((t) => (
                    <button key={t} type="button" className={`chip${d.model_techniques.includes(t.split('.')[0]) ? ' chip-on' : ''}`}
                      onClick={() => onSelectTechnique(t.split('.')[0])} title={d.model_techniques.includes(t.split('.')[0]) ? 'A technique the model predicts' : 'Open in the list'}>{t}</button>
                  ))}
                </div>
                <div className="kb-doc-actions">
                  {confirm === d.doc_id ? (
                    <>
                      <span className="small">Remove it from the knowledge base?</span>
                      <button className="btn btn-sm" onClick={() => remove(d.doc_id)} disabled={busy === d.doc_id}>Remove</button>
                      <button className="btn btn-sm btn-ghost" onClick={() => setConfirm(null)}>Keep</button>
                    </>
                  ) : (
                    <button className="btn btn-sm btn-ghost" onClick={() => setConfirm(d.doc_id)}>Remove</button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
        {docs && docs.length === 0 && <p className="small muted" style={{ margin: 0 }}>No reports added yet. The knowledge base holds the built-in ATT&amp;CK, CTI-HAL and CVE sources.</p>}
      </div>
    </section>
  );
}

function TechniqueList({ kb, selected, onSelect }) {
  const [query, setQuery] = useState('');
  const [all, setAll] = useState(false);
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return kb.techniques
      .filter((t) => (all || t.detector_class) && (!q || t.technique_id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q)))
      .sort((a, b) => techniqueLevel(b) - techniqueLevel(a) || a.technique_id.localeCompare(b.technique_id));
  }, [kb, query, all]);
  const max = Math.max(1, ...rows.map(techniqueLevel));
  const predicted = kb.techniques.filter((t) => t.detector_class).length;

  return (
    <section className="panel kb-list-panel">
      <div className="panel-head" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
        <h2>{all ? 'All ATT&CK techniques' : 'Techniques the model predicts'}</h2>
        <span className="small muted">Number = technique-level chunks (procedures + CTI). Amber = no technique-level evidence, so retrieval falls back to the tactic. Select one to browse its sources.</span>
      </div>
      <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <input className="ctl" type="search" placeholder="Filter by ID or name" aria-label="Search techniques"
          value={query} onChange={(e) => setQuery(e.target.value)} />
        <label className="small" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
          Show all ATT&CK techniques ({kb.techniques.length}) instead of the {predicted} the model predicts
        </label>
        <ul className="kb-tech-list">
          {rows.map((t) => {
            const n = techniqueLevel(t);
            const fallback = n === 0;
            return (
              <li key={t.technique_id}>
                <button type="button" className={`kb-tech${selected === t.technique_id ? ' is-selected' : ''}`}
                  aria-pressed={selected === t.technique_id} onClick={() => onSelect(t.technique_id)}>
                  <span className="kb-tech-name"><span className="mono muted">{t.technique_id}</span> {t.name}</span>
                  <span className="kb-tech-count">
                    <strong className="mono">{fmt(n)}</strong>
                    <span className={`small ${fallback ? 'kb-fallback' : 'muted'}`}>{fallback ? 'Tactic fallback' : 'Technique level'}</span>
                  </span>
                  <span className="kb-bar"><span style={{ width: `${fallback ? 4 : Math.max(3, (n / max) * 100)}%`, background: fallback ? 'var(--sev-medium)' : 'var(--accent)' }} /></span>
                </button>
              </li>
            );
          })}
          {rows.length === 0 && <li className="small muted">No technique matches.</li>}
        </ul>
        <div className="kb-legend small muted">
          <span><i style={{ background: 'var(--accent)' }} />Technique-level chunks</span>
          <span><i style={{ background: 'var(--sev-medium)' }} />Tactic fallback only</span>
        </div>
      </div>
    </section>
  );
}

// technique neighbourhoods already fetched, so switching back and forth does not reload (and flash)
const graphCache = new Map();
const loadGraph = (id, version) => {
  const key = `${id}@${version}`;
  if (!graphCache.has(key)) graphCache.set(key, api.knowledgeGraph(id).catch((e) => { graphCache.delete(key); throw e; }));
  return graphCache.get(key);
};

function TechniqueGraph({ id, version }) {
  const [view, setView] = useState(null);       // kept while the next technique loads
  const [error, setError] = useState(null);
  useEffect(() => {
    let live = true;
    setError(null);
    loadGraph(id, version).then((v) => live && setView({ id, ...v })).catch((e) => live && setError(e.message));
    return () => { live = false; };
  }, [id, version]);
  if (error) return <p className="small muted">{error}</p>;
  if (!view) return <div className="kb-graph-wait small muted">Walking the graph around {id}…</div>;
  return (
    <div className={view.id !== id ? 'is-stale' : ''} aria-busy={view.id !== id}>
      <KnowledgeGraph trace={{ graph: view.graph }} variant="kb" reports={view.reports} />
    </div>
  );
}

function Detail({ id, hasGraph, version }) {
  const [page, setPage] = useState(null);       // the previous technique stays on screen until the next one arrives
  const [error, setError] = useState(null);
  const [tab, setTab] = useState('procedure');
  const tabRef = useRef(tab);
  tabRef.current = tab;
  useEffect(() => {
    let live = true;
    setError(null);
    if (hasGraph) loadGraph(id, version).catch(() => {});   // warm the Graph tab
    api.knowledgeTechnique(id).then((p) => {
      if (!live) return;
      setPage(p);
      // keep the open tab when the new technique has it; otherwise open the first source with entries
      const cur = tabRef.current;
      if (cur !== 'graph' && cur !== 'mitre' && !(p.counts[cur] > 0)) setTab(SOURCES.find((x) => p.counts[x.key] > 0)?.key ?? 'mitre');
    }).catch((e) => live && setError(e.message));
    return () => { live = false; };
  }, [id, version, hasGraph]);

  if (error) return <section className="panel kb-detail empty">{error}</section>;
  if (!page) return <section className="panel kb-detail empty">Loading {id}…</section>;
  const stale = page.technique_id !== id;
  const tabs = [{ key: 'mitre', label: 'MITRE', n: 1 + page.mitigations.length }, ...SOURCES.map((s) => ({ key: s.key, label: s.label, n: page.counts[s.key] })),
    ...(hasGraph ? [{ key: 'graph', label: 'Graph' }] : [])];
  const items = page.items[tab] ?? [];
  const source = SOURCES.find((s) => s.key === tab);

  return (
    <section className={`panel kb-detail${stale ? ' is-stale' : ''}`} aria-busy={stale} aria-label={`${page.technique_id} ${page.name}`}>
      <div className="panel-body" style={{ paddingTop: 18, display: 'flex', flexDirection: 'column', gap: 12 }}>
        <span className="mono muted small">{page.technique_id} · {page.tactics.join(', ')}</span>
        <h2 style={{ margin: 0 }}>{page.name}</h2>
        <p className="muted" style={{ margin: 0 }}>{firstSentences(page.description)}</p>
        {page.url && <a className="btn btn-sm" style={{ alignSelf: 'flex-start' }} href={page.url} target="_blank" rel="noreferrer">Open on MITRE ATT&CK ↗</a>}
        <div role="tablist" className="tabs">
          {tabs.map((t) => (
            <button key={t.key} role="tab" className="tab" aria-selected={tab === t.key} onClick={() => setTab(t.key)}>
              {t.label}{t.n != null && <span className="count">{fmt(t.n)}</span>}
            </button>
          ))}
        </div>

        {tab === 'graph' ? <TechniqueGraph id={id} version={version} /> : tab === 'mitre' ? (
          <div className="kb-items" style={{ marginTop: 0 }}>
            <div className="kb-item">
              <div className="kb-item-head"><span className="mono small muted">{page.technique_id}</span><span className="tag">Definition</span></div>
              <strong>{page.name}</strong>
              <p>{page.description}</p>
              {page.platforms.length > 0 && <p className="small">Platforms: {page.platforms.join(', ')}</p>}
            </div>
            {page.mitigations.length > 0 && (
              <div className="kb-item">
                <div className="kb-item-head"><strong>Mitigations</strong><span className="tag">Response tab</span></div>
                <ul className="kb-list">{page.mitigations.map((m) => <li key={m.mitigation_id}><span className="mono muted">{m.mitigation_id}</span> {m.name}</li>)}</ul>
              </div>
            )}
            {page.subtechniques.length > 0 && (
              <div className="kb-item">
                <strong>Sub-techniques</strong>
                <ul className="kb-list">{page.subtechniques.map((s) => <li key={s.technique_id}><span className="mono muted">{s.technique_id}</span> {s.name}</li>)}</ul>
              </div>
            )}
          </div>
        ) : items.length === 0 ? (
          <p className="small muted">
            {tab === 'cve' ? 'CVE records are only searched for exploit techniques (T1190, T1210, T1203, T1211, T1212, T1068).'
              : `No ${source.label} chunks are linked to ${page.technique_id}; retrieval uses other techniques of the same tactic.`}
          </p>
        ) : (
          <div className="kb-items" style={{ marginTop: 0 }}>
            {items.map((it) => (
              <div key={it.id} className="kb-item">
                <div className="kb-item-head">
                  {it.url ? <a className="mono small" href={it.url} target="_blank" rel="noreferrer">{it.ref}</a> : <span className="mono small muted">{it.ref}</span>}
                  <span className="tag">{LEVEL[tab]}</span>
                </div>
                <strong>{it.title}</strong>
                <p>{it.text}</p>
              </div>
            ))}
          </div>
        )}
        {source && page.counts[tab] > items.length && (
          <p className="small muted" style={{ margin: 0 }}>Showing {items.length} of {fmt(page.counts[tab])} entries.</p>
        )}
      </div>
    </section>
  );
}

export default function KnowledgeBase() {
  const [kb, setKb] = useState(null);
  const [error, setError] = useState(null);
  const [params, setParams] = useSearchParams();
  const loadKb = () => api.knowledgeBase().then(setKb).catch((e) => setError(e.message));
  useEffect(() => { loadKb(); }, []);
  const [version, setVersion] = useState(0);        // bumps after a report is added or removed
  const [browse, setBrowse] = useState(null);       // node type open in the browser dialog
  const [metrics, setMetrics] = useState(null);
  useEffect(() => { api.metrics().then(setMetrics).catch(() => {}); }, []);

  const firstPredicted = useMemo(() => (kb?.techniques ?? []).filter((t) => t.detector_class)
    .sort((a, b) => techniqueLevel(b) - techniqueLevel(a))[0]?.technique_id, [kb]);
  const selected = params.get('t') || firstPredicted;
  const select = (id) => setParams({ t: id }, { replace: true });

  return (
    <>
      <ReplayStrip />
      <div className="page">
        <header className="page-head">
          <div>
            <h1>Knowledge base</h1>
            <p>Everything the RAG pipeline can cite when it explains an incident{kb ? ` · retrieval: ${kb.retrieval}` : ''}.</p>
          </div>
        </header>
        {error && <section className="panel empty">{error}</section>}
        {kb && (
          <>
            <SourceCards kb={kb} />
            <SourceMap kb={kb} onOpen={setBrowse} />
            <AddedReports onChange={() => { loadKb(); setVersion((v) => v + 1); }} onSelectTechnique={select} />
            <div className="kb-layout">
              <TechniqueList kb={kb} selected={selected} onSelect={select} />
              {selected && <Detail id={selected} version={version} hasGraph={Boolean(kb.graph)} />}
            </div>
          </>
        )}
        <RagEvaluation metrics={metrics} />
        {browse && (
          <NodeBrowser type={browse} onClose={() => setBrowse(null)}
            onTechnique={(t) => {
              setBrowse(null);
              select(t);
              setTimeout(() => document.querySelector('.kb-detail')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50);
            }} />
        )}
      </div>
    </>
  );
}
