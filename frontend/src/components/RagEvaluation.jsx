// GraphRAG and explanation-layer evaluation (from metrics.json), shown at the bottom of the Knowledge base page.

const fmt = (v) => (v == null ? '—' : Number(v).toFixed(3));
const pct = (v) => (v == null ? '—' : `${Math.round(v * 100)}%`);

function Stat({ label, value, sub }) {
  return (
    <div className="kpi">
      <span className="kpi-label">{label}</span>
      <span className="kpi-value" style={{ fontSize: 24 }}>{value}</span>
      {sub && <span className="kpi-sub muted">{sub}</span>}
    </div>
  );
}

const JUDGE = [
  ['contextual_precision', 'Contextual precision', 'Retriever', 'Evidence useful for the true technique is ranked above the rest'],
  ['contextual_recall', 'Contextual recall', 'Retriever', 'Key statements of the true technique that the evidence supports'],
  ['contextual_relevancy', 'Contextual relevancy', 'Retriever', 'Retrieved evidence relevant to the incident'],
  ['faithfulness', 'Faithfulness', 'Generator', 'Explanation claims supported by the incident record or the evidence'],
  ['answer_relevancy', 'Answer relevancy', 'Generator', 'Explanation sentences that address the incident'],
];

function RagJudge({ j }) {
  return (
    <div className="panel-body" style={{ paddingTop: 16 }}>
      <h3 className="mini-head">RAG metrics with an LLM judge, vector retriever ({j.incidents} incidents; judge {j.judge_model})</h3>
      <div className="table-scroll">
        <table className="eval-table compact">
          <thead><tr><th scope="col">Metric</th><th scope="col">Part</th><th scope="col">Measures</th>
            <th className="num" scope="col">All</th><th className="num" scope="col">Technique right</th><th className="num" scope="col">Technique wrong</th></tr></thead>
          <tbody>
            {JUDGE.map(([k, name, part, what]) => (
              <tr key={k}>
                <th scope="row">{name}</th><td className="small muted">{part}</td><td className="small muted">{what}</td>
                <td className="num mono">{fmt(j.all?.[k])}</td>
                <td className="num mono">{fmt(j.technique_right?.[k])}</td>
                <td className={`num mono${(j.technique_wrong?.[k] ?? 1) < 0.5 ? ' worse' : ''}`}>{fmt(j.technique_wrong?.[k])}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="finding" style={{ marginTop: 10 }}>The generator stays faithful ({fmt(j.all?.faithfulness)}; {j.unsupported_claims_per_explanation} unsupported claims per explanation). Retrieval is strong when the detector's technique is right and finds nothing useful when it is wrong, because evidence is retrieved for the predicted technique.</p>
    </div>
  );
}

/** GraphRAG (ATT&CK knowledge graph) vs the earlier vector retriever, on the same incidents. */
function GraphRagPanel({ g, vectorJudge, vectorGround }) {
  const ret = g.retrieval?.all_labelled;
  const s = g.retrieval?.judge_sample_50;
  const kg = g.knowledge_graph || {};
  if (!ret) return null;
  const row = (label, what, v, gr, better = true) => (
    <tr key={label}>
      <th scope="row">{label}</th><td className="small muted">{what}</td>
      <td className="num mono">{v}</td>
      <td className={`num mono${better ? ' is-best' : ''}`}>{gr}</td>
    </tr>
  );
  const gj = g.rag_judge;
  const rr = g.rag_judge_rerank;
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>GraphRAG vs vector RAG</h2>
        <span className="small muted">Same incidents, same input; only the retriever changes</span>
      </div>
      <div className="kpis" style={{ borderTop: '1px solid var(--border)', borderBottom: '1px solid var(--border)' }}>
        <Stat label="Knowledge graph" value={`${(kg.nodes ?? 0).toLocaleString('en-US')} nodes`}
          sub={`${(kg.edges ?? 0).toLocaleString('en-US')} relations · ${kg.communities ?? '—'} technique communities`} />
        <Stat label="True technique reached, technique wrong" value={`${pct(ret.technique_wrong?.true_technique_in_context?.graph)}`}
          sub={`vector RAG ${pct(ret.technique_wrong?.true_technique_in_context?.vector)} · ${ret.technique_wrong?.incidents} incidents`} />
        <Stat label="Retrieval time (median)" value={`${ret.latency_ms_median?.graph} ms`} sub={`vector RAG ${ret.latency_ms_median?.vector} ms`} />
        <Stat label="Store" value={g.store === 'neo4j' ? 'Neo4j' : 'In memory'} sub="Neo4j when NEO4J_URI is set" />
      </div>
      <div className="panel-body" style={{ paddingTop: 16 }}>
        <h3 className="mini-head">Does the retrieved context reach the true technique? ({ret.all?.incidents?.toLocaleString('en-US')} labelled incidents; no LLM)</h3>
        <div className="table-scroll">
          <table className="eval-table compact">
            <thead><tr><th scope="col">Measure</th><th scope="col">Meaning</th><th className="num" scope="col">Vector RAG</th><th className="num" scope="col">GraphRAG</th></tr></thead>
            <tbody>
              {row('Technique right', 'Context names the true technique', pct(ret.technique_right?.true_technique_in_context?.vector), pct(ret.technique_right?.true_technique_in_context?.graph), false)}
              {row('Technique wrong', 'Context still names the true technique', pct(ret.technique_wrong?.true_technique_in_context?.vector), pct(ret.technique_wrong?.true_technique_in_context?.graph))}
              {row('All incidents', '', pct(ret.all?.true_technique_in_context?.vector), pct(ret.all?.true_technique_in_context?.graph))}
              {row('Judge sample (50)', 'The incidents the LLM judge scores', pct(s?.all?.true_technique_in_context?.vector), pct(s?.all?.true_technique_in_context?.graph))}
              {row('Context items', 'Evidence items given to the LLM', ret.context_items?.vector, ret.context_items?.graph, false)}
            </tbody>
          </table>
        </div>
        <p className="finding" style={{ marginTop: 10 }}>
          Vector RAG retrieves only for the predicted technique, so when that technique is wrong it never reaches the true one.
          GraphRAG also follows what the same actors do ({pct(ret.technique_wrong?.graph_next_step_hit)} of wrong-technique incidents
          have the true technique among those), the behaviour check's alternative and the source's earlier incidents.
        </p>
        {(gj || vectorJudge) && (
          <>
            <h3 className="mini-head" style={{ marginTop: 18 }}>LLM-judge metrics (50 incidents)</h3>
            <div className="table-scroll">
              <table className="eval-table compact">
                <thead><tr><th scope="col">Metric</th><th scope="col">Part</th><th className="num" scope="col">Vector RAG</th><th className="num" scope="col">GraphRAG</th>
                  {rr && <th className="num" scope="col">GraphRAG + rerank</th>}
                  <th className="num" scope="col">Vector RAG, technique wrong</th><th className="num" scope="col">GraphRAG, technique wrong</th></tr></thead>
                <tbody>
                  {JUDGE.map(([k, name, part]) => (
                    <tr key={k}><th scope="row">{name}</th><td className="small muted">{part}</td>
                      <td className="num mono">{fmt(vectorJudge?.all?.[k])}</td>
                      <td className="num mono">{gj ? fmt(gj.all?.[k]) : 'pending'}</td>
                      {rr && <td className="num mono">{fmt(rr.all?.[k])}</td>}
                      <td className="num mono">{fmt(vectorJudge?.technique_wrong?.[k])}</td>
                      <td className="num mono">{gj ? fmt(gj.technique_wrong?.[k]) : 'pending'}</td></tr>
                  ))}
                  {gj?.groundedness != null && (
                    <tr><th scope="row">Groundedness</th><td className="small muted">Generator</td>
                      <td className="num mono">{fmt(vectorJudge?.groundedness ?? vectorGround)}</td><td className="num mono">{fmt(gj.groundedness)}</td>
                      {rr && <td className="num mono">{fmt(rr.groundedness)}</td>}<td className="num mono">—</td><td className="num mono">—</td></tr>
                  )}
                </tbody>
              </table>
            </div>
            {gj && (
              <p className="finding" style={{ marginTop: 10 }}>
                GraphRAG scores higher than vector RAG on every metric (answer relevancy is 1.0 for both), and still finds some evidence for the
                true technique when the detector is wrong.
                {rr && <> Reranking ({rr.rerank_model?.split('/').pop()}) changes no metric by more than the judge's own run-to-run
                  variation: it only reorders procedure and report text, while the evidence that carries the true technique
                  (MITRE descriptions, the behaviour check's alternative) is not reranked. It is off by default (<span className="mono">RERANK</span>).</>}
              </p>
            )}
            {!gj && <p className="small muted" style={{ marginTop: 8 }}>GraphRAG judge scores: run <span className="mono">python scripts/eval_rag_judge.py --retriever graph</span>, then <span className="mono">scripts/add_graph_rag_metrics.py</span>.</p>}
          </>
        )}
      </div>
    </section>
  );
}

function ExplanationLayer({ m }) {
  const r = m.retrieval || {};
  const e = m.explanation || {};
  const j = m.rag_judge;
  const q = [['Event queries', r.golden_event_queries], ['Technique queries', r.golden_technique_queries]].filter(([, v]) => v);
  return (
    <section className="panel">
      <div className="panel-head"><h2>RAG explanation layer (on {m.model === 'GNN + RAG' ? 'GraphSAGE' : m.model})</h2><span className="small muted">Detection is unchanged by RAG; these measure the explanation</span></div>
      <div className="kpis" style={{ borderTop: '1px solid var(--border)', borderBottom: '1px solid var(--border)' }}>
        {j?.all?.faithfulness != null && <Stat label="Faithfulness" value={fmt(j.all.faithfulness)} sub="Explanation claims supported by the input (LLM judge)" />}
        <Stat label="Groundedness" value={e.groundedness != null ? fmt(e.groundedness) : 'Not run yet'}
          sub="Share of explanation sentences that cite evidence" />
        <Stat label="GNNExplainer: top-5 features" value={e.gnnexplainer_logit_drop_top5 != null ? `−${fmt(e.gnnexplainer_logit_drop_top5)}` : '—'}
          sub={e.gnnexplainer_logit_drop_random5 != null ? `logit drop when removed, vs −${fmt(e.gnnexplainer_logit_drop_random5)} for 5 random` : null} />
        <Stat label="Top features beat random" value={pct(e.gnnexplainer_top_beats_random)} sub="of incidents" />
        {r.behaviour_check_hit_at_5_range && (
          <Stat label="Behaviour check hit@5" value={r.behaviour_check_hit_at_5_range.map(fmt).join('–')} sub="leave-one-family-out, by attack family" />
        )}
      </div>
      {m.rag_judge && <RagJudge j={m.rag_judge} />}
      {q.length > 0 && (
        <div className="panel-body" style={{ paddingTop: 16 }}>
          <h3 className="mini-head">Retrieval on the golden query set</h3>
          <div className="table-scroll">
            <table className="eval-table compact">
              <thead><tr><th scope="col">Queries</th><th className="num" scope="col">Hit@5</th><th className="num" scope="col">Precision@5</th><th className="num" scope="col">MRR</th><th className="num" scope="col">nDCG@10</th></tr></thead>
              <tbody>
                {q.map(([label, v]) => (
                  <tr key={label}><th scope="row">{label}</th><td className="num mono">{fmt(v.hit_at_5)}</td><td className="num mono">{fmt(v.precision_at_5)}</td><td className="num mono">{fmt(v.mrr)}</td><td className="num mono">{fmt(v.ndcg_at_10)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}


export default function RagEvaluation({ metrics }) {
  if (!metrics) return null;
  const rag = (metrics.models || []).find((x) => x.retrieval || x.explanation);
  if (!metrics.graph_rag && !rag) return null;
  return (
    <div className="rag-eval" id="rag-evaluation">
      <h2 className="section-title">How well the RAG layer explains</h2>
      {metrics.graph_rag && <GraphRagPanel g={metrics.graph_rag} vectorJudge={metrics.graph_rag.rag_judge_vector || rag?.rag_judge} vectorGround={rag?.explanation?.groundedness} />}
      {rag && <ExplanationLayer m={rag} />}
    </div>
  );
}
