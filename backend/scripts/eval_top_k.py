"""How many retrieved chunks should an explanation be written from? Compares k = 1, 3, 5 and 10 offline.

Run from the backend folder, with the same .env the backend uses (Groq key, Chroma, Neo4j optional):
    python scripts/eval_top_k.py --n 40            # all three parts
    python scripts/eval_top_k.py --retrieval-only  # part 1 only: no LLM calls
    python scripts/eval_top_k.py --dry-run         # check the pipeline without calling any LLM

The live feed runs the detector over the whole test split; labelled incidents are evaluated. For each incident the
console's retrieval runs once with depth 10 (GraphRAG, or the vector retriever), and the top k chunks are the first
k of that ranking (app/citations.py), so every k is compared on exactly the same ranked list.

1. Retrieval, no LLM (all labelled incidents)
     truth_in_top_k    a top-k chunk names a ground-truth technique (ID or name)
     mean_similarity   cosine similarity of the top-k chunks to the incident query
     context_tokens    size of the context the LLM must read (about 4 characters per token)
2. Retrieval, LLM judge (sample of --n incidents; one judge call per incident on the top 10 chunks)
     Each chunk is judged relevant or not to the incident (its traffic and its ground-truth technique);
     from those labels: Hit@k, Precision@k, Recall@k (share of the relevant sources in the top 10 that are
     already in the top k), MRR@k, nDCG@k.
3. Generation (same sample; one explanation per k, then one judge call per explanation)
     groundedness      share of explanation sentences that cite a chunk
     faithfulness      share of the explanation's claims supported by the incident record or the chunks
     answer_relevancy  share of its sentences that help explain this incident
     latency_ms        explanation time (LLM)

Outputs eval_top_k.csv (one row per incident and k) and eval_top_k_summary.json, and prints a table. LLM answers are
cached in .eval_cache/llm_cache.sqlite, so a rerun only calls the API for what changed.

Choosing k: the smallest k whose faithfulness and Hit@k are within 0.02 of the best k and whose Recall@k is at least
0.8 (more chunks cost tokens and latency and give the LLM more to misquote, fewer miss documented activity); the summary
names it as "suggested_k". Set it with RETRIEVAL_TOP_K.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "scripts"))

KS = (1, 3, 5, 10)
DEPTH = max(KS)

RELEVANCE_PROMPT = """You judge retrieved sources for a network-security incident. Judge only from the texts given.
INCIDENT is what the detector saw; TRUE TECHNIQUE is the ATT&CK technique a human analyst assigned to it.
For each SOURCE, answer whether it helps explain this incident: it describes the same kind of activity as the
INCIDENT and the TRUE TECHNIQUE (yes), or it is about something else (no).
Return one JSON object: {"sources": [{"id": "<source id>", "relevant": "yes" or "no"}, ...]} with one entry per SOURCE,
in the given order."""


def yes(v) -> bool:
    return str(v).strip().lower().startswith("y")


def ndcg(rel: list[int], k: int) -> float:
    gains = rel[:k]
    dcg = sum(g / math.log2(i + 2) for i, g in enumerate(gains))
    ideal = sorted(rel, reverse=True)[:k]
    idcg = sum(g / math.log2(i + 2) for i, g in enumerate(ideal))
    return dcg / idcg if idcg else 0.0


def ranking_metrics(rel: list[int], k: int) -> dict:
    top = rel[:k]
    first = next((i for i, r in enumerate(top, 1) if r), None)
    total = sum(rel)                      # relevant sources among the top 10
    return {"hit": float(any(top)), "precision": (sum(top) / k) if k else 0.0,
            "recall": (sum(top) / total) if total else None,
            "mrr": (1.0 / first) if first else 0.0, "ndcg": ndcg(rel, k)}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=40, help="incidents for the judged parts (2 and 3)")
    parser.add_argument("--retrieval-only", action="store_true", help="part 1 only (no LLM calls)")
    parser.add_argument("--no-generation", action="store_true", help="parts 1 and 2 (skip part 3)")
    parser.add_argument("--judge-model", default=None, help="default: openai/gpt-oss-120b on Groq, else LLM_MODEL")
    parser.add_argument("--dry-run", action="store_true", help="fake LLM and judge answers (checks the pipeline)")
    parser.add_argument("--cache", default=str(HERE / ".eval_cache" / "llm_cache.sqlite"))
    parser.add_argument("--no-cache", action="store_true")
    args = parser.parse_args()

    import eval_rag_judge as rj
    from llm_cache import LLMCache
    rj.CACHE = LLMCache(None if args.no_cache or args.dry_run else args.cache)
    from eval_explanations import load_env
    load_env(HERE / ".env")

    import numpy as np
    import pandas as pd
    from fastapi.testclient import TestClient
    from app import citations
    from app.behavior import event_fields
    from app.explain import SYSTEM_PROMPT, Redactor, incident_brief, parse_llm_json, retrieval_query
    from app.main import create_app

    app = create_app()
    st = app.state.app_state
    settings, kb, data, ex = st.settings, st.kb, st.replay_data, st.explanations
    if st.live is not None:
        st.live.update(running=False)            # the script drives detection itself
    c = TestClient(app, headers={"X-API-Key": settings.api_key})
    print("Running detection over the test split...", flush=True)
    c.post("/detect", json={"reset": True})
    while c.post("/detect", json={}).status_code == 200:
        pass

    def truth_of(inc):
        t = set()
        for e in inc.edges:
            v = data.frame.loc[e.row, "mitre_targets"] if "mitre_targets" in data.frame else None
            if v is not None and not (isinstance(v, float) and np.isnan(v)):
                t |= {str(x).split(".")[0] for x in v}
        return t

    incidents = [i for i in st.controller.state.incidents.values() if truth_of(i)]
    if not incidents:
        sys.exit("No labelled incidents (the replay file needs mitre_targets).")
    frame = pd.DataFrame({"inc": incidents, "technique": [i.technique_id for i in incidents]})
    share = frame.technique.value_counts(normalize=True)
    sample = pd.concat([frame[frame.technique == t].sample(min((frame.technique == t).sum(), max(2, round(f * args.n))),
                                                           random_state=42) for t, f in share.items()]).head(args.n)
    sample_ids = set(sample.inc.map(lambda i: i.incident_id))
    retriever = "graph" if st.graph_rag is not None else ("vector" if kb.vector is not None else "token")
    embed = getattr(kb.vector, "embed", None) if kb.vector is not None else None
    print(f"{len(incidents)} labelled incidents; retriever {retriever}; judged sample {len(sample_ids)}", flush=True)

    def ranked_chunks(inc) -> tuple[list[dict], dict, float]:
        """The console's retrieval at depth 10, as ranked chunks with similarity (same code as the console)."""
        brief = incident_brief(inc, kb)
        features = ex._features(inc)
        event = event_fields(features) if features is not None else None
        check = ex.behavior.check(features, brief["technique_id"]) if features is not None and ex.behavior and ex.behavior.enabled else None
        alts = [x["technique_id"] for x in check["candidates"][:2]] if check and check["agrees_with_detector"] is False else []
        started = time.perf_counter()
        if st.graph_rag is not None:
            r = st.graph_rag.retrieve(brief["technique_id"], brief["tactic"], retrieval_query(brief), DEPTH, event=event,
                                      alternatives=alts, history=ex._history(inc))
        else:
            r = kb.retrieve(brief["technique_id"], brief["tactic"], retrieval_query(brief), DEPTH,
                            settings.retrieval_min_score, event=event)
        ms = (time.perf_counter() - started) * 1000
        cited, _, _ = citations.select(r.evidence, DEPTH, retrieval_query(brief), embed)
        return cited, brief, ms

    def mentions(item, truth) -> bool:
        blob = f"{item.get('ref', '')} {item.get('title', '')} {item.get('text', '')}"
        return any(re.search(rf"\b{t}\b", blob) or (kb.technique_name(t) != t and kb.technique_name(t).lower() in blob.lower())
                   for t in truth)

    # ---------------------------------------------------------------- part 1: retrieval without an LLM
    rows, kept = [], {}
    for n, inc in enumerate(incidents, 1):
        truth = truth_of(inc)
        chunks, brief, ms = ranked_chunks(inc)
        if inc.incident_id in sample_ids:
            kept[inc.incident_id] = (inc, chunks, brief, truth)
        flags = [mentions(ch, truth) for ch in chunks]
        for k in KS:
            top = chunks[:k]
            rows.append({"incident_id": inc.incident_id, "k": k, "sample": inc.incident_id in sample_ids,
                         "detector_correct": inc.technique_id.split(".")[0] in truth, "chunks": len(top),
                         "truth_in_top_k": float(any(flags[:k])),
                         "mean_similarity": float(np.mean([ch["similarity"] for ch in top])) if top else None,
                         "context_tokens": sum(len(ch.get("text", "")) for ch in top) / 4, "retrieval_ms": ms})
        if n % 200 == 0:
            print(f"   retrieval {n}/{len(incidents)}", flush=True)
    out = pd.DataFrame(rows)

    judge_model = args.judge_model or ("openai/gpt-oss-120b" if settings.llm_provider == "groq" else settings.llm_model)
    use_llm = not args.retrieval_only
    if use_llm and not args.dry_run and not ex.client.enabled:
        sys.exit("No LLM configured in backend/.env (GROQ_API_KEY or LLM_*). Use --retrieval-only or --dry-run.")

    def call_json(system: str, user: str, model: str) -> dict:
        import requests
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {settings.llm_api_key}"}
        body = {"model": model, "temperature": 0, "max_tokens": 2500, "response_format": {"type": "json_object"},
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        if model.startswith("openai/gpt-oss"):
            body["reasoning_effort"] = "low"

        def call():
            r = requests.post(f"{settings.llm_base_url.rstrip('/')}/chat/completions", headers=headers, json=body,
                              timeout=max(settings.llm_timeout_s, 90))
            r.raise_for_status()
            text = r.json()["choices"][0]["message"]["content"] or ""
            return json.loads(text[text.find("{"): text.rfind("}") + 1])
        return rj.CACHE.cached("judge-topk", model, system, user, lambda: rj.retry(call), {"temperature": 0})

    # ---------------------------------------------------------------- part 2: judged ranking metrics
    judged = []
    if use_llm:
        for inc_id, (inc, chunks, brief, truth) in kept.items():
            sources = [{"id": ch["evidence_id"], "source": ch.get("source_label"), "title": ch.get("title"),
                        "text": (ch.get("text") or "")[:400]} for ch in chunks]
            user = json.dumps({"INCIDENT": brief, "TRUE TECHNIQUE": [f"{t} {kb.technique_name(t)}" for t in sorted(truth)],
                               "SOURCES": sources}, ensure_ascii=False)
            if args.dry_run:
                verdict = {"sources": [{"id": s["id"], "relevant": "yes" if i % 2 == 0 else "no"} for i, s in enumerate(sources)]}
            else:
                verdict = call_json(RELEVANCE_PROMPT, user, judge_model)
            labels = {v.get("id"): yes(v.get("relevant")) for v in verdict.get("sources", [])}
            rel = [int(labels.get(s["id"], False)) for s in sources]
            for k in KS:
                judged.append({"incident_id": inc_id, "k": k, **ranking_metrics(rel, k)})
            print(f"   judged sources {inc_id}: {sum(rel)}/{len(rel)} relevant", flush=True)

    # ---------------------------------------------------------------- part 3: generation per k
    generated = []
    if use_llm and not args.no_generation:
        for inc_id, (inc, chunks, brief, truth) in kept.items():
            mitigations = kb.mitigations_for(brief["technique_id"])
            for k in KS:
                top = chunks[:k]
                redactor = Redactor([brief["source_ip"], *brief["targets"]], settings.redact_ips)
                prompt = redactor.hide(json.dumps({
                    "incident": brief,
                    "evidence": [{key: e.get(key) for key in ("evidence_id", "source", "level", "ref", "title", "text")} for e in top],
                    "mitigations": mitigations[:5]}, ensure_ascii=False))
                started = time.perf_counter()
                if args.dry_run:
                    reply = json.dumps({"summary": "The source scanned hosts.", "sentences": [
                        {"text": "The source contacted many hosts.", "citations": []},
                        {"text": "This matches the technique.", "citations": ["E1"]}], "next_steps": ["Check it."]})
                else:
                    reply = rj.CACHE.cached("generator", settings.llm_model, SYSTEM_PROMPT, prompt,
                                            lambda: rj.retry(lambda: ex.client.chat(prompt, SYSTEM_PROMPT)),
                                            {"temperature": 0.2, "max_tokens": settings.llm_max_tokens})
                ms = (time.perf_counter() - started) * 1000
                row = {"incident_id": inc_id, "k": k, "latency_ms": ms}
                try:
                    parsed = parse_llm_json(reply, {e["evidence_id"] for e in top})
                    sentences = [redactor.reveal(s["text"]) for s in parsed["sentences"]]
                    row["groundedness"] = sum(1 for s in parsed["sentences"] if s["citations"]) / len(parsed["sentences"])
                    evidence = [{"id": e["evidence_id"], "source": e.get("source_label"), "title": e.get("title"),
                                 "text": (e.get("text") or "")[:350]} for e in top]
                    expected = " ".join(f"{t} {kb.technique_name(t)}" for t in sorted(truth))
                    user = json.dumps({"INCIDENT": brief, "EVIDENCE": evidence, "EXPLANATION": " ".join(sentences),
                                       "EXPECTED ANSWER": expected}, ensure_ascii=False)
                    if args.dry_run:
                        verdict = {"claims": [{"claim": "x", "supported": "yes"}], "statements": [{"statement": "x", "relevant": "yes"}]}
                    else:
                        verdict = rj.judge_call(settings, judge_model, user)
                    sc = rj.scores(verdict)
                    row.update({"faithfulness": sc["faithfulness"], "answer_relevancy": sc["answer_relevancy"],
                                "unsupported_claims": sc["unsupported_claims"]})
                except Exception as exc:  # noqa: BLE001 - one bad answer must not stop the run
                    row["error"] = f"{type(exc).__name__}: {exc}"
                generated.append(row)
            print(f"   generated {inc_id} for k = {', '.join(map(str, KS))}", flush=True)

    # ---------------------------------------------------------------- summary
    def mean(df, col):
        vals = df[col].dropna() if col in df else []
        return round(float(np.mean(vals)), 4) if len(vals) else None

    summary = {"retriever": retriever, "labelled_incidents": len(incidents), "judged_sample": len(kept),
               "judge_model": judge_model if use_llm else None, "per_k": {}}
    jd, gd = pd.DataFrame(judged), pd.DataFrame(generated)
    for k in KS:
        r1 = out[out.k == k]
        block = {"truth_in_top_k": mean(r1, "truth_in_top_k"), "mean_similarity": mean(r1, "mean_similarity"),
                 "context_tokens": mean(r1, "context_tokens"), "chunks": mean(r1, "chunks")}
        if len(jd):
            r2 = jd[jd.k == k]
            block.update({f"{m}@k": mean(r2, m) for m in ("hit", "precision", "recall", "mrr", "ndcg")})
        if len(gd):
            r3 = gd[gd.k == k]
            block.update({m: mean(r3, m) for m in ("groundedness", "faithfulness", "answer_relevancy", "latency_ms")})
        summary["per_k"][str(k)] = block

    def suggest() -> int | None:
        """Smallest k that keeps faithfulness and Hit@k within 0.02 of the best k and already holds at least 80% of
        the relevant sources found in the top 10 (Recall@k >= 0.8)."""
        per = summary["per_k"]
        keys = [m for m in ("faithfulness", "hit@k") if all(per[str(k)].get(m) is not None for k in KS)]
        if not keys:
            return None
        best = {m: max(per[str(k)][m] for k in KS) for m in keys}
        enough = lambda k: per[str(k)].get("recall@k") is None or per[str(k)]["recall@k"] >= 0.8
        return next((k for k in KS if enough(k) and all(per[str(k)][m] >= best[m] - 0.02 for m in keys)), None)
    summary["suggested_k"] = suggest()

    merged = out
    if len(jd):
        merged = merged.merge(jd, on=["incident_id", "k"], how="left")
    if len(gd):
        merged = merged.merge(gd, on=["incident_id", "k"], how="left")
    merged.to_csv("eval_top_k.csv", index=False)
    Path("eval_top_k_summary.json").write_text(json.dumps(summary, indent=2))

    cols = ["truth_in_top_k", "hit@k", "precision@k", "recall@k", "mrr@k", "ndcg@k", "groundedness", "faithfulness",
            "answer_relevancy", "mean_similarity", "context_tokens", "latency_ms"]
    present = [c for c in cols if any(summary["per_k"][str(k)].get(c) is not None for k in KS)]
    print("\n" + "k".ljust(4) + "".join(c.rjust(18) for c in present))
    for k in KS:
        print(str(k).ljust(4) + "".join(
            (f"{summary['per_k'][str(k)][c]:.3f}" if summary["per_k"][str(k)].get(c) is not None else "-").rjust(18)
            for c in present))
    print(f"\nsuggested k: {summary['suggested_k']}  (set RETRIEVAL_TOP_K)  ->  eval_top_k_summary.json, eval_top_k.csv")


if __name__ == "__main__":
    main()
