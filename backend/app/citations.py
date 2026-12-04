"""Top-k source citations for an incident explanation.

Retrieval (GraphRAG or the vector retriever) returns the MITRE definition, knowledge-graph facts and text chunks
(procedure examples, CTI-HAL report passages, CISA advisories, uploaded reports, CVE records), in rank order. The
explanation is written from the top k text chunks only (RETRIEVAL_TOP_K), and those are the citations the analyst
sees next to it. The knowledge-graph facts are kept for the knowledge-graph panel but are not cited and do not count
toward k.

Each cited chunk gets
  rank          its place in the retrieval order (1 = best)
  similarity    cosine similarity between the incident query and the chunk, with the same embedding model as the
                vector index (all-MiniLM-L6-v2); without the vector index, a lexical cosine over word counts
  source_label  MITRE, Procedure, CTI-HAL, CISA, Uploaded report or CVE
The rank decides what is cited; the similarity is shown so the analyst can judge how close each source is.
"""
from __future__ import annotations

import math
import re
from collections import Counter

CHUNK_SOURCES = ("mitre", "procedure", "cti", "cve")
_WORD = re.compile(r"[a-z0-9]+")


def source_label(item: dict) -> str:
    source = item.get("source")
    if source == "mitre":
        return "MITRE"
    if source == "procedure":
        return "Procedure"
    if source == "cve":
        return "CVE"
    if source == "cti":
        origin = item.get("origin")
        return "CISA" if origin == "cisa" else "Uploaded report" if origin == "upload" else "CTI-HAL"
    return "Knowledge graph" if source == "graph" else str(source or "Other")


def _lexical(query: str, texts: list[str]) -> list[float]:
    def vec(text: str) -> Counter:
        return Counter(_WORD.findall((text or "").lower()))

    q = vec(query)
    qn = math.sqrt(sum(v * v for v in q.values())) or 1.0
    out = []
    for text in texts:
        t = vec(text)
        tn = math.sqrt(sum(v * v for v in t.values())) or 1.0
        out.append(sum(q[w] * t[w] for w in q) / (qn * tn))
    return out


def similarities(query: str, texts: list[str], embed=None) -> tuple[list[float], str]:
    """Cosine similarity of each text to the query, and the method used ("embedding" or "lexical")."""
    if not texts:
        return [], "embedding" if embed else "lexical"
    if embed is not None:
        try:
            vectors = embed([query, *texts])
            q = vectors[0]
            qn = math.sqrt(sum(x * x for x in q)) or 1.0
            out = []
            for v in vectors[1:]:
                vn = math.sqrt(sum(x * x for x in v)) or 1.0
                out.append(sum(a * b for a, b in zip(q, v)) / (qn * vn))
            return out, "embedding"
        except Exception:  # noqa: BLE001 - the lexical score still gives the analyst a number
            pass
    return _lexical(query, texts), "lexical"


def select(evidence: list[dict], k: int, query: str, embed=None) -> tuple[list[dict], list[dict], dict]:
    """(cited chunks E1..Ek, knowledge-graph facts G1..Gn, old evidence ID -> new ID)."""
    chunks = [e for e in evidence if e.get("source") in CHUNK_SOURCES][:max(1, k)]
    facts = [e for e in evidence if e.get("source") == "graph"]
    scores, method = similarities(query, [c.get("text", "") for c in chunks], embed)
    renamed: dict[str, str] = {}
    cited = []
    for i, (item, score) in enumerate(zip(chunks, scores), 1):
        new = {**item, "evidence_id": f"E{i}", "rank": i, "similarity": round(float(score), 3),
               "similarity_method": method, "source_label": source_label(item), "cited": True}
        renamed[item.get("evidence_id", "")] = new["evidence_id"]
        cited.append(new)
    graph = []
    for i, item in enumerate(facts, 1):
        new = {**item, "evidence_id": f"G{i}", "source_label": "Knowledge graph", "cited": False}
        renamed[item.get("evidence_id", "")] = new["evidence_id"]
        graph.append(new)
    return cited, graph, renamed


def remap_trace(trace: dict, renamed: dict) -> dict:
    """Point the knowledge-graph nodes at the new evidence IDs (dropping evidence that is no longer shown)."""
    graph = (trace or {}).get("graph")
    if not graph:
        return trace
    nodes = [{**n, "evidence_ids": [renamed[e] for e in n.get("evidence_ids", []) if e in renamed]}
             for n in graph.get("nodes", [])]
    return {**trace, "graph": {**graph, "nodes": nodes}}
