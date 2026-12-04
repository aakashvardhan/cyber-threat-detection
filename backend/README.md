# Backend: Threat Detection Console API

FastAPI implementation of the API contract in `docs/api/openapi.yaml` (v0.4.2, SJSU-113) for the analyst console.

## Run

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # set API_KEY; add GROQ_API_KEY or LLM_BASE_URL for LLM explanations
set -a && source .env && set +a
uvicorn app.main:create_app --factory --reload --port 8000
```

Windows PowerShell: `uvicorn app.main:create_app --factory --reload --port 8000 --env-file .env`. The login page is on
by default, so `.env` needs `CONSOLE_USERS=name:password` (or `LOGIN=off` for local development).

Interactive docs: <http://localhost:8000/docs>. Every request needs the `X-API-Key` header.

Python 3.10 or newer.

## Endpoints

| Endpoint | What it does |
|---|---|
| `POST /detect` | Runs the primary model on one 5-minute test window and groups attack edges into incidents (same source IP and top technique within 30 minutes). Idempotent per window; `reset` is atomic. |
| `GET/PUT /live`, `POST /live/next-attack` | The live feed, simulated from the test traffic: the backend calls `/detect` by itself at 1, 2, 4 or 8 batches per second, stamps each batch with its arrival time and starts over at the end; "next attack" skips to just before the next labelled attack episode of a kind |
| `GET /system` | System status for admins: each part of the system and whether it works |
| `GET/POST /knowledge-base/documents`, `DELETE .../{doc_id}`, `POST /knowledge-base/sync` | Threat reports added while running (upload, paste or CISA auto sync): chunked, linked to techniques, embedded and added to the knowledge graph |
| `GET /incidents` | Replay position, per-window stats and all incident summaries |
| `GET /incidents/{id}` | Full incident. Retrieval runs on the first call; the LLM explanation runs in the background (`status: generating`, poll until `ready`). Cached, with `stale` set when the incident grows; `?refresh_explanation=true` regenerates. |
| `PATCH /incidents/{id}` | Status, technique override, note, applied mitigations; appends to `activity` |
| `GET /metrics` | Offline evaluation (`metrics.json`) plus live knowledge-base stats |

## How the pieces plug in

The backend runs today with what is in the repo and switches to the real artifacts as they are delivered (see `data/README.md`):

| Piece | Until it arrives | When it arrives |
|---|---|---|
| Replay traffic | Oct 6 demo test split | Sai's `test_edges.parquet` |
| Primary model | Label-free heuristic, shown as `heuristic-fallback` | Sai's GraphSAGE (`graphsage_best_model.pt` + `preprocessing_objects.joblib`), or any model's per-edge predictions (`primary_predictions.parquet`, e.g. the decision model with severity) |
| Explanations | Evidence-only sentences with citations (`mode: fallback`) | Groq (`LLM_PROVIDER=groq`) or the fine-tuned LLM behind an OpenAI-compatible server (`LLM_PROVIDER=local`) |
| Knowledge base | ATT&CK lookup + procedure examples (built from `enterprise-attack.json` if `procedure_chunks.jsonl` is an LFS pointer) | `data/knowledge/` with `cti_chunks.jsonl` and `cve_chunks.jsonl` from the RAG notebook (shared drive, `RAG Corpus/processed`) |
| Retrieval | Token overlap | Vector search from the RAG notebook (Chroma + all-MiniLM-L6-v2), on automatically when `chromadb` and `sentence-transformers` are installed |
| Model analysis tab (Models 1-6) | Primary model only | `model_outputs.jsonl` |
| Metrics | `app/data/metrics.default.json` (verified numbers only) | `data/metrics.json` |

`GET /health` (no key) reports which detector, replay file and LLM provider are active.

## Retrieval (RAG)

Follows `notebooks/RAG/rag.ipynb`. For each incident, on the first `GET /incidents/{id}`:

1. **Evidence for the detector's technique**: MITRE entry, then CTI-HAL chunks of that technique, then ATT&CK procedure examples of that technique, then CTI chunks of other techniques in the same tactic (`level` = technique / procedure / tactic). CVEs only for exploit-type techniques (T1190, T1210, ...), filtered by the service keyword (HTTP, SSH, ...).
2. **Behaviour check** (`retrieval_trace.behavior_check`): the incident's traffic is described in numbers (`facts`), turned into a short analyst reading (`reading`, e.g. "repeated login attempts against ssh authentication"), and searched over **all** ATT&CK techniques without the detector's technique as a filter (BM25 over technique descriptions and network detection analytics, fused with vector search when available). `agrees_with_detector` is false when the detector's technique is not in the top 3; the explanation then names the alternative. This is how a technique the detector never learned can still surface: in leave-one-recording-out tests, Brute Force (absent from training when ZeekData24 is held out) came first for 95% of those incidents with the reading, and was never found with the facts alone.

| Setting | Default | |
|---|---|---|
| `RAG_MODE` | `auto` | `vector` (fail if unavailable), `token` (old token overlap) |
| `EMBED_MODEL` | `sentence-transformers/all-MiniLM-L6-v2` | Hugging Face name or a local folder |
| `CHROMA_DIR` | `data/chroma_db` | The index is built on first start (about 10 minutes on a laptop CPU with CVE + procedures) and reused; a collection is rebuilt when its source file changes |
| `ATTACK_STIX` | `data/knowledge/enterprise-attack.json`, else the Oct 6 demo copy | Technique documents for the behaviour check; procedure examples |
| `BEHAVIOR_CHECK` | `true` | |

## Run with Docker

From the repository root: `cp .env.example .env`, set the values, then `docker compose up -d --build`.
Console on http://localhost:8080, API on http://localhost:8000. Details, data files and the AWS notes:
[DEPLOYMENT.md](../DEPLOYMENT.md).

## GraphRAG (v0.6.0)

Retrieval runs over the MITRE ATT&CK knowledge graph (`app/attack_graph.py`, `app/graph_rag.py`), following the three
stages of Peng et al. 2024 (*Graph Retrieval-Augmented Generation: A Survey*, arXiv:2408.08921):

1. **Graph-based indexing.** Built from the STIX file at start-up (about 2 s): techniques, tactics, groups, software,
   campaigns, mitigations, detection strategies, data components and CTI-HAL reports, with ATT&CK's relations
   (USES, MITIGATES, DETECTS, ...). Procedure examples are the text of the USES edges; CTI-HAL spans hang on
   Report -DESCRIBES-> Technique edges. Techniques that the same actors use together form communities (Louvain;
   Microsoft GraphRAG, Edge et al. 2024, uses Leiden), each with a summary.
2. **Graph-guided retrieval.** The local subgraph around the predicted technique (plus the behaviour check's
   alternative when it disagrees, and the techniques of earlier incidents from the same source), ranked by
   Personalized PageRank. Selected: the actors that use the technique, what those actors also use later in the
   kill chain (with lift over the base rate), mitigations, network data components, the technique's community.
3. **Graph-enhanced generation.** These become numbered `graph` evidence next to the procedure / CTI / CVE text
   found along the same edges; the prompt asks for one sentence on documented users (never attribution) and one on
   what to watch for next. `retrieval_trace.graph` holds the subgraph the console draws.

| Setting | Default | |
|---|---|---|
| `RETRIEVER` | `graph` | `vector` = the earlier text retriever (baseline) |
| `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`, `NEO4J_DATABASE` | unset | When set, graph queries go to Neo4j; unset or unreachable = the same graph in memory |

Neo4j: `docker compose up -d neo4j` (repo root, `NEO4J_PASSWORD` in `.env`). The backend loads the graph by itself when
Neo4j is empty or out of date (`NEO4J_AUTOLOAD`); `python scripts/load_neo4j.py --check` reloads it and checks that Neo4j
returns the same subgraph and evidence as the in-memory graph.

Evaluation: `scripts/eval_graph_retrieval.py` (no LLM: does the context reach the true technique?),
`scripts/eval_rag_judge.py --retriever graph|vector` (LLM judge), then `scripts/add_graph_rag_metrics.py`
merges both into `metrics.json` for the Models page.

## Reranking and incident chat (v0.7.0)

- **Reranking** (`app/rerank.py`): GraphRAG's candidate texts (procedure examples, CTI spans) are rescored by a
  cross-encoder that reads the query and each text together, then taken in that order with the same per-report limits.
  Off by default (`RERANK=true` turns it on): on the 50-incident judge it changed no metric beyond judge variance; `RERANK_MODEL` picks the model (default `cross-encoder/ms-marco-MiniLM-L-6-v2`, baked
  into the Docker image); `retrieval_trace.rerank` records it.
- **Incident chat** (`app/chat.py`, `GET/POST/DELETE /incidents/{id}/chat`): the LLM rewrites a follow-up question into
  a standalone query (and names another technique if the analyst asks about one); GraphRAG retrieves for that query;
  the LLM answers from the incident, its explanation, the conversation and the numbered evidence, with citations. The
  last 20 messages are kept with the incident state (DynamoDB). Without an LLM the answer lists the related evidence.
- **Evaluation cache**: `scripts/eval_rag_judge.py` stores LLM answers in `.eval_cache/llm_cache.sqlite`, so reruns
  only call the LLM for prompts that changed. Compare reranking on the same incidents:
  `python scripts/eval_rag_judge.py --rerank off`, then `--rerank on`, then `python scripts/add_graph_rag_metrics.py`.

## Notes

- Retrieval maps the old UWF tactic "Defense Evasion" to the newer ATT&CK names (Stealth, Defense Impairment), so tactic fallback still finds evidence.
- With `REDACT_IPS=true`, IPs are replaced by `host-A`, `host-B`, ... before anything is sent to the LLM and mapped back in the response.
- State lives in memory: restarting the server clears incidents (the frontend replays again).
- `POST /detect` and `PATCH` run under a lock; at most one explanation job runs per incident.

## Tests

```bash
cd backend && pytest
```

`tests/test_contract.py` checks every path, method and required field against `docs/api/openapi.yaml` when the spec is present (set `OPENAPI_SPEC` to point elsewhere).

## Model explanation (GNNExplainer)

`GET /incidents/{id}/model-explanation` explains why the live graph model (GraphSAGE or HGT) flagged the incident's top edge, adapted
from Sai's `gnn_explanation_inference.py`: GNNExplainer on the attack head (important neighbour links and
node features), gradient saliency for the edge's own features, and a faithfulness check (the attack
probability again with the top features set to the training mean). It runs in a background thread on the
first request (about 0.3 s per edge on CPU) and is cached per incident. The graph is built from the window's
rows by the detector, so edge i is row i of the window.

| Variable | Default | |
|---|---|---|
| `GNN_EXPLAINER` | `true` | Turn the endpoint off (`status: unavailable`) |
| `GNN_EXPLAINER_EPOCHS` | `100` | GNNExplainer optimisation steps |

## Live model, Evaluation and Knowledge base (v0.5.0)

- `GET /models`, `POST /models/active {"model": "hgt"}`: the sidebar switches the live detector between GraphSAGE
  and HGT (`transformer_best_model.pt` in `data/`, or `HGT_CHECKPOINT`). The replay restarts, since every incident
  came from the previous model. The LLMs are listed but only run offline (Model analysis tab).
- `GET /metrics` feeds the Models page (full-split comparison) and the Knowledge base page's RAG evaluation.
- `PATCH /incidents/{id}` enforces the response workflow (`app/workflow.py`); closing an incident writes its final report in the background (`GET /incidents/{id}/final-report`).
- `GET /knowledge-base` and `GET /knowledge-base/{technique_id}` feed the Knowledge base page: every ATT&CK
  technique with the procedure / CTI / CVE chunks the RAG pipeline can cite (from Chroma when vector retrieval is on).
