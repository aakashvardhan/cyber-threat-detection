"""Threat Detection Console API (docs/api/openapi.yaml, v0.12.0).

Run (from backend/): uvicorn app.main:create_app --factory --reload --port 8000
"""
from __future__ import annotations

import hmac
import logging
import threading
from collections import OrderedDict
from dataclasses import dataclass, field

import pandas as pd
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import schemas
from app.config import DEMO_DATA, Settings
from app.detectors import GRAPH_DETECTORS, Detector, graph_checkpoint, load_detector, load_graph_detector
from app.attack_graph import AttackGraph, Neo4jStore, NetworkXStore, parent_of
from app.behavior import BehaviorSearch
from app.graph_rag import GraphRetriever
from app.library import KnowledgeLibrary, LibraryError, TechniqueLinker
from app.live import LiveFeed
from app.rerank import load_reranker
from app.store import MAX_ACTIVITY, analyst_state, load_store
from app.auth import COOKIE, LockedOut, Sessions
from app.users import UserDirectory, UserError
from app.chat import IncidentChat
from app.console_settings import ConsoleSettings
from app import workflow
from app.reports import FinalReports, ReportError, ReportStore, build_report
from app.explain import ExplanationManager
from app.graph import window_graph
from app.incidents import Incident, ReplayController, ReplayError
from app.knowledge import KnowledgeBase
from app.replay_data import ReplayData
from app.vector_store import VectorStore, procedures_from_stix
from app.gnn_explain import ModelExplainer
from app.research import ModelOutputs, load_metrics
from app.summaries import SummaryQueue
from app.timeutil import iso, now_iso

log = logging.getLogger(__name__)
DEMO_KNOWLEDGE = DEMO_DATA / "rag" / "processed"
MAX_WINDOWS = 720        # batches sent to the Overview (3 minutes at x4)


@dataclass
class AppState:
    settings: Settings
    replay_data: ReplayData
    detector: Detector
    controller: ReplayController
    kb: KnowledgeBase
    explanations: ExplanationManager
    model_explainer: ModelExplainer
    model_outputs: ModelOutputs
    metrics: dict
    primary_model: str
    edit_lock: threading.Lock
    detectors: dict | None = None      # loaded graph models by id, for switching the live model
    graph_rag: GraphRetriever | None = None
    store: object | None = None        # incident store (memory or DynamoDB)
    chat: IncidentChat | None = None
    console: ConsoleSettings | None = None      # Settings page (high-confidence level)
    reports: ReportStore | None = None          # Reports page (saved snapshots)
    final_reports: object | None = None         # final reports written when an incident is closed
    live: LiveFeed | None = None                # the backend-driven live feed (Overview)
    summaries: SummaryQueue | None = None       # background summaries of new high-confidence incidents
    library: KnowledgeLibrary | None = None     # reports added on the Knowledge base page
    graph_cache: dict = field(default_factory=dict)   # technique -> neighbourhood (Knowledge base, Graph tab)
    # Idempotency-Key of recent edits -> incident id, so a retried PATCH is recorded once (#61 review)
    seen_edits: OrderedDict = field(default_factory=OrderedDict)


def build_state(settings: Settings) -> AppState:
    replay_data = ReplayData.load(settings.replay_file)
    detector = load_detector(settings, replay_data)
    kb = KnowledgeBase.load(settings.knowledge_dir)
    if not kb.techniques and DEMO_KNOWLEDGE.exists():    # KNOWLEDGE_DIR has only CTI/CVE chunks: take ATT&CK from the demo
        demo = KnowledgeBase.load(DEMO_KNOWLEDGE)
        kb.techniques, kb.mitigations = demo.techniques, demo.mitigations
    behavior = BehaviorSearch.load(settings.attack_stix) if settings.behavior_check else BehaviorSearch(None)
    if not kb.chunks.get("procedure") and settings.attack_stix is not None:
        kb.add_chunks("procedure", procedures_from_stix(settings.attack_stix))   # procedure_chunks.jsonl missing or LFS pointer
    store = load_store(settings)
    library = KnowledgeLibrary(store, kb)              # reports added on the Knowledge base page join the CTI source
    added = library.chunks()
    if added:
        kb.add_chunks("cti", [*kb.chunks.get("cti", []), *added])
    if settings.rag_mode in ("auto", "vector") and settings.chroma_dir is not None:
        kb.vector = VectorStore.load(settings.knowledge_dir, settings.chroma_dir, settings.embed_model,
                                     settings.attack_stix, behavior.index.docs if behavior.enabled else None,
                                     host=settings.chroma_host, port=settings.chroma_port,
                                     wait_s=settings.chroma_wait_s, extra={"cti": added})
        if kb.vector is None and settings.rag_mode == "vector":
            raise RuntimeError("RAG_MODE=vector but the vector store could not be loaded (see the log above)")
        behavior.vector = kb.vector
    graph_rag = load_graph_rag(settings, kb)
    metrics = load_metrics(settings.metrics_file)
    primary = settings.primary_model_name or (
        detector.name if detector.name == "heuristic-fallback" else metrics.get("primary_model") or detector.name)
    log.info("Replay: %s (%d windows) | detector: %s | knowledge base: %s | retrieval: %s | behaviour check: %s | LLM: %s",
             replay_data.source, len(replay_data), detector.name, settings.knowledge_dir,
             (f"GraphRAG ({graph_rag.store.name})" if graph_rag else
              f"vector ({kb.vector.model_name})" if kb.vector else "token overlap"),
             "on" if behavior.enabled else "off", settings.llm_provider)
    state = AppState(
        settings=settings, replay_data=replay_data, detector=detector,
        controller=ReplayController(replay_data, detector, settings.incident_gap_minutes, store=store),
        kb=kb, explanations=ExplanationManager(settings, kb, behavior=behavior, data=replay_data, graph=graph_rag),
        model_explainer=ModelExplainer(detector, replay_data, settings.gnn_explainer_epochs, settings.gnn_explainer),
        model_outputs=ModelOutputs.load(settings.model_outputs, replay_data),
        metrics=metrics, primary_model=primary, edit_lock=threading.Lock(),
        detectors={detector.name: detector} if detector.name in GRAPH_DETECTORS else {}, graph_rag=graph_rag,
        store=store)
    state.explanations.history = lambda incident: earlier_incidents(state, incident)
    state.explanations.store = store
    state.explanations.model_name = lambda: state.detector.name
    state.chat = IncidentChat(state.explanations, store, lambda: state.detector.name)
    state.console = ConsoleSettings(store)
    state.reports = ReportStore(store)
    state.final_reports = FinalReports(
        lambda s, body, actor, **kw: build_report(s, body, actor, detail_fn=lambda st, i: incident_detail(st, i, False),
                                                  summary_fn=incident_summary, wait_s=s.settings.report_wait_s, **kw))
    state.live = LiveFeed(replay_data, lambda: state.controller, settings.live_speed, loop=settings.live_loop)
    state.live.idle_pause_s = settings.live_idle_pause_s

    def start_summary(incident_id: str) -> bool:
        incident = state.controller.state.incidents.get(incident_id)
        if incident is None or incident.explanation is not None:
            return False
        state.explanations.view(incident)
        return True

    def probability_of(incident_id: str) -> float:
        incident = state.controller.state.incidents[incident_id]
        return max(e.attack_probability for e in incident.edges)

    state.summaries = SummaryQueue(start_summary, settings.summary_per_minute,
                                   lambda: state.console.high_confidence if state.console else 0.8,
                                   wait_fn=state.explanations.rate_limit_wait)
    state.live.on_batch = lambda result: state.summaries.offer(result.get("new_incident_ids", []), probability_of)
    library.graph = graph_rag
    if graph_rag is not None:             # link reports to every ATT&CK technique in the graph, not only the lookup's
        names = {n: {"name": v["name"]} for n, v in graph_rag.graph.nodes.items() if v.get("type") == "Technique"}
        library.linker = TechniqueLinker({**names, **kb.techniques})
    library.model_techniques = lambda: {str(t).split(".")[0] for t in (getattr(state.detector, "technique_classes", None) or [])}
    library.on_change = state.graph_cache.clear
    library.configure_sync(settings.kb_sync_feeds, settings.kb_sync_hours)
    library.start_sync_thread()
    state.library = library
    if settings.live_autostart:
        state.live.update(running=True)
    return state


def load_graph_rag(settings: Settings, kb: KnowledgeBase) -> GraphRetriever | None:
    """GraphRAG over the ATT&CK knowledge graph; queries go to Neo4j when NEO4J_URI is set, else to NetworkX."""
    if settings.retriever != "graph":
        return None
    if settings.attack_stix is None or not settings.attack_stix.exists():
        log.warning("RETRIEVER=graph but no ATT&CK STIX file (ATTACK_STIX); using the text retriever")
        return None
    graph = AttackGraph.from_stix(settings.attack_stix, kb.chunks.get("cti"))
    store = None
    if settings.neo4j_uri:
        try:
            store = Neo4jStore.connect(settings.neo4j_uri, settings.neo4j_user, settings.neo4j_password or "",
                                       settings.neo4j_database, graph=graph if settings.neo4j_autoload else None)
            log.info("GraphRAG queries Neo4j at %s", settings.neo4j_uri)
        except Exception as exc:  # noqa: BLE001 - keep the console running on the in-memory graph
            log.warning("Neo4j unavailable (%s: %s); GraphRAG uses the in-memory graph", type(exc).__name__, exc)
    return GraphRetriever(graph, store or NetworkXStore(graph), kb, load_reranker(settings))


def earlier_incidents(state: AppState, incident: Incident, hours: int = 24) -> list[Incident]:
    """Incidents from the same source that ended before this one started (no look-ahead), oldest first."""
    horizon = pd.Timedelta(hours=hours)
    earlier = [i for i in list(state.controller.state.incidents.values())
               if i.source_ip == incident.source_ip and i.incident_id != incident.incident_id
               and i.last_window < incident.first_window and incident.first_window - i.last_window <= horizon]
    return sorted(earlier, key=lambda i: i.first_window)


OFFLINE_MODELS = {"Mistral-7B multi-LoRA": "mistral", "Qwen2.5-7B QLoRA": "qwen", "Laya": "laya",
                  "GraphRAG detector (Llama 3.2 3B)": "graphrag"}
OFFLINE_NOTES = {"laya": "Text classifier, scored offline on a GPU on all 69,161 test edges; see the Research tab",
                 "graphrag": "kNN case retrieval + Llama 3.2 3B, scored offline on all 69,161 test edges; see the Research tab"}


def models_view(state: AppState) -> dict:
    """The models the console can run live (graph models) and the ones scored offline (LLMs)."""
    s = state.settings
    models = []
    for kind, cls in GRAPH_DETECTORS.items():
        loaded = kind in (state.detectors or {})
        ready = loaded or bool(graph_checkpoint(s, kind) and graph_checkpoint(s, kind).exists()
                               and s.preprocessing_file and s.preprocessing_file.exists())
        models.append({"id": kind, "name": cls.display_name, "live": True, "available": ready,
                       "active": state.detector.name == kind,
                       "note": None if ready else f"Checkpoint not found (set {'MODEL_CHECKPOINT' if kind == 'graphsage' else 'HGT_CHECKPOINT'})"})
    if state.detector.name not in GRAPH_DETECTORS:
        models.insert(0, {"id": state.detector.name, "name": state.primary_model, "live": True, "available": True,
                          "active": True, "note": None})
    names = {m.get("model") for m in state.metrics.get("models", [])}
    for full, kind in OFFLINE_MODELS.items():
        if full in names:
            models.append({"id": kind, "name": full, "live": False, "available": False, "active": False,
                           "note": OFFLINE_NOTES.get(kind, "7B language model, scored offline on a 7,882-edge sample; see the Research tab")})
    return {"active": state.detector.name, "models": models}


def switch_model(state: AppState, kind: str) -> dict:
    """Make another graph model the live detector. The replay restarts, since every incident came from the old one."""
    if kind not in GRAPH_DETECTORS:
        raise HTTPException(status_code=400, detail=f"{kind!r} cannot run live; choose one of {sorted(GRAPH_DETECTORS)}")
    with state.edit_lock:
        if state.detector.name != kind:
            detector = (state.detectors or {}).get(kind)
            if detector is None:
                detector, error = load_graph_detector(state.settings, state.replay_data, kind)
                if detector is None:
                    raise HTTPException(status_code=409, detail=f"Cannot load {kind}: {error}")
                if state.settings.threshold is not None:
                    detector.threshold = state.settings.threshold
                state.detectors[kind] = detector
            old = state.model_explainer
            if state.live is not None:
                state.live.reset()               # the new model starts from the first window, stopped
            state.detector = detector
            state.controller = ReplayController(state.replay_data, detector, state.settings.incident_gap_minutes,
                                                store=state.store)
            state.model_explainer = ModelExplainer(detector, state.replay_data, state.settings.gnn_explainer_epochs,
                                                   state.settings.gnn_explainer)
            old.pool.shutdown(wait=False, cancel_futures=True)
            state.primary_model = detector.display_name
            log.info("Live model switched to %s; replay restarted", detector.display_name)
    return models_view(state)


# ------------------------------------------------------------------ views
def _round(value: float) -> float:
    return round(float(value), 4)


def incident_summary(state: AppState, incident: Incident) -> dict:
    kb, threshold = state.kb, state.detector.threshold
    technique = incident.effective_technique
    tactic, _ = incident.tactic(kb)
    max_probability = max(e.attack_probability for e in incident.edges)
    preview = sorted(incident.edges, key=lambda e: (-e.attack_probability, e.event_id))[:3]
    return {
        "incident_id": incident.incident_id,
        "source_ip": incident.source_ip,
        "technique_id": technique,
        "technique_name": kb.technique_name(technique),
        "tactic": tactic,
        "max_attack_probability": _round(max_probability),
        "severity": incident.severity(),
        "low_confidence": abs(max_probability - threshold) <= 0.10,
        "target_count": len({e.destination_ip for e in incident.edges}),
        "edge_count": incident.edge_count,
        "first_seen": incident.first_seen,            # arrival on the live feed (wall clock): shown in the console
        "last_seen": incident.last_seen,
        "first_window_start": iso(incident.first_window),   # the test data's own times (internal)
        "last_window_start": iso(incident.last_window),
        "status": incident.status,
        **summary_of(incident, state.kb),
        **handled(incident),
        "technique_override": incident.technique_override,
        "mitigations_applied": list(incident.mitigations_applied),
        "custom_mitigations": list(incident.custom_mitigations),
        "dismiss_reason": incident.dismiss_reason,
        "conclusion": incident.conclusion,
        "final_report_id": incident.final_report_id,
        "edges_preview": [{"event_id": e.event_id, "window_start": iso(e.window_start), "seen_at": e.seen_at,
                           "destination_ip": e.destination_ip, "service": e.service, "port": e.port,
                           "attack_probability": _round(e.attack_probability)} for e in preview],
    }


def summary_of(incident: Incident, kb: KnowledgeBase | None = None) -> dict:
    """The one-sentence description for the Incidents list. Every incident has one as soon as it is created: a short
    description from the incident record (instant, no LLM); it is replaced by the AI summary written from the top-k
    retrieved chunks once that is ready (background for new high-confidence incidents, else when first opened)."""
    explanation = incident.explanation or {}
    if explanation.get("status") == "ready" and explanation.get("summary"):
        return {"summary": explanation["summary"], "summary_status": "ready"}
    return {"summary": instant_summary(incident, kb),
            "summary_status": "generating" if explanation.get("status") == "generating" else "draft"}


def instant_summary(incident: Incident, kb: KnowledgeBase | None) -> str:
    targets = len({e.destination_ip for e in incident.edges})
    ports = sorted({e.port for e in incident.edges if e.port is not None})
    technique = incident.effective_technique
    name = kb.technique_name(technique) if kb is not None else technique
    tactic = incident.tactic(kb)[0] if kb is not None else None
    p = min(0.99, max(e.attack_probability for e in incident.edges))
    port_text = f" on port{'s' if len(ports) > 1 else ''} {', '.join(map(str, ports[:3]))}{'…' if len(ports) > 3 else ''}" if ports else ""
    what = f"{technique} {name}" if name and name != technique else technique
    return (f"{incident.source_ip} contacted {targets} host{'s' if targets != 1 else ''}{port_text} in "
            f"{incident.edge_count} connection{'s' if incident.edge_count != 1 else ''}, a pattern that matches {what}"
            f"{f' ({tactic})' if tactic and tactic != 'Unknown' else ''}; attack probability {p:.2f}.")


def handled(incident: Incident) -> dict:
    """Who closed or dismissed the incident, and when (the latest status change), for the history tabs."""
    if incident.status not in ("closed", "dismissed"):
        return {"handled_by": None, "handled_at": None}
    entry = next((a for a in reversed(incident.activity) if a.get("status") == incident.status), None)
    return {"handled_by": entry.get("actor") if entry else None, "handled_at": entry.get("at") if entry else None}


def related_incidents(state: AppState, incident: Incident) -> list[str]:
    window = pd.Timedelta(minutes=state.settings.related_window_minutes)
    ips = {incident.source_ip} | {e.destination_ip for e in incident.edges}
    related = []
    for other in list(state.controller.state.incidents.values()):
        if other.incident_id == incident.incident_id or other.cycle != incident.cycle:
            continue
        other_ips = {other.source_ip} | {e.destination_ip for e in other.edges}
        overlap = other.first_window <= incident.last_window + window and incident.first_window <= other.last_window + window
        if overlap and ips & other_ips:
            related.append(other.incident_id)
    return related


def incident_detail(state: AppState, incident: Incident, refresh: bool) -> dict:
    explanation = state.explanations.view(incident, refresh=refresh)
    kb, data = state.kb, state.replay_data
    summary = incident_summary(state, incident)
    technique_probs = incident.mean_probs("technique_probs")
    candidates = sorted(technique_probs.items(), key=lambda kv: -kv[1])[:3]
    tactic, tactic_confidence = incident.tactic(kb)

    edges = []
    for edge in sorted(incident.edges, key=lambda e: (e.window_start, e.event_id)):
        row = data.frame.iloc[edge.row]
        edges.append({"event_id": edge.event_id, "window_start": iso(edge.window_start), "seen_at": edge.seen_at,
                      "destination_ip": edge.destination_ip, "attack_probability": _round(edge.attack_probability),
                      "traffic_features": data.traffic_features(row)})

    models = state.model_outputs.for_incident([e.event_id for e in incident.edges])
    if not any(m["model"] == state.primary_model for m in models):
        models.insert(0, {"model": state.primary_model, "label": "attack",
                          "attack_probability": summary["max_attack_probability"],
                          "technique_id": incident.technique_id,
                          "confidence": _round(technique_probs.get(incident.technique_id, 0.0)) if technique_probs else None})

    return {
        **summary,
        "verdict": "attack" if summary["max_attack_probability"] >= state.detector.threshold else "normal",
        "mitre_candidates": [{"rank": i + 1, "technique_id": tid, "name": kb.technique_name(tid),
                              "confidence": _round(p)} for i, (tid, p) in enumerate(candidates)],
        "tactic_prediction": {"label": tactic, "confidence": _round(tactic_confidence)},
        "edges": edges,
        "evidence": incident.evidence,
        "cve_status": incident.cve_status,
        "explanation": explanation,
        "retrieval_trace": incident.retrieval_trace,
        "mitigations": [{"mitigation_id": m["mitigation_id"], "name": m["name"]}
                        for m in kb.mitigations_for(incident.effective_technique)],
        "related_incident_ids": related_incidents(state, incident),
        "models": models,
        "activity": incident.activity,
    }


# ------------------------------------------------------------------ app
def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    app = FastAPI(title="Threat Detection Console API", version="0.12.0",
                  description="Backend for the analyst console (CS/DATA 298B, Team 3).")
    # credentials: the login cookie in local development, where the frontend (5173) and the API (8000) differ
    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials="*" not in settings.cors_origins,
                       allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], allow_headers=["*"])
    app.state.app_state = build_state(settings)

    @app.on_event("shutdown")
    def stop_background_work() -> None:
        """Ctrl+C stops at once: the live feed and the summary queue stop, and queued LLM jobs are dropped instead
        of being waited for (each can take a minute when the provider rate-limits)."""
        st = app.state.app_state
        if st.live is not None:
            st.live.close()
        if st.summaries is not None:
            st.summaries.close()
        st.explanations.pool.shutdown(wait=False, cancel_futures=True)
        st.model_explainer.pool.shutdown(wait=False, cancel_futures=True)

    def get_state(request: Request) -> AppState:
        return request.app.state.app_state

    def actor_of(request: Request) -> str:
        """Who made a change: the signed-in user when login is on, else "analyst"."""
        return getattr(request.state, "user", None) or "analyst"

    # accounts live in the incident store; CONSOLE_USERS creates the first admins (LOGIN=off: no accounts, no login)
    directory = UserDirectory(app.state.app_state.store, settings.console_users) if settings.console_users else UserDirectory(None, {})
    sessions = Sessions(directory, settings.session_secret, settings.api_key, settings.session_hours)
    app.state.sessions = sessions

    def check_key(x_api_key: str | None) -> None:
        if not hmac.compare_digest((x_api_key or "").encode(), settings.api_key.encode()):
            raise HTTPException(status_code=401, detail="Missing or wrong X-API-Key")

    def require_key(request: Request, x_api_key: str | None = Header(default=None)) -> None:
        """The API key (added by the nginx proxy) and, when login is on, a valid session cookie."""
        check_key(x_api_key)
        if sessions.enabled:
            account = sessions.account(request.cookies.get(COOKIE))
            if account is None:
                raise HTTPException(status_code=401, detail="Login required")
            if account.get("must_change_password"):
                raise HTTPException(status_code=403, detail="Choose a new password first")
            request.state.user = account["name"]
            request.state.role = account["role"]

    def require_admin(request: Request, x_api_key: str | None = Header(default=None)) -> None:
        """Admin actions (accounts, the live model, the knowledge base). With login off there are no roles."""
        require_key(request, x_api_key)
        if sessions.enabled and getattr(request.state, "role", None) != "admin":
            raise HTTPException(status_code=403, detail="Only an admin can do this")

    def alert_level(request: Request, state: AppState) -> float:
        """The signed-in analyst's own high-confidence level, else the console default."""
        default = state.console.high_confidence
        value = directory.preference(getattr(request.state, "user", None), "high_confidence")
        return float(value) if isinstance(value, (int, float)) else default

    def require_session(request: Request, x_api_key: str | None = Header(default=None)) -> dict:
        """Signed in, even with a temporary password still to change (for /auth/password)."""
        check_key(x_api_key)
        account = sessions.account(request.cookies.get(COOKIE)) if sessions.enabled else None
        if account is None:
            raise HTTPException(status_code=401, detail="Login required")
        return account

    def status_of(account: dict | None) -> dict:
        return {"login_required": sessions.enabled, "user": account["name"] if account else None,
                "role": account["role"] if account else None,
                "must_change_password": bool(account and account.get("must_change_password"))}

    def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
        check_key(x_api_key)

    def is_https(request: Request) -> bool:
        return (request.headers.get("x-forwarded-proto") or request.url.scheme) == "https"

    @app.get("/auth/me", response_model=schemas.AuthStatus, tags=["Auth"], dependencies=[Depends(require_api_key)],
             responses={401: {"model": schemas.Error}})
    def auth_me(request: Request):
        """Whether the console asks for a login, who is signed in, their role, and whether they must choose a
        new password (after a temporary one)."""
        return status_of(sessions.account(request.cookies.get(COOKIE)))

    @app.post("/auth/login", response_model=schemas.AuthStatus, tags=["Auth"], dependencies=[Depends(require_api_key)],
              responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}, 429: {"model": schemas.Error}})
    def auth_login(body: schemas.LoginRequest, request: Request, response: Response):
        if not sessions.enabled:
            raise HTTPException(status_code=400, detail="Login is not enabled (CONSOLE_USERS is empty)")
        try:
            account = sessions.check(body.username.strip(), body.password)
        except LockedOut:
            raise HTTPException(status_code=429, detail="Too many failed attempts; try again in 5 minutes")
        if not account:
            raise HTTPException(status_code=401, detail="Wrong user name or password")
        if account.get("status") != "active":
            raise HTTPException(status_code=403, detail="This account is disabled; ask an admin")
        user = account["name"]
        directory.touch(user)
        response.set_cookie(COOKIE, sessions.issue(user), max_age=sessions.max_age, httponly=True,
                            samesite="strict", secure=is_https(request), path="/")
        log.info("Login: %s", user)
        return status_of(directory.get(user))

    @app.post("/auth/password", response_model=schemas.AuthStatus, tags=["Auth"],
              responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}})
    def change_password(body: schemas.PasswordChange, request: Request, response: Response,
                        account: dict = Depends(require_session)):
        """Change your own password (also the first sign-in after a temporary one). Other sessions of the account
        end; this one gets a new cookie."""
        try:
            directory.set_password(account["name"], body.current_password, body.new_password)
        except UserError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        response.set_cookie(COOKIE, sessions.issue(account["name"]), max_age=sessions.max_age, httponly=True,
                            samesite="strict", secure=is_https(request), path="/")
        log.info("Password changed: %s", account["name"])
        return status_of(directory.get(account["name"]))

    # ----- accounts (Users page; admins only) -----
    def user_call(fn):
        try:
            return fn()
        except UserError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    @app.get("/users", response_model=schemas.UserList, tags=["Auth"], dependencies=[Depends(require_admin)],
             responses={401: {"model": schemas.Error}, 403: {"model": schemas.Error}})
    def list_users():
        return {"users": directory.listing()}

    @app.post("/users", response_model=schemas.NewPassword, status_code=201, tags=["Auth"],
              dependencies=[Depends(require_admin)],
              responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}, 403: {"model": schemas.Error},
                         409: {"model": schemas.Error}})
    def create_user(body: schemas.UserCreate, request: Request):
        """Add an account. The temporary password is in this response only; its owner must change it at sign-in."""
        user, temp = user_call(lambda: directory.create(body.name, body.role, actor_of(request)))
        log.info("Account %s (%s) added by %s", user["name"], user["role"], actor_of(request))
        return {"user": user, "temporary_password": temp}

    @app.post("/users/{name}/reset-password", response_model=schemas.NewPassword, tags=["Auth"],
              dependencies=[Depends(require_admin)],
              responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}, 403: {"model": schemas.Error},
                         404: {"model": schemas.Error}})
    def reset_user_password(name: str, request: Request):
        """A new temporary password (shown once); the account's sessions end."""
        user, temp = user_call(lambda: directory.reset(name, actor_of(request)))
        log.info("Password of %s reset by %s", name, actor_of(request))
        return {"user": user, "temporary_password": temp}

    @app.patch("/users/{name}", response_model=schemas.ConsoleUser, tags=["Auth"], dependencies=[Depends(require_admin)],
               responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}, 403: {"model": schemas.Error},
                          404: {"model": schemas.Error}})
    def update_user(name: str, body: schemas.UserUpdate, request: Request):
        """Change the role, or disable / enable the account (disabling ends its sessions)."""
        return user_call(lambda: directory.update(name, actor_of(request), role=body.role, status=body.status))

    @app.delete("/users/{name}", status_code=204, tags=["Auth"], dependencies=[Depends(require_admin)],
                responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}, 403: {"model": schemas.Error},
                           404: {"model": schemas.Error}})
    def delete_user(name: str, request: Request):
        """Delete an account (not your own, not the last active admin). Its sessions end at once."""
        user_call(lambda: directory.delete(name, actor_of(request)))
        return Response(status_code=204)

    @app.post("/auth/logout", response_model=schemas.AuthStatus, tags=["Auth"], dependencies=[Depends(require_api_key)],
              responses={401: {"model": schemas.Error}})
    def auth_logout(request: Request, response: Response):
        response.delete_cookie(COOKIE, path="/", httponly=True, samesite="strict", secure=is_https(request))
        return status_of(None)

    @app.exception_handler(ReportError)
    async def report_error(_: Request, exc: ReportError):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

    @app.exception_handler(ReplayError)
    async def replay_error(_: Request, exc: ReplayError):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

    def find(state: AppState, incident_id: str) -> Incident:
        incident = state.controller.state.incidents.get(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail=f"No incident with ID {incident_id}")
        return incident

    @app.get("/health", include_in_schema=False)
    def health(state: AppState = Depends(get_state)):
        return {"status": "ok", "detector": state.detector.name, "windows": len(state.replay_data),
                "replay_source": state.replay_data.source, "llm_provider": state.settings.llm_provider}

    @app.get("/system", response_model=schemas.SystemStatus, tags=["Settings"], dependencies=[Depends(require_admin)],
             responses={401: {"model": schemas.Error}, 403: {"model": schemas.Error}})
    def system_status(state: AppState = Depends(get_state)):
        """What the System status card shows (admins): each part of the system and whether it is working."""
        s, kb = state.settings, state.kb
        dynamo = "dynamo" in str(getattr(state.store, "name", "")).lower()
        pending = len(getattr(state.store, "pending", {}) or {})
        sync = state.library.sync_status()
        graph = state.graph_rag
        live = state.live.status() if state.live is not None else {}
        components = [
            {"name": "Backend API", "status": "ok", "detail": f"v{app.version}"},
            {"name": "Live detector", "status": "ok" if state.detector.name != "heuristic-fallback" else "degraded",
             "detail": state.detector.display_name if hasattr(state.detector, "display_name") else state.detector.name},
            {"name": "Live feed", "status": "ok" if live.get("running") else "stopped",
             "detail": f"x{live.get('speed')} · {live.get('batches', 0)} batches" + (f" · {live['error']}" if live.get("error") else "")},
            {"name": "Incident store", "status": ("degraded" if pending else "ok") if dynamo else "degraded",
             "detail": (f"DynamoDB · {pending} writes waiting to retry" if pending else "DynamoDB") if dynamo
             else "in memory: work is lost on restart"},
            {"name": "Knowledge graph", "status": "ok" if graph is not None else "off",
             "detail": ("Neo4j" if graph.store.name == "neo4j" else "in memory (NetworkX)") if graph is not None else "GraphRAG off"},
            {"name": "Vector index", "status": "ok" if kb.vector is not None else "degraded",
             "detail": f"Chroma · {kb.vector.model_name}" if kb.vector is not None else "token overlap only"},
            {"name": "LLM", "status": "ok" if state.explanations.client.enabled else "off",
             "detail": f"{s.llm_provider} · {s.llm_model}" if state.explanations.client.enabled else "evidence-only mode"},
            {"name": "Threat-intel sync",
             "status": "degraded" if sync.get("last_error") else "ok" if sync.get("enabled") else "off",
             "detail": (f"CISA every {s.kb_sync_hours:g} h" if sync.get("enabled") else "Sync now only")
                       + (" · last attempt failed" if sync.get("last_error") else "")},
        ]
        return {"checked_at": now_iso(), "components": components}

    @app.post("/detect", response_model=schemas.DetectResponse, tags=["Replay"],
              dependencies=[Depends(require_key)],
              responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}, 409: {"model": schemas.Error}})
    def detect(body: schemas.DetectRequest | None = Body(default=None), state: AppState = Depends(get_state)):
        body = body or schemas.DetectRequest()
        if body.reset and state.live is not None:
            state.live.reset()
        return state.controller.detect(body.window_start, body.reset)

    @app.get("/live", response_model=schemas.LiveStatus, tags=["Replay"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}})
    def live_status(request: Request, state: AppState = Depends(get_state)):
        """The backend-driven live feed: running or paused, its speed (multiple of real time) and the attack
        scenarios still ahead in the replay."""
        if getattr(request.state, "role", None) != "admin":
            state.live.watched()
        return state.live.status()

    @app.put("/live", response_model=schemas.LiveStatus, tags=["Replay"],
             dependencies=[Depends(require_key)], responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}})
    def live_update(body: schemas.LiveUpdate, state: AppState = Depends(get_state)):
        state.live.watched()
        try:
            return state.live.update(running=body.running, speed=body.speed)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/live/next-attack", response_model=schemas.NextAttack, tags=["Replay"],
              dependencies=[Depends(require_key)],
              responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}, 409: {"model": schemas.Error}})
    def live_next_attack(body: schemas.NextAttackRequest | None = Body(default=None), state: AppState = Depends(get_state)):
        """Skip the quiet stretch to just before the next labelled attack episode of a kind, and keep playing.
        The labels only pick where to play; the live model still has to detect the attack."""
        kind = (body or schemas.NextAttackRequest()).kind
        try:
            return state.live.next_attack(kind)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except LookupError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/incidents", response_model=schemas.IncidentList, tags=["Incidents"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}})
    def list_incidents(request: Request, state: AppState = Depends(get_state)):
        if getattr(request.state, "role", None) != "admin" and state.live is not None:
            state.live.watched()                 # an analyst console is open (admins do not keep the feed going)
        replay = state.controller.state
        last = replay.last_window
        level = alert_level(request, state)
        cut = max(state.detector.threshold, level)

        def high_edges(result) -> int:
            # counted at the current Settings level, so a change applies to windows already processed too
            if result.probabilities is None:
                return result.high_confidence_edges
            return int((pd.to_numeric(pd.Series(result.probabilities), errors="coerce") >= cut).sum())
        return {
            "replay": {"window_start": iso(last),
                       "window_index": state.replay_data.window_position[last] + 1 if last is not None else 0,
                       "window_count": len(state.replay_data),
                       "first_window_start": iso(state.replay_data.windows[0]) if len(state.replay_data) else None,
                       "last_window_start": iso(state.replay_data.windows[-1]) if len(state.replay_data) else None,
                       "day_starts": [iso(d) for d in state.replay_data.day_starts],
                       "batch": replay.batch_count, "cycle": replay.cycle,
                       "events_total": replay.total_events, "attack_edges_total": replay.total_attack_edges},
            "primary_model": state.primary_model,
            "threshold": state.detector.threshold,
            "high_confidence": level,
            # one entry per batch, in arrival order (the latest MAX_WINDOWS); batch is the key, seen_at the time shown
            "windows": [{"window_start": iso(b["window"]), "batch": b["batch"], "seen_at": b["seen_at"],
                         "events": replay.results[b["window"]].events,
                         "attack_edges": replay.results[b["window"]].attack_edges,
                         "high_confidence_edges": high_edges(replay.results[b["window"]])}
                        for b in list(replay.batches)[-MAX_WINDOWS:]],
            # copies: the live feed thread adds windows and incidents while this runs
            "incidents": [incident_summary(state, i) for i in list(replay.incidents.values())],
        }

    @app.get("/incidents/{incident_id}", response_model=schemas.IncidentDetail, tags=["Incidents"],
             dependencies=[Depends(require_key)],
             responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def get_incident(incident_id: str, refresh_explanation: bool = Query(default=False),
                     state: AppState = Depends(get_state)):
        return incident_detail(state, find(state, incident_id), refresh_explanation)

    def chat_thread(state: AppState, incident: Incident) -> dict:
        return {"incident_id": incident.incident_id, "llm_enabled": state.chat.llm_enabled, "messages": incident.chat}

    @app.get("/incidents/{incident_id}/chat", response_model=schemas.ChatThread, tags=["Incidents"],
             dependencies=[Depends(require_key)],
             responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def get_chat(incident_id: str, state: AppState = Depends(get_state)):
        return chat_thread(state, find(state, incident_id))

    @app.post("/incidents/{incident_id}/chat", response_model=schemas.ChatThread, tags=["Incidents"],
              dependencies=[Depends(require_key)],
              responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}, 422: {"model": schemas.Error}})
    def ask_chat(incident_id: str, body: schemas.ChatRequest, state: AppState = Depends(get_state)):
        """Ask a follow-up question; the answer is built from fresh retrieval and cites evidence IDs."""
        incident = find(state, incident_id)
        state.chat.ask(incident, body.message)
        return chat_thread(state, incident)

    @app.delete("/incidents/{incident_id}/chat", response_model=schemas.ChatThread, tags=["Incidents"],
                dependencies=[Depends(require_key)],
                responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def clear_chat(incident_id: str, state: AppState = Depends(get_state)):
        incident = find(state, incident_id)
        state.chat.clear(incident)
        return chat_thread(state, incident)

    @app.get("/incidents/{incident_id}/graph", response_model=schemas.WindowGraph, tags=["Incidents"],
             dependencies=[Depends(require_key)],
             responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def get_incident_graph(incident_id: str, window_start: str | None = Query(default=None),
                           state: AppState = Depends(get_state)):
        """The 5-minute window graph around the incident's source (default: its latest window)."""
        incident = find(state, incident_id)
        windows = {e.window_start for e in incident.edges}
        window = state.replay_data.resolve(window_start) if window_start else incident.last_window
        if window is None or window not in windows:
            raise HTTPException(status_code=400, detail=f"{window_start} is not a window of {incident_id}")
        return window_graph(state.controller.state, incident, window, state.detector.threshold)

    @app.get("/incidents/{incident_id}/model-explanation", response_model=schemas.ModelExplanation, tags=["Incidents"],
             dependencies=[Depends(require_key)],
             responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def get_model_explanation(incident_id: str, state: AppState = Depends(get_state)):
        """Why the model flagged the incident's top edge (GNNExplainer). Starts in the background on the
        first call; poll until status is ready."""
        return {"incident_id": incident_id, **state.model_explainer.view(find(state, incident_id))}

    @app.patch("/incidents/{incident_id}", response_model=schemas.IncidentSummary, tags=["Incidents"],
               dependencies=[Depends(require_key)],
               responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def update_incident(incident_id: str, update: schemas.IncidentUpdate, request: Request,
                        state: AppState = Depends(get_state),
                        idempotency_key: str | None = Header(default=None, max_length=128)):
        # the replay lock as well: a Reset waits for the edit (and loads it), or the edit applies to the new replay
        with state.edit_lock, state.controller.lock:
            incident = find(state, incident_id)
            if idempotency_key:
                if state.seen_edits.get(idempotency_key) == incident.incident_id:
                    return incident_summary(state, incident)       # a retry of an edit already applied
                state.seen_edits[idempotency_key] = incident.incident_id
                while len(state.seen_edits) > 1000:
                    state.seen_edits.popitem(last=False)
            changed = update.model_fields_set
            try:
                step = workflow.check(incident, update) if "status" in changed else None
            except workflow.WorkflowError as exc:
                if idempotency_key:
                    state.seen_edits.pop(idempotency_key, None)       # a retry after fixing it is a new edit
                raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
            if "status" in changed and update.status is not None:
                incident.status = update.status
            if "technique_override" in changed:
                incident.technique_override = update.technique_override
            if "mitigations_applied" in changed and update.mitigations_applied is not None:
                incident.mitigations_applied = list(dict.fromkeys(update.mitigations_applied))
            if "custom_mitigations" in changed and update.custom_mitigations is not None:
                incident.custom_mitigations = list(dict.fromkeys(m.strip() for m in update.custom_mitigations if m.strip()))
            if step == "dismiss":
                incident.dismiss_reason = (update.reason or update.note or "").strip()
            elif step == "close":
                incident.conclusion = update.conclusion.strip()
            elif step == "reopen" and update.status == "new":
                incident.dismiss_reason = None
            entry = {"at": now_iso(), "actor": actor_of(request), "status": incident.status}
            if update.note:
                entry["note"] = update.note
            if "technique_override" in changed:
                entry["technique_override"] = update.technique_override
            if "mitigations_applied" in changed:
                entry["mitigations_applied"] = incident.mitigations_applied
            if "custom_mitigations" in changed:
                entry["custom_mitigations"] = incident.custom_mitigations
            if step:
                entry["step"] = step
            if update.reason:
                entry["reason"] = update.reason.strip()
            if step == "close":
                entry["conclusion"] = incident.conclusion
            if step == "correction":
                entry["correction"] = True
            incident.activity.append(entry)
            del incident.activity[:-MAX_ACTIVITY]                 # bounded, so the saved item stays small
            if state.store is not None:
                state.store.save(state.detector.name, incident.incident_id, analyst_state(incident))
            if step == "close":
                state.final_reports.start(state, incident, entry["actor"])
            return incident_summary(state, incident)

    @app.get("/incidents/{incident_id}/final-report", response_model=schemas.FinalReportStatus, tags=["Reports"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def final_report_status(incident_id: str, state: AppState = Depends(get_state)):
        """The final report written when the incident was closed: writing (poll), ready (report_id), error or none."""
        incident = find(state, incident_id)
        return {"incident_id": incident.incident_id, **state.final_reports.view(incident)}

    @app.post("/incidents/{incident_id}/final-report", response_model=schemas.FinalReportStatus, status_code=202,
              tags=["Reports"], dependencies=[Depends(require_key)],
              responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}, 409: {"model": schemas.Error}})
    def rewrite_final_report(incident_id: str, request: Request, state: AppState = Depends(get_state)):
        """Write the final report again (after an error). Only for a closed incident."""
        incident = find(state, incident_id)
        if incident.status != "closed":
            raise HTTPException(status_code=409, detail="Only a closed incident has a final report")
        state.final_reports.start(state, incident, actor_of(request))
        return {"incident_id": incident.incident_id, **state.final_reports.view(incident)}

    @app.get("/models", response_model=schemas.ModelList, tags=["Models"], dependencies=[Depends(require_key)],
             responses={401: {"model": schemas.Error}})
    def list_models(state: AppState = Depends(get_state)):
        return models_view(state)

    @app.post("/models/active", response_model=schemas.ModelList, tags=["Models"], dependencies=[Depends(require_admin)],
              responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}, 403: {"model": schemas.Error},
                         409: {"model": schemas.Error}})
    def set_active_model(body: schemas.ModelSwitch, state: AppState = Depends(get_state)):
        """Switch the live detector (GraphSAGE or HGT). The replay restarts from the first window."""
        return switch_model(state, body.model)

    @app.get("/reports", response_model=schemas.ReportList, tags=["Reports"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}})
    def list_reports(state: AppState = Depends(get_state)):
        return {"reports": state.reports.listing()}

    @app.post("/reports", response_model=schemas.Report, status_code=201, tags=["Reports"],
              dependencies=[Depends(require_key)],
              responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def create_report(body: schemas.ReportRequest, request: Request, state: AppState = Depends(get_state)):
        """Save a snapshot of the chosen incidents. An incident report waits up to ~25 s for an explanation or a
        GNNExplainer result that is still being generated."""
        return build_report(state, body, actor_of(request),
                            detail_fn=lambda s, i: incident_detail(s, i, False), summary_fn=incident_summary,
                            wait_s=state.settings.report_wait_s)

    @app.get("/reports/{report_id}", response_model=schemas.Report, tags=["Reports"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def get_report(report_id: str, state: AppState = Depends(get_state)):
        report = state.reports.get(report_id.upper())
        if report is None:
            raise HTTPException(status_code=404, detail=f"No report with ID {report_id}")
        return report

    @app.get("/settings", response_model=schemas.ConsoleSettingsView, tags=["Settings"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}})
    def get_settings(request: Request, state: AppState = Depends(get_state)):
        """Your alert threshold (each analyst has their own; the console default until you change it)."""
        view = state.console.view()
        user = getattr(request.state, "user", None)
        mine = directory.preference(user, "high_confidence")
        if isinstance(mine, (int, float)):
            view.update(high_confidence=float(mine), updated_at=directory.preference(user, "high_confidence_at"),
                        updated_by=user)
        return {**view, "personal": isinstance(mine, (int, float))}

    @app.put("/settings", response_model=schemas.ConsoleSettingsView, tags=["Settings"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}, 422: {"model": schemas.Error}})
    def put_settings(body: schemas.ConsoleSettingsUpdate, request: Request, state: AppState = Depends(get_state)):
        """Change your alert threshold (0.50-0.98): incidents at or above it count as high-confidence for you
        (alerts, red counts and bars). It is saved on your account and changes nothing for other analysts. With
        login off it is the console-wide level. Detection itself is unchanged."""
        user = getattr(request.state, "user", None)
        if sessions.enabled and user and directory.get(user) is not None:
            if body.high_confidence is not None:
                directory.set_preference(user, "high_confidence", round(float(body.high_confidence), 2))
                directory.set_preference(user, "high_confidence_at", now_iso())
            return get_settings(request, state)
        return {**state.console.update(body.high_confidence, actor_of(request)), "personal": False}

    @app.get("/knowledge-base", response_model=schemas.KnowledgeCatalog, tags=["Research"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}})
    def knowledge_catalog(state: AppState = Depends(get_state)):
        """Every ATT&CK technique with the number of procedure / CTI / CVE chunks the RAG pipeline can cite."""
        kb = state.kb
        techniques = getattr(state.detector, "technique_classes", []) or []
        text = f"vector search ({kb.vector.model_name})" if kb.vector else "token overlap"
        graph = None
        if state.graph_rag is not None:
            stats = state.graph_rag.graph.stats()
            graph = {"store": state.graph_rag.store.name, "nodes": stats["nodes"], "relationships": stats["edges"],
                     "communities": stats["communities"], "node_types": stats["node_types"],
                     "relations": state.graph_rag.graph.relation_types(),
                     "added_reports": sum(1 for n in state.graph_rag.graph.nodes.values()
                                          if n.get("type") == "Report" and n.get("uploaded"))}
        retrieval = (f"GraphRAG over the ATT&CK knowledge graph ({'Neo4j' if graph['store'] == 'neo4j' else 'in memory'}), "
                     f"with {text} for the text evidence") if graph else text
        return {"retrieval": retrieval, "graph": graph,
                "sources": kb.stats(sorted(set(techniques)))["sources"],
                "techniques": kb.catalog(techniques)}

    # ----- reports added while running (app/library.py); declared before /knowledge-base/{technique_id}
    def library_error(exc: LibraryError):
        return HTTPException(status_code=exc.status_code, detail=exc.detail)

    @app.get("/knowledge-base/documents", response_model=schemas.DocumentList, tags=["Research"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}})
    def list_documents(state: AppState = Depends(get_state)):
        """Threat reports added on the Knowledge base page (uploaded or synced from CISA), newest first."""
        return {"documents": state.library.listing(), "sync": state.library.sync_status()}

    @app.post("/knowledge-base/documents", response_model=schemas.AddedDocument, status_code=201, tags=["Research"],
              dependencies=[Depends(require_admin)],
              responses={400: {"model": schemas.Error}, 401: {"model": schemas.Error}, 403: {"model": schemas.Error},
                         409: {"model": schemas.Error},
                         413: {"model": schemas.Error}, 415: {"model": schemas.Error}, 422: {"model": schemas.Error}})
    def add_document(body: schemas.DocumentUpload, request: Request, state: AppState = Depends(get_state)):
        """Add a threat report to the knowledge base: chunked, linked to ATT&CK techniques, embedded and added to the
        knowledge graph, so explanations and the incident chat can cite it at once. Detection does not change."""
        import base64
        from app.library import MAX_UPLOAD_BYTES, extract_text
        title, text = body.title, body.text
        try:
            if body.content_base64:
                data = base64.b64decode(body.content_base64, validate=False)
                if len(data) > MAX_UPLOAD_BYTES:
                    raise LibraryError(413, f"The file is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB")
                found, text = extract_text(body.filename or "", data)
                title = title or found or (body.filename or "").rsplit(".", 1)[0]
            if not text:
                raise LibraryError(400, "Send the report as text or as a file")
            return state.library.add(title or "", text, url=body.url, origin="upload", actor=actor_of(request))
        except LibraryError as exc:
            raise library_error(exc) from exc
        except ValueError as exc:            # bad base64
            raise HTTPException(status_code=400, detail=f"Could not read the file ({exc})") from exc

    @app.delete("/knowledge-base/documents/{doc_id}", status_code=204, tags=["Research"],
                dependencies=[Depends(require_admin)],
                responses={401: {"model": schemas.Error}, 403: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def delete_document(doc_id: str, state: AppState = Depends(get_state)):
        try:
            state.library.delete(doc_id)
        except LibraryError as exc:
            raise library_error(exc) from exc
        return Response(status_code=204)

    @app.post("/knowledge-base/sync", response_model=schemas.SyncResult, tags=["Research"],
              dependencies=[Depends(require_admin)],
              responses={401: {"model": schemas.Error}, 403: {"model": schemas.Error}, 409: {"model": schemas.Error}})
    def sync_documents(state: AppState = Depends(get_state)):
        """Read the advisory feeds now (CISA by default) and add new advisories about the live model's techniques."""
        try:
            result = state.library.run_sync()
        except LibraryError as exc:
            raise library_error(exc) from exc
        return {**result, "sync": state.library.sync_status()}

    @app.get("/knowledge-base/graph/nodes", response_model=schemas.GraphNodeList, tags=["Research"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def graph_nodes(type: str = Query(..., max_length=40), q: str = Query("", max_length=100),
                    limit: int = Query(300, ge=1, le=1000), state: AppState = Depends(get_state)):
        """The nodes of one type in the knowledge graph (Knowledge base page, a box of the source map), most linked first."""
        if state.graph_rag is None:
            raise HTTPException(status_code=404, detail="GraphRAG is off: there is no knowledge graph")
        return state.graph_rag.graph.browse(type, q, limit)

    @app.get("/knowledge-base/graph/nodes/{node_id}", response_model=schemas.GraphNodeDetail, tags=["Research"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def graph_node(node_id: str, state: AppState = Depends(get_state)):
        detail = state.graph_rag.graph.node_detail(node_id) if state.graph_rag is not None else None
        if detail is None:
            raise HTTPException(status_code=404, detail=f"{node_id} is not in the knowledge graph")
        return detail

    @app.get("/knowledge-base/{technique_id}/graph", response_model=schemas.TechniqueGraph, tags=["Research"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def knowledge_technique_graph(technique_id: str, state: AppState = Depends(get_state)):
        """The ATT&CK neighbourhood of one technique, found the same way GraphRAG finds it for an incident
        (personalized PageRank from the technique), plus the CTI-HAL reports that describe it."""
        tid = parent_of(technique_id.upper())
        rag = state.graph_rag
        if rag is None or tid not in rag.graph.nodes or rag.graph.nodes[tid].get("type") != "Technique":
            raise HTTPException(status_code=404, detail=f"{technique_id} is not in the knowledge graph")
        cached = state.graph_cache.get(tid)
        if cached is None:
            info = rag.graph.nodes[tid]
            trace = rag.retrieve(tid, None, f"{info['name']} ({tid})", top_k=3).trace.get("graph")
            if not trace:
                raise HTTPException(status_code=404, detail=f"{technique_id} is not in the knowledge graph")
            reports = rag.graph.reports_about(tid)
            for rid, _ in reports[:4]:
                node = rag.graph.nodes[rid]
                trace["nodes"].append({"id": rid, "type": "Report", "name": node.get("name") or rid, "role": "report",
                                       "score": 0.0, "evidence_ids": [], "url": node.get("url"),
                                       "origin": node.get("origin") if node.get("uploaded") else "cti-hal",
                                       "added_at": node.get("added_at")})
                trace["edges"].append({"source": rid, "target": tid, "relation": "DESCRIBES"})
            cached = state.graph_cache[tid] = {"technique_id": tid, "graph": trace, "reports": len(reports)}
        return cached

    @app.get("/knowledge-base/{technique_id}", response_model=schemas.KnowledgeTechnique, tags=["Research"],
             dependencies=[Depends(require_key)], responses={401: {"model": schemas.Error}, 404: {"model": schemas.Error}})
    def knowledge_technique(technique_id: str, limit: int = Query(default=20, ge=1, le=100),
                            state: AppState = Depends(get_state)):
        page = state.kb.technique_page(technique_id.upper(), limit)
        if page is None:
            raise HTTPException(status_code=404, detail=f"Unknown technique {technique_id}")
        return page

    @app.get("/metrics", tags=["Research"], dependencies=[Depends(require_key)],
             responses={401: {"model": schemas.Error}})
    def metrics(state: AppState = Depends(get_state)):
        payload = dict(state.metrics)
        if "knowledge_base" not in payload:
            techniques = sorted(set(getattr(state.detector, "technique_classes", []) or []))
            payload["knowledge_base"] = state.kb.stats(techniques)
        return payload

    return app
