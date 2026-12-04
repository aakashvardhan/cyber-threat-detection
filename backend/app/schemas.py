"""Request and response models from docs/api/openapi.yaml (v0.4.2)."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, model_serializer

IncidentStatus = Literal["new", "confirmed", "investigating", "contained", "closed", "dismissed"]
Severity = Literal["high", "medium", "low"]


class _Model(BaseModel):
    """Optional fields left as None are omitted; fields in NULLABLE are sent as null (as in the spec)."""
    model_config = ConfigDict(extra="ignore")
    NULLABLE: ClassVar[frozenset[str]] = frozenset()

    @model_serializer(mode="wrap")
    def _omit_unset_optionals(self, handler):
        data = handler(self)
        return {k: v for k, v in data.items() if v is not None or k in self.NULLABLE}


class Error(_Model):
    detail: str


class ConsoleSettingsView(_Model):
    NULLABLE = frozenset({"updated_at", "updated_by"})
    high_confidence: float
    high_confidence_range: list[float]
    default_high_confidence: float
    updated_at: str | None = None
    updated_by: str | None = None
    personal: bool | None = None          # true: this is your own threshold (saved on your account)


class SystemComponent(_Model):
    name: str
    status: Literal["ok", "degraded", "off", "stopped", "error"]
    detail: str | None = None


class SystemStatus(_Model):
    checked_at: str
    components: list[SystemComponent]


class ReportRequest(_Model):
    type: Literal["incident", "summary"]
    incident_ids: list[str] | None = Field(default=None, max_length=2000)
    statuses: list[Literal["new", "confirmed", "investigating", "contained", "closed", "dismissed"]] | None = None
    title: str | None = Field(default=None, max_length=120)


class ReportListItem(_Model):
    report_id: str
    type: Literal["incident", "summary"]
    kind: Literal["draft", "final"] | None = None
    version: int | None = None
    superseded_by: str | None = None
    title: str
    created_at: str
    created_by: str | None = None
    model: str | None = None
    incident_count: int


class ReportList(_Model):
    reports: list[ReportListItem]


class Report(_Model):
    """A saved snapshot; `sections` (incident report) or `summary` (summary report) hold the content."""
    NULLABLE = frozenset({"created_by"})
    report_id: str
    type: Literal["incident", "summary"]
    kind: Literal["draft", "final"] | None = None     # final: written when the incident was closed
    version: int | None = None                        # final reports of one incident count up after a reopen
    superseded_by: str | None = None
    title: str
    created_at: str
    created_by: str | None = None
    model: str
    threshold: float
    high_confidence: float
    replay: dict
    incident_count: int
    incident_ids: list[str]
    sections: list[dict] | None = None
    summary: dict | None = None


class FinalReportStatus(_Model):
    """The final report of a closed incident (GET /incidents/{id}/final-report)."""
    incident_id: str
    status: Literal["none", "writing", "ready", "error"]
    report_id: str | None = None
    message: str | None = None


class LoginRequest(_Model):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class AuthStatus(_Model):
    NULLABLE = frozenset({"user", "role"})
    login_required: bool
    user: str | None = None
    role: Literal["admin", "analyst"] | None = None
    must_change_password: bool = False


class PasswordChange(_Model):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class ConsoleUser(_Model):
    """A console account (never its password or hash)."""
    NULLABLE = frozenset({"last_login"})
    name: str
    role: Literal["admin", "analyst"]
    status: Literal["active", "disabled"]
    must_change_password: bool = False
    created_at: str | None = None
    created_by: str | None = None
    updated_at: str | None = None
    updated_by: str | None = None
    last_login: str | None = None


class UserList(_Model):
    users: list[ConsoleUser]


class UserCreate(_Model):
    name: str = Field(min_length=1, max_length=64)
    role: Literal["admin", "analyst"] = "analyst"


class UserUpdate(_Model):
    role: Literal["admin", "analyst"] | None = None
    status: Literal["active", "disabled"] | None = None


class NewPassword(_Model):
    """A temporary password, returned once when an account is added or reset."""
    user: ConsoleUser
    temporary_password: str


class ConsoleSettingsUpdate(_Model):
    high_confidence: float | None = Field(default=None, ge=0.50, le=0.98)


class DetectRequest(_Model):
    window_start: datetime | None = None
    reset: bool = False


class DetectResponse(_Model):
    NULLABLE = frozenset({"next_window_start"})
    window_start: str
    next_window_start: str | None
    already_processed: bool
    window_index: int
    window_count: int
    events: int
    attack_edges: int
    new_incident_ids: list[str]
    updated_incident_ids: list[str]


class ReplayState(_Model):
    NULLABLE = frozenset({"window_start"})
    window_start: str | None
    window_index: int
    window_count: int
    first_window_start: str | None = None
    last_window_start: str | None = None
    day_starts: list[str] | None = None
    batch: int | None = None              # batches processed so far (all cycles)
    cycle: int | None = None              # pass over the test data (the feed starts over when it runs out)
    events_total: int | None = None       # edges scored so far (all batches)
    attack_edges_total: int | None = None # of which flagged as attacks


class WindowStats(_Model):
    window_start: str
    batch: int | None = None              # arrival order: the key (a window repeats in a later cycle)
    seen_at: str | None = None            # when the batch arrived (wall clock, shown in the console)
    events: int
    attack_edges: int
    high_confidence_edges: int | None = None   # flagged edges with attack probability >= 0.80


class EdgePreview(_Model):
    NULLABLE = frozenset({"service", "port"})
    event_id: str
    window_start: str
    seen_at: str | None = None
    destination_ip: str
    service: str | None = None
    port: int | None = None
    attack_probability: float


class IncidentSummary(_Model):
    NULLABLE = frozenset({"severity", "technique_override"})
    incident_id: str
    source_ip: str
    technique_id: str
    technique_name: str
    tactic: str
    max_attack_probability: float
    severity: Severity | None
    low_confidence: bool
    target_count: int
    edge_count: int
    first_seen: str                       # when the incident's first batch arrived (wall clock)
    last_seen: str
    first_window_start: str | None = None # the test data's own window times
    last_window_start: str | None = None
    status: IncidentStatus = "new"
    technique_override: str | None = None
    mitigations_applied: list[str] = Field(default_factory=list)
    custom_mitigations: list[str] = Field(default_factory=list)
    dismiss_reason: str | None = None
    conclusion: str | None = None
    final_report_id: str | None = None
    summary: str | None = None            # one sentence: what happened and why it was flagged
    summary_status: Literal["ready", "generating", "draft"] | None = None   # draft: from the record, AI summary to come
    handled_by: str | None = None         # who closed or dismissed it
    handled_at: str | None = None
    edges_preview: list[EdgePreview] = Field(default_factory=list)


class IncidentList(_Model):
    replay: ReplayState
    primary_model: str
    threshold: float
    high_confidence: float | None = None       # the console's high-confidence level (Settings page)
    windows: list[WindowStats]
    incidents: list[IncidentSummary]


class MitreCandidate(_Model):
    rank: int
    technique_id: str
    name: str | None = None
    confidence: float


class TacticPrediction(_Model):
    label: str
    confidence: float


class Edge(_Model):
    event_id: str
    window_start: str
    seen_at: str | None = None
    destination_ip: str
    attack_probability: float
    traffic_features: dict


class Evidence(_Model):
    NULLABLE = frozenset({"url"})
    evidence_id: str
    source: Literal["mitre", "graph", "cti", "procedure", "cve"]
    level: Literal["technique", "tactic", "procedure", "cve", "path", "community", "history"]
    ref: str | None = None
    title: str
    text: str
    score: float
    url: str | None = None
    origin: Literal["upload", "cisa"] | None = None   # a report added on the Knowledge base page, not CTI-HAL
    rank: int | None = None               # cited chunks: place in the retrieval order (1 = best)
    similarity: float | None = None       # cosine similarity between the incident query and the chunk
    similarity_method: Literal["embedding", "lexical"] | None = None
    source_label: str | None = None       # MITRE, Procedure, CTI-HAL, CISA, Uploaded report, CVE, Knowledge graph
    cited: bool | None = None             # true: one of the top-k chunks the explanation is written from


class Sentence(_Model):
    text: str
    citations: list[str]


class Explanation(_Model):
    NULLABLE = frozenset({"model"})
    status: Literal["generating", "ready", "error"]
    stale: bool = False
    based_on_edge_count: int | None = None
    started_at: str | None = None
    message: str | None = None
    model: str | None = None
    mode: Literal["llm", "fallback"] | None = None
    latency_ms: int | None = None
    groundedness: float | None = None
    summary: str | None = None            # one sentence (the Incidents list)
    sentences: list[Sentence] = Field(default_factory=list)
    next_steps: list[str] = Field(default_factory=list)


class RetrievalSource(_Model):
    source: Literal["mitre", "graph", "procedure", "cti", "cve"]
    searched: int | None = None
    returned: int
    skipped: bool | None = None


class BehaviorCandidate(_Model):
    technique_id: str
    name: str
    rank: int


class BehaviorCheck(_Model):
    """ATT&CK techniques the traffic pattern matches, searched without the detector's technique."""
    NULLABLE = frozenset({"agrees_with_detector"})
    facts: str
    reading: list[str]
    method: str
    candidates: list[BehaviorCandidate]
    agrees_with_detector: bool | None = None


class KnowledgeGraphNode(_Model):
    NULLABLE = frozenset({"url"})
    id: str
    type: str
    name: str
    role: Literal["seed", "tactic", "user", "next", "mitigation", "data", "community", "alternative", "history", "context",
                  "report"]
    score: float
    evidence_ids: list[str]
    url: str | None = None
    origin: Literal["cti-hal", "upload", "cisa"] | None = None   # Report nodes: where the report came from
    added_at: str | None = None                                  # Report nodes added while running


class KnowledgeGraphEdge(_Model):
    source: str
    target: str
    relation: str


class KnowledgeGraphSize(_Model):
    nodes: int
    edges: int


class KnowledgeGraphTrace(_Model):
    """The ATT&CK subgraph GraphRAG retrieved for this incident (what the console draws)."""
    NULLABLE = frozenset({"community"})
    store: Literal["neo4j", "networkx"]
    method: str
    seeds: list[str]
    subgraph: KnowledgeGraphSize
    actors: int
    community: str | None = None
    nodes: list[KnowledgeGraphNode]
    edges: list[KnowledgeGraphEdge]


class RerankTrace(_Model):
    model: str
    candidates: int
    order_changed: bool
    latency_ms: int


class RetrievalTrace(_Model):
    query: str
    sources: list[RetrievalSource]
    top_k: int | None = None
    min_score: float | None = None
    fallback_to_tactic: bool | None = None
    latency_ms: int | None = None
    behavior_check: BehaviorCheck | None = None
    retriever: str | None = None
    graph: KnowledgeGraphTrace | None = None
    rerank: RerankTrace | None = None
    cited: int | None = None              # chunks cited (at most top_k)


class Mitigation(_Model):
    mitigation_id: str
    name: str


class ModelOutput(_Model):
    NULLABLE = frozenset({"attack_probability", "technique_id", "confidence", "groundedness"})
    model: str
    label: Literal["attack", "normal"]
    attack_probability: float | None = None
    technique_id: str | None = None
    confidence: float | None = None
    explanation_text: str | None = None
    groundedness: float | None = None


class ActivityEntry(_Model):
    NULLABLE = frozenset({"technique_override"})
    at: str
    actor: str | None = None
    status: IncidentStatus
    note: str | None = None
    technique_override: str | None = None
    mitigations_applied: list[str] | None = None
    custom_mitigations: list[str] | None = None
    reason: str | None = None
    conclusion: str | None = None
    correction: bool | None = None
    step: Literal["confirm", "dismiss", "contain", "close", "reopen", "correction"] | None = None
    report_id: str | None = None


class IncidentDetail(IncidentSummary):
    NULLABLE = IncidentSummary.NULLABLE
    verdict: Literal["attack", "normal"]
    mitre_candidates: list[MitreCandidate]
    tactic_prediction: TacticPrediction
    edges: list[Edge]
    evidence: list[Evidence]
    cve_status: Literal["applicable", "not_applicable"]
    explanation: Explanation
    retrieval_trace: RetrievalTrace | None = None
    mitigations: list[Mitigation]
    related_incident_ids: list[str]
    models: list[ModelOutput]
    activity: list[ActivityEntry] = Field(default_factory=list)


class ChatRequest(_Model):
    message: str = Field(min_length=1, max_length=1000)


class ChatMessage(_Model):
    NULLABLE = frozenset()
    role: Literal["user", "assistant"]
    text: str
    at: str
    sentences: list[Sentence] | None = None
    evidence: list[Evidence] | None = None
    query: str | None = None
    technique_asked: str | None = None
    mode: Literal["llm", "evidence"] | None = None
    model: str | None = None
    message: str | None = None
    retriever: str | None = None
    rerank: RerankTrace | None = None
    latency_ms: int | None = None


class ChatThread(_Model):
    incident_id: str
    llm_enabled: bool
    messages: list[ChatMessage]


class IncidentUpdate(_Model):
    """A change by the analyst. Status changes follow the workflow (app/workflow.py): dismissing needs a reason,
    containing needs a mitigation and a note, closing needs a conclusion; other jumps need correction=true and a
    reason. A rejected change answers 409 with what is missing."""
    status: IncidentStatus | None = None
    technique_override: str | None = None
    note: str | None = Field(default=None, max_length=2000)
    mitigations_applied: list[str] | None = Field(default=None, max_length=50)
    custom_mitigations: list[Annotated[str, Field(min_length=1, max_length=200)]] | None = Field(default=None, max_length=20)
    reason: str | None = Field(default=None, max_length=300)
    conclusion: str | None = Field(default=None, max_length=1000)
    correction: bool = False


class GraphNode(_Model):
    ip: str
    role: Literal["source", "target", "second_hop", "other"]
    internal: bool


class GraphEdge(_Model):
    NULLABLE = frozenset({"attack_probability", "service", "port", "connection_state"})
    source_ip: str
    destination_ip: str
    attack_probability: float | None = None
    flagged: bool
    connection_count: int
    service: str | None = None
    port: int | None = None
    connection_state: str | None = None
    outcome: Literal["no_reply", "refused", "answered", "completed", "unknown"]
    orig_bytes: float
    resp_bytes: float
    orig_packets: int
    resp_packets: int
    in_two_hop: bool


class WindowGraph(_Model):
    incident_id: str
    window_start: str
    windows: list[str]
    seen_at: dict[str, str] | None = None  # window_start -> when it arrived on the live feed
    threshold: float
    source_ip: str
    window_edge_count: int
    truncated: bool
    nodes: list[GraphNode]
    edges: list[GraphEdge]


# ---------------------------------------------------------------- GNNExplainer (API 0.4.4)
class ExplainedEdge(_Model):
    event_id: str
    window_start: str
    seen_at: str | None = None
    source_ip: str
    destination_ip: str
    attack_probability: float


class FeatureImportance(_Model):
    NULLABLE = frozenset({"value"})
    feature: str
    label: str
    importance: float
    share: float                       # importance / the largest importance in the list (0-1)
    value: float | int | str | None = None   # edge features only: the edge's own (unscaled) value


class NeighborEdge(_Model):
    source_ip: str
    destination_ip: str
    importance: float
    share: float
    is_explained_edge: bool


class Faithfulness(_Model):
    features_removed: list[str]
    probability_before: float
    probability_after: float
    logit_drop: float


class ModelExplanation(_Model):
    incident_id: str
    status: Literal["unavailable", "computing", "ready", "error"]
    message: str | None = None
    edge: ExplainedEdge | None = None
    method: str | None = None
    edge_features: list[FeatureImportance] | None = None
    node_features: list[FeatureImportance] | None = None
    neighbor_edges: list[NeighborEdge] | None = None
    faithfulness: Faithfulness | None = None
    seconds: float | None = None
    started_at: str | None = None
    computed_at: str | None = None


class ModelInfo(_Model):
    id: str
    name: str
    live: bool
    available: bool
    active: bool
    note: str | None = None


class ModelList(_Model):
    active: str
    models: list[ModelInfo]


class ModelSwitch(_Model):
    model: str


class KnowledgeSource(_Model):
    source: str
    items: int
    chunks: int
    techniques_linked: int
    links: int | None = None          # mitre only: technique-mitigation pairs, sub-techniques included


class GraphRelationCount(_Model):
    source: str                       # node type, e.g. "Group"
    relation: str                     # e.g. "USES"
    target: str
    count: int


class KnowledgeGraphInfo(_Model):
    store: str                        # "neo4j" or "networkx" (in memory)
    nodes: int
    relationships: int
    communities: int
    node_types: dict[str, int] | None = None              # nodes per type (the source map on the Knowledge base page)
    relations: list[GraphRelationCount] | None = None     # relationships per (source type, relation, target type)
    added_reports: int | None = None                       # Report nodes added on the Knowledge base page


class GraphNodeSummary(_Model):
    NULLABLE = frozenset({"url", "origin", "added_at"})
    id: str
    name: str
    type: str
    techniques: int                    # ATT&CK techniques it is linked to
    links: int                         # all its relationships
    url: str | None = None
    origin: str | None = None          # Report nodes: cti-hal, upload or cisa
    added_at: str | None = None


class GraphNodeList(_Model):
    type: str
    total: int                         # nodes of this type that match the search
    nodes: list[GraphNodeSummary]


class GraphNodeTechnique(_Model):
    technique_id: str
    name: str
    relation: str


class GraphNodeDetail(GraphNodeSummary):
    description: str
    neighbours: dict[str, int]         # linked nodes per type
    technique_list: list[GraphNodeTechnique]


class TechniqueGraph(_Model):
    """The ATT&CK neighbourhood of one technique, drawn on the Knowledge base page."""
    technique_id: str
    graph: KnowledgeGraphTrace
    reports: int                       # CTI-HAL reports that describe the technique (the graph shows up to 4)


class KnowledgeEntry(_Model):
    technique_id: str
    name: str
    tactics: list[str]
    procedure: int
    cti: int
    cve: int
    mitigations: int
    subtechniques: int
    detector_class: bool


class KnowledgeCatalog(_Model):
    retrieval: str
    graph: KnowledgeGraphInfo | None = None    # the ATT&CK knowledge graph, when GraphRAG is on
    sources: list[KnowledgeSource]
    techniques: list[KnowledgeEntry]


class KnowledgeItem(_Model):
    NULLABLE = frozenset({"url"})
    source: str
    id: str
    ref: str
    title: str
    text: str
    url: str | None = None


class KnowledgeMitigation(_Model):
    mitigation_id: str
    name: str


class SubTechnique(_Model):
    technique_id: str
    name: str


class KnowledgeTechnique(_Model):
    NULLABLE = frozenset({"url"})
    technique_id: str
    name: str
    tactics: list[str]
    platforms: list[str]
    description: str
    url: str | None = None
    mitigations: list[KnowledgeMitigation]
    subtechniques: list[SubTechnique]
    counts: dict[str, int]
    items: dict[str, list[KnowledgeItem]]


# ------------------------------------------------------------------ live feed
class LiveScenario(_Model):
    kind: str                        # "any" or an ATT&CK tactic name from the test labels
    remaining: int                   # attack episodes of this kind still ahead in the replay


class LiveStatus(_Model):
    NULLABLE = frozenset({"error"})
    running: bool
    finished: bool
    speed: int                       # batches per second (x1, x2, x4, x8); one batch = 5 minutes of test traffic
    speeds: list[int]
    interval_s: float                # seconds between batches at this speed
    error: str | None = None
    batches: int | None = None       # batches processed so far
    cycle: int | None = None         # pass over the test data
    scenarios: list[LiveScenario]


class LiveUpdate(_Model):
    running: bool | None = None
    speed: int | None = None


class NextAttackRequest(_Model):
    kind: str = "any"


class NextAttack(_Model):
    kind: str
    attack_window_start: str
    start_window_start: str
    skipped_windows: int
    slowed_to: int | None = None     # the feed was faster and now plays at this speed


# ------------------------------------------------------------------ added reports (Knowledge base page)
class AddedDocument(_Model):
    NULLABLE = frozenset({"url", "published"})
    doc_id: str
    title: str
    url: str | None = None
    origin: Literal["upload", "cisa"]
    added_at: str
    added_by: str
    published: str | None = None
    techniques: list[str]              # every ATT&CK technique the report mentions
    model_techniques: list[str]        # the ones the live model can predict (parents)
    chunk_count: int


class KnowledgeSync(_Model):
    NULLABLE = frozenset({"last_sync", "last_error"})
    enabled: bool                      # automatic sync on a schedule
    feeds: list[str]
    every_hours: float
    last_sync: str | None = None
    last_error: str | None = None
    last_added: list[str] = Field(default_factory=list)
    running: bool = False


class DocumentList(_Model):
    documents: list[AddedDocument]
    sync: KnowledgeSync


class DocumentUpload(_Model):
    """Either `text` (pasted) or a file as `content_base64` with its `filename` (.pdf, .html, .md, .txt)."""
    title: str | None = Field(default=None, max_length=200)
    url: str | None = Field(default=None, max_length=500)
    text: str | None = None
    filename: str | None = Field(default=None, max_length=200)
    content_base64: str | None = None


class SyncResult(_Model):
    added: list[AddedDocument]
    skipped: int                       # advisories that mention none of the live model's techniques
    errors: list[str]
    sync: KnowledgeSync
