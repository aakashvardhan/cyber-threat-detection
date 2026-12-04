"""Settings read from environment variables (see backend/.env.example).

Every artifact is optional: the backend picks the best source that exists and
reports which one it used, so it runs before the final models are delivered.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

CISA_FEED = "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml"   # CISA joint advisories (RSS)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_DATA = REPO_ROOT / "demo" / "2026-10-06_meeting" / "app" / "data"
BUNDLED_DATA = Path(__file__).resolve().parent / "data"


def _required_api_key() -> str:
    """No built-in default: a container started without API_KEY must not accept a well-known key (#60 review)."""
    key = _env("API_KEY")
    if not key:
        raise ValueError("API_KEY is not set. Put a long random value in backend/.env (local) or the compose .env.")
    if len(key) < 8:
        raise ValueError("API_KEY is too short; use at least 8 characters")
    return key


INCIDENT_STORES = ("memory", "dynamodb")


def _incident_store(value: str) -> str:
    """A typo must not silently turn persistence off (#61 review)."""
    store = value.strip().lower()
    if store not in INCIDENT_STORES:
        raise ValueError(f"INCIDENT_STORE must be one of {', '.join(INCIDENT_STORES)}, not {value!r}")
    return store


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def _flag(name: str, default: bool) -> bool:
    value = _env(name)
    return default if value is None else value.strip().lower() in {"1", "true", "yes", "on"}


def _first_existing(*paths: Path | None) -> Path | None:
    for path in paths:
        if path is not None and path.exists():
            return path
    return None


@dataclass
class Settings:
    api_key: str = "dev-key"
    data_dir: Path = REPO_ROOT / "backend" / "data"

    # replay traffic: Sai's processed test edges, else the Oct 6 demo test split
    replay_file: Path | None = None
    # primary model: "auto" | "graphsage" | "hgt" | "precomputed" | "heuristic"
    primary_model: str = "auto"
    primary_model_name: str | None = None
    threshold: float | None = None
    model_checkpoint: Path | None = None
    hgt_checkpoint: Path | None = None
    preprocessing_file: Path | None = None
    primary_predictions: Path | None = None   # e.g. the decision model (model_5) exported per edge
    model_outputs: Path | None = None         # Models 1-5 per edge, for the Research tab
    metrics_file: Path | None = None
    knowledge_dir: Path | None = None
    # retrieval: "auto" uses vector search when chromadb + sentence-transformers + the model are available
    rag_mode: str = "auto"                    # "auto" | "vector" | "token"
    embed_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    rerank: bool = False                      # cross-encoder reranking of the text evidence (RERANK)
    rerank_model: str = "cross-encoder/ms-marco-MiniLM-L-6-v2"
    rerank_candidates: int = 30
    chroma_dir: Path | None = None
    chroma_host: str | None = None            # Chroma server (docker compose); unset = files in CHROMA_DIR
    chroma_port: int = 8000
    attack_stix: Path | None = None           # enterprise-attack.json: technique documents + procedure examples
    # GraphRAG: "graph" retrieves over the ATT&CK knowledge graph, "vector" is the earlier text retriever (baseline)
    retriever: str = "graph"
    neo4j_uri: str | None = None              # e.g. bolt://localhost:7687; unset = in-memory graph (NetworkX)
    neo4j_user: str = "neo4j"
    neo4j_password: str | None = None
    neo4j_database: str | None = None
    neo4j_autoload: bool = True               # load the ATT&CK graph into Neo4j when it is empty or out of date
    # incident state that survives a restart (SJSU-131): memory | dynamodb
    incident_store: str = "memory"
    dynamodb_table: str = "threat-console-incidents"
    dynamodb_endpoint: str | None = None      # DynamoDB Local (docker compose); unset = the AWS service
    aws_region: str = "us-west-2"
    dynamodb_create_table: bool = True        # create the table when it is missing (set false on AWS if IAM forbids it)
    dynamodb_wait_s: float = 30.0
    chroma_wait_s: float = 0.0                # docker compose sets CHROMA_WAIT_S: wait for the Chroma server to start             # keep retrying the first connection this long (DynamoDB Local starting)
    behavior_check: bool = True
    gnn_explainer: bool = True               # GNNExplainer for the GraphSAGE detector (incident page)
    gnn_explainer_epochs: int = 100

    # explanations
    llm_provider: str = "none"                # "groq" | "local" | "none"
    llm_base_url: str | None = None
    llm_model: str | None = None
    llm_api_key: str | None = None
    llm_timeout_s: float = 60.0
    llm_max_tokens: int = 2000
    redact_ips: bool = False

    # behaviour
    incident_gap_minutes: int = 30
    related_window_minutes: int = 60
    report_wait_s: float = 25.0             # how long a report waits for an explanation still being generated
    # Login: CONSOLE_USERS="name:password,name2:password2". from_env() requires it unless LOGIN=off;
    # Settings built directly (tests) with no users have no login page.
    console_users: dict = field(default_factory=dict)
    session_secret: str | None = None       # signs the session cookie; defaults to one derived from API_KEY
    session_hours: float = 12.0
    live_speed: int = 4                    # live feed speed in batches per second (1, 2, 4 or 8)
    live_autostart: bool = False           # start the live feed when the backend starts (normally off: it starts
                                           # when an analyst signs in)
    live_loop: bool = True                 # start over from the first batch when the test data runs out
    summary_per_minute: int = 6            # background incident summaries (LLM calls) per minute at most
    live_idle_pause_s: float = 0.0         # pause the feed when no analyst console has looked for this long (0 = never)
    kb_sync_feeds: list = field(default_factory=list)   # RSS feeds of threat advisories for the knowledge base
    kb_sync_hours: float = 0.0             # how often to read them; 0 = only with "Sync now"
    retrieval_top_k: int = 5
    retrieval_min_score: float = 0.05
    cors_origins: list[str] = field(default_factory=lambda: ["http://localhost:5173", "http://localhost:3000"])

    @classmethod
    def from_env(cls) -> "Settings":
        data_dir = Path(_env("DATA_DIR", str(REPO_ROOT / "backend" / "data")))

        def path(name: str, *defaults: Path) -> Path | None:
            explicit = _env(name)
            return Path(explicit) if explicit else _first_existing(*defaults)

        groq_key = _env("GROQ_API_KEY")
        provider = _env("LLM_PROVIDER", "groq" if groq_key else "none").lower()
        if provider == "groq":
            base_url = _env("LLM_BASE_URL", "https://api.groq.com/openai/v1")
            model = _env("LLM_MODEL", _env("GROQ_MODEL", "openai/gpt-oss-20b"))
            api_key = _env("LLM_API_KEY", groq_key)
        else:
            base_url = _env("LLM_BASE_URL", "http://localhost:11434/v1")
            model = _env("LLM_MODEL")
            api_key = _env("LLM_API_KEY")

        threshold = _env("THRESHOLD")
        settings = cls(
            api_key=_required_api_key(),
            data_dir=data_dir,
            replay_file=path("REPLAY_FILE", data_dir / "test_edges.parquet",
                             DEMO_DATA / "test_edges_5min_enriched.parquet"),
            primary_model=_env("PRIMARY_MODEL", "auto").lower(),
            primary_model_name=_env("PRIMARY_MODEL_NAME"),
            threshold=float(threshold) if threshold else None,
            model_checkpoint=path("MODEL_CHECKPOINT", data_dir / "graphsage_best_model.pt",
                                  data_dir / "graphsage_exp1_best_model.pt"),
            hgt_checkpoint=path("HGT_CHECKPOINT", data_dir / "transformer_best_model.pt"),
            preprocessing_file=path("PREPROCESSING_FILE", data_dir / "preprocessing_objects.joblib"),
            primary_predictions=path("PRIMARY_PREDICTIONS", data_dir / "primary_predictions.parquet"),
            model_outputs=path("MODEL_OUTPUTS", data_dir / "model_outputs.jsonl"),
            metrics_file=path("METRICS_FILE", data_dir / "metrics.json", BUNDLED_DATA / "metrics.default.json"),
            knowledge_dir=path("KNOWLEDGE_DIR", data_dir / "knowledge", DEMO_DATA / "rag" / "processed"),
            rag_mode=_env("RAG_MODE", "auto").lower(),
            embed_model=_env("EMBED_MODEL", "sentence-transformers/all-MiniLM-L6-v2"),
            rerank=_flag("RERANK", False),
            rerank_model=_env("RERANK_MODEL", "cross-encoder/ms-marco-MiniLM-L-6-v2"),
            rerank_candidates=int(_env("RERANK_CANDIDATES", "30")),
            chroma_dir=Path(_env("CHROMA_DIR", str(data_dir / "chroma_db"))),
            chroma_host=_env("CHROMA_HOST"),
            chroma_port=int(_env("CHROMA_PORT", "8000")),
            attack_stix=path("ATTACK_STIX", data_dir / "knowledge" / "enterprise-attack.json",
                             DEMO_DATA / "rag" / "enterprise-attack.json"),
            retriever=_env("RETRIEVER", "graph").lower(),
            neo4j_uri=_env("NEO4J_URI"),
            neo4j_user=_env("NEO4J_USER", "neo4j"),
            neo4j_password=_env("NEO4J_PASSWORD"),
            neo4j_database=_env("NEO4J_DATABASE"),
            neo4j_autoload=_flag("NEO4J_AUTOLOAD", True),
            incident_store=_incident_store(_env("INCIDENT_STORE", "memory")),
            dynamodb_table=_env("DYNAMODB_TABLE", "threat-console-incidents"),
            dynamodb_endpoint=_env("DYNAMODB_ENDPOINT"),
            aws_region=_env("AWS_REGION", _env("AWS_DEFAULT_REGION", "us-west-2")),
            dynamodb_create_table=_flag("DYNAMODB_CREATE_TABLE", True),
            dynamodb_wait_s=float(_env("DYNAMODB_WAIT_S", "30")),
            chroma_wait_s=float(_env("CHROMA_WAIT_S", "60")),
            behavior_check=_flag("BEHAVIOR_CHECK", True),
            gnn_explainer=_flag("GNN_EXPLAINER", True),
            gnn_explainer_epochs=int(_env("GNN_EXPLAINER_EPOCHS", "100")),
            llm_provider=provider,
            llm_base_url=base_url,
            llm_model=model,
            llm_api_key=api_key,
            llm_timeout_s=float(_env("LLM_TIMEOUT_S", "60")),
            llm_max_tokens=int(_env("LLM_MAX_TOKENS", "2000")),
            redact_ips=_flag("REDACT_IPS", False),
            incident_gap_minutes=int(_env("INCIDENT_GAP_MINUTES", "30")),
            retrieval_top_k=int(_env("RETRIEVAL_TOP_K", "5")),
            retrieval_min_score=float(_env("RETRIEVAL_MIN_SCORE", "0.05")),
            cors_origins=[o.strip() for o in _env("CORS_ORIGINS", "http://localhost:5173,http://localhost:3000").split(",") if o.strip()],
            report_wait_s=float(_env("REPORT_WAIT_S", "25")),
            console_users=parse_users(_env("CONSOLE_USERS", "")),
            session_secret=_env("SESSION_SECRET", "") or None,
            session_hours=float(_env("SESSION_HOURS", "12")),
            live_speed=_live_speed(_env("LIVE_SPEED", "4")),
            live_autostart=_env("LIVE_AUTOSTART", "false").strip().lower() in ("1", "true", "yes", "on"),
            live_loop=_env("LIVE_LOOP", "true").strip().lower() in ("1", "true", "yes", "on"),
            summary_per_minute=int(_env("SUMMARY_PER_MINUTE", "6")),
            live_idle_pause_s=float(_env("LIVE_IDLE_PAUSE_S", "90")),
            kb_sync_feeds=[f.strip() for f in _env("KB_SYNC_FEEDS", CISA_FEED).split(",") if f.strip()],
            kb_sync_hours=float(_env("KB_SYNC_HOURS", "6")),
        )
        # The login page is on by default: the console must name its users, unless LOGIN=off (local development, e2e)
        login = _env("LOGIN", "on").strip().lower()
        if login not in ("on", "off"):
            raise ValueError(f"LOGIN must be on or off, got {login!r}")
        if login == "off":
            settings.console_users = {}
        elif not settings.console_users:
            raise ValueError("The login page is on: set CONSOLE_USERS=name:password,name2:password2 "
                             "(passwords of 8+ characters) in backend/.env or the compose .env, or LOGIN=off to run without it.")
        return settings


def _live_speed(text: str) -> int:
    """Batches per second (1, 2, 4, 8). Older .env files hold a multiple of real time (60, 300, 1200): those, and
    anything else unknown, mean the default x4."""
    try:
        value = int(float(text))
    except ValueError:
        return 4
    return value if value in (1, 2, 4, 8) else 4


def parse_users(text: str) -> dict[str, str]:
    """CONSOLE_USERS="alice:scrypt:<salt>:<hash>,bob:..." -> {"alice": "scrypt:...", ...} (hashes from
    scripts/make_users.py), or plain "alice:pw1" for local development. A password may contain ':'; names may not
    be empty, and a password must have at least 8 characters (the same rule as API_KEY)."""
    users: dict[str, str] = {}
    for item in (text or "").split(","):
        item = item.strip()
        if not item:
            continue
        name, sep, password = item.partition(":")
        name = name.strip()
        if not sep or not name or len(password) < 8:
            raise ValueError("CONSOLE_USERS must look like name:password,name2:password2 "
                             "(passwords of at least 8 characters)")
        users[name] = password
    return users
