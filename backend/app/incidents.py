"""Live-feed state and incident grouping.

Grouping rule (API contract): an attack edge joins an open incident with the same source_ip and
the same top technique if that incident's last window is less than INCIDENT_GAP_MINUTES earlier;
otherwise it starts a new incident.

The feed plays the held-out test traffic as if it were arriving now: every processed window is one batch, numbered
in arrival order and stamped with the wall-clock time it arrived (seen_at). The console shows those times; the
data's own window_start stays the internal key. When the data runs out the feed starts a new cycle from the first
window: incidents of earlier cycles are kept, and new ones get new IDs.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone

import numpy as np
import pandas as pd

from app.detectors import Detector, Prediction
from app.native import NATIVE
from app.store import apply_state
from app.knowledge import KnowledgeBase
from app.replay_data import ReplayData
from app.timeutil import iso


def arrival_now() -> str:
    """Wall-clock arrival time of a batch, ISO 8601 with milliseconds (several batches can arrive per second)."""
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


class ReplayError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass
class EdgeRecord:
    row: int
    event_id: str
    window_start: pd.Timestamp
    source_ip: str
    destination_ip: str
    attack_probability: float
    service: str | None
    port: int | None
    technique_probs: dict[str, float]
    tactic_probs: dict[str, float]
    severity: str | None
    batch: int = 0                 # arrival order of the window this edge came in
    seen_at: str | None = None     # when that window arrived (wall clock)


@dataclass
class Incident:
    incident_id: str
    source_ip: str
    technique_id: str
    edges: list[EdgeRecord] = field(default_factory=list)
    cycle: int = 1                 # pass over the test data that created it
    status: str = "new"
    technique_override: str | None = None
    mitigations_applied: list[str] = field(default_factory=list)
    custom_mitigations: list[str] = field(default_factory=list)   # the analyst's own actions ("Block 1.2.3.4")
    dismiss_reason: str | None = None
    conclusion: str | None = None                                 # written when the incident is closed
    final_report_id: str | None = None
    activity: list[dict] = field(default_factory=list)
    # explanation state (managed by app.explain)
    explanation: dict | None = None
    evidence: list[dict] = field(default_factory=list)
    retrieval_trace: dict | None = None
    cve_status: str = "not_applicable"
    # follow-up questions and answers (managed by app.chat)
    chat: list[dict] = field(default_factory=list)

    @property
    def last_window(self) -> pd.Timestamp:
        return max(e.window_start for e in self.edges)

    @property
    def first_window(self) -> pd.Timestamp:
        return min(e.window_start for e in self.edges)

    @property
    def first_seen(self) -> str | None:
        """Arrival time of the incident's first batch (wall clock)."""
        first = min(self.edges, key=lambda e: e.batch)
        return first.seen_at or iso(first.window_start)

    @property
    def last_seen(self) -> str | None:
        last = max(self.edges, key=lambda e: e.batch)
        return last.seen_at or iso(last.window_start)

    @property
    def edge_count(self) -> int:
        return len(self.edges)

    @property
    def effective_technique(self) -> str:
        return self.technique_override or self.technique_id

    def mean_probs(self, attribute: str) -> dict[str, float]:
        totals: dict[str, float] = {}
        for edge in self.edges:
            for label, value in getattr(edge, attribute).items():
                totals[label] = totals.get(label, 0.0) + value
        return {label: value / len(self.edges) for label, value in totals.items()}

    def tactic(self, kb: KnowledgeBase) -> tuple[str, float]:
        """The tactic shown with the technique. The model's tactic head and technique head predict separately, so
        their top labels can disagree (e.g. T1595 with Credential Access); the tactic must be one the technique
        belongs to in ATT&CK. Among the technique's tactics, the one the model rates highest; the model's own top
        tactic only when ATT&CK does not know the technique."""
        probs = self.mean_probs("tactic_probs")
        allowed = kb.tactics_of(self.effective_technique)
        if allowed:
            lowered = {k.lower(): v for k, v in probs.items()}
            best = max(allowed, key=lambda t: lowered.get(t.lower(), 0.0))
            return best, lowered.get(best.lower(), 0.0)
        if probs:
            label = max(probs, key=probs.get)
            return label, probs[label]
        return "Unknown", 0.0

    def severity(self) -> str | None:
        ranked = [e.severity for e in self.edges if e.severity in SEVERITY_RANK]
        return max(ranked, key=SEVERITY_RANK.get) if ranked else None


def label_probs(classes, probs, i: int) -> dict[str, float]:
    """One row's label distribution; zero entries are dropped, so a row without labels gives {} (= no prediction)."""
    if probs is None or not len(classes):
        return {}
    return {label: float(p) for label, p in zip(classes, probs[i]) if p > 0}


HIGH_CONFIDENCE = 0.80   # attack probability for "high-confidence" (the console's urgent level)
MAX_BATCHES = 5000       # batch history kept for the Overview (about 20 minutes at x4)


@dataclass
class WindowResult:
    window_start: pd.Timestamp
    events: int
    attack_edges: int
    new_incident_ids: list[str]
    updated_incident_ids: list[str]
    probabilities: np.ndarray | None = None      # per edge, in data.rows(window) order (for the graph view)
    high_confidence_edges: int = 0                # flagged edges with probability >= HIGH_CONFIDENCE


class ReplayState:
    def __init__(self, data: ReplayData, detector: Detector, gap_minutes: int, saved: dict | None = None):
        self.saved = saved or {}      # analyst edits and explanations kept in the incident store
        self.data = data
        self.detector = detector
        self.gap = pd.Timedelta(minutes=gap_minutes)
        self.results: dict[pd.Timestamp, WindowResult] = {}
        self.order: list[pd.Timestamp] = []        # windows processed in the current cycle, in order
        self.batches: list[dict] = []              # every batch so far: {"batch", "window", "seen_at", "cycle"}
        self.done: set[pd.Timestamp] = set()       # windows processed in the current cycle
        self.cycle = 1
        self.batch_count = 0
        self.total_events = 0                      # edges scored so far (all batches, all cycles)
        self.total_attack_edges = 0
        self.incidents: dict[str, Incident] = {}
        self.open_by_key: dict[tuple[str, str], str] = {}
        self.counter = 0

    @property
    def last_window(self) -> pd.Timestamp | None:
        return self.order[-1] if self.order else None

    def new_cycle(self) -> None:
        """Start over at the first window; incidents so far are kept (later ones get new IDs)."""
        self.cycle += 1
        self.order = []
        self.done = set()
        self.open_by_key = {}

    def next_after(self, window: pd.Timestamp | None) -> pd.Timestamp | None:
        if window is None:
            return self.data.windows[0] if self.data.windows else None
        position = self.data.window_position[window] + 1
        return self.data.windows[position] if position < len(self.data.windows) else None

    def response(self, window: pd.Timestamp, already: bool) -> dict:
        result = self.results[window]
        following = self.next_after(window)
        return {
            "window_start": iso(window), "next_window_start": iso(following), "already_processed": already,
            "window_index": self.data.window_position[window] + 1, "window_count": len(self.data),
            "events": result.events, "attack_edges": result.attack_edges,
            "new_incident_ids": result.new_incident_ids, "updated_incident_ids": result.updated_incident_ids,
        }

    def process(self, window: pd.Timestamp) -> WindowResult:
        self.batch_count += 1
        batch, seen_at = self.batch_count, arrival_now()
        rows = self.data.rows(window)
        with NATIVE:                               # see app/native.py (Windows crash with concurrent native code)
            prediction: Prediction = self.detector.predict(rows)
        threshold = self.detector.threshold
        new_ids, updated_ids = [], []

        for i, (row_index, row) in enumerate(rows.iterrows()):
            probability = float(prediction.attack_probability[i])
            if probability < threshold:
                continue
            technique_probs = label_probs(prediction.technique_classes, prediction.technique_probs, i)
            tactic_probs = label_probs(prediction.tactic_classes, prediction.tactic_probs, i)
            top = max(technique_probs, key=technique_probs.get) if technique_probs else "unknown"
            edge = EdgeRecord(
                row=int(row_index), event_id=row["event_id"], window_start=window,
                source_ip=str(row["src_ip_zeek"]), destination_ip=str(row["dest_ip_zeek"]),
                attack_probability=probability, service=self.data.service(row), port=self.data.port(row),
                technique_probs=technique_probs, tactic_probs=tactic_probs,
                severity=prediction.severity[i] if prediction.severity else None,
                batch=batch, seen_at=seen_at,
            )
            key = (edge.source_ip, top)
            incident = self.incidents.get(self.open_by_key.get(key, ""))
            if incident is not None and timedelta_ok(window - incident.last_window, self.gap):
                incident.edges.append(edge)
                if incident.incident_id not in new_ids and incident.incident_id not in updated_ids:
                    updated_ids.append(incident.incident_id)
            else:
                self.counter += 1
                incident = Incident(f"INC-{self.counter:04d}", edge.source_ip, top, [edge], cycle=self.cycle)
                apply_state(incident, self.saved.get(incident.incident_id))
                self.incidents[incident.incident_id] = incident
                self.open_by_key[key] = incident.incident_id
                new_ids.append(incident.incident_id)

        probs = np.asarray(prediction.attack_probability, dtype=float)
        attack_edges = int((probs >= threshold).sum())
        high = int((probs >= max(threshold, HIGH_CONFIDENCE)).sum())   # a subset of the flagged edges
        result = WindowResult(window, len(rows), attack_edges, new_ids, updated_ids, probs, high)
        self.total_events += len(rows)
        self.total_attack_edges += attack_edges
        self.results[window] = result
        self.order.append(window)
        self.done.add(window)
        self.batches.append({"batch": batch, "window": window, "seen_at": seen_at, "cycle": self.cycle})
        del self.batches[:-MAX_BATCHES]
        return result


def timedelta_ok(delta: pd.Timedelta, gap: pd.Timedelta) -> bool:
    return pd.Timedelta(0) <= delta < gap


class ReplayController:
    """Thread-safe front for POST /detect: idempotent windows, atomic reset."""

    def __init__(self, data: ReplayData, detector: Detector, gap_minutes: int, store=None):
        self.data, self.detector, self.gap_minutes = data, detector, gap_minutes
        self.store = store
        self.state = ReplayState(data, detector, gap_minutes, self._saved())
        self.lock = threading.Lock()

    def _saved(self) -> dict:
        return self.store.load_all(self.detector.name) if self.store is not None else {}

    def new_cycle(self) -> None:
        with self.lock:
            self.state.new_cycle()

    def detect(self, window_start=None, reset: bool = False) -> dict:
        with self.lock:
            if not len(self.data):
                raise ReplayError(400, "The replay data has no windows")
            if window_start is not None:
                window = self.data.resolve(window_start)
                if window is None:
                    raise ReplayError(400, f"{window_start} is not a window in the test split")
            else:
                window = None

            if reset:
                fresh = ReplayState(self.data, self.detector, self.gap_minutes, self._saved())
                target = window or self.data.windows[0]
                fresh.process(target)          # raises before the swap if processing fails
                self.state = fresh
                return fresh.response(target, already=False)

            state = self.state
            if window is None:
                if state.last_window is not None and state.next_after(state.last_window) is None:
                    raise ReplayError(409, "The replay has already processed the last window; send reset to start over")
                window = state.next_after(state.last_window)
            if window in state.done:
                return state.response(window, already=True)
            state.process(window)
            return state.response(window, already=False)
