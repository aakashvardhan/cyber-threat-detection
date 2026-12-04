"""Console settings an analyst can change on the Settings page (GET/PUT /settings).

high_confidence: the attack probability at or above which an unrated incident counts as high-confidence (the
Overview's red count, the red part of the traffic bars, the highlighted rows). It does not change detection: the
live model's own decision threshold (from its checkpoint, 0.50) still decides which edges are attacks, so the
incidents and the Evaluation numbers stay the same.

The settings are kept in the incident store under a reserved partition key, so they survive a restart and are the
same for everyone who uses the console.
"""
from __future__ import annotations

import logging
import threading

from app.incidents import HIGH_CONFIDENCE
from app.timeutil import now_iso

log = logging.getLogger(__name__)

STORE_KEY = ("__console__", "settings")      # (partition key, sort key) in the incident store
HIGH_CONFIDENCE_RANGE = (0.50, 0.98)


class ConsoleSettings:
    def __init__(self, store=None):
        self.store = store
        self.lock = threading.Lock()
        self.high_confidence = HIGH_CONFIDENCE
        self.updated_at: str | None = None
        self.updated_by: str | None = None
        self._load()

    def _load(self) -> None:
        if self.store is None:
            return
        try:
            saved = self.store.load_all(STORE_KEY[0]).get(STORE_KEY[1], {}).get("settings") or {}
        except Exception as exc:  # noqa: BLE001 - defaults are fine
            log.warning("Could not load console settings (%s: %s); using defaults", type(exc).__name__, exc)
            return
        value = saved.get("high_confidence")
        lo, hi = HIGH_CONFIDENCE_RANGE
        if isinstance(value, (int, float)) and lo <= value <= hi:
            self.high_confidence = round(float(value), 2)
        self.updated_at, self.updated_by = saved.get("updated_at"), saved.get("updated_by")

    def view(self) -> dict:
        return {"high_confidence": self.high_confidence, "high_confidence_range": list(HIGH_CONFIDENCE_RANGE),
                "default_high_confidence": HIGH_CONFIDENCE, "updated_at": self.updated_at,
                "updated_by": self.updated_by}

    def update(self, high_confidence: float | None, actor: str) -> dict:
        with self.lock:
            if high_confidence is not None:
                self.high_confidence = round(float(high_confidence), 2)
            self.updated_at, self.updated_by = now_iso(), actor
            if self.store is not None:
                self.store.save(*STORE_KEY, {"settings": {"high_confidence": self.high_confidence,
                                                          "updated_at": self.updated_at,
                                                          "updated_by": self.updated_by}})
            return self.view()
