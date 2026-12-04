"""Background incident summaries for the Incidents list.

Every explanation starts with a one-sentence summary (app.explain). For a new high-confidence incident the console
should not wait until an analyst opens it, so the live feed hands new incident IDs to this queue, and one thread
starts their explanations in the background, at most SUMMARY_PER_MINUTE per minute so the LLM provider's rate limit
(Groq) is not hit; after a 429 the queue waits as long as the provider asks. Other incidents get their summary when an analyst opens them. Results are cached on the
incident and in the incident store, like any explanation.
"""
from __future__ import annotations

import logging
import threading
from collections import deque

log = logging.getLogger(__name__)

MAX_QUEUE = 200          # beyond this the oldest waiting incidents are dropped (they get a summary when opened)


class SummaryQueue:
    def __init__(self, start_fn, per_minute: int = 6, level_fn=lambda: 0.8, wait_fn=lambda: 0.0):
        self.start_fn = start_fn            # incident ID -> start its explanation (returns False if it is gone)
        self.per_minute = max(1, per_minute)
        self.level_fn = level_fn            # the high-confidence level (console default)
        self.wait_fn = wait_fn              # seconds the LLM provider asked us to wait (429), else 0
        self.queue: deque[str] = deque(maxlen=MAX_QUEUE)
        self.wake = threading.Event()
        self.closed = threading.Event()
        self.thread: threading.Thread | None = None
        self.started = 0

    def offer(self, incident_ids, probability_of) -> None:
        """Queue the new incidents whose attack probability reaches the high-confidence level."""
        level = self.level_fn()
        added = False
        for incident_id in incident_ids:
            try:
                if probability_of(incident_id) >= level:
                    self.queue.append(incident_id)
                    added = True
            except KeyError:
                continue
        if added:
            self._ensure_thread()
            self.wake.set()

    def close(self) -> None:
        self.closed.set()
        self.wake.set()

    def _ensure_thread(self) -> None:
        if self.thread is None or not self.thread.is_alive():
            self.thread = threading.Thread(target=self._run, name="summaries", daemon=True)
            self.thread.start()

    def _run(self) -> None:
        gap = 60.0 / self.per_minute
        while not self.closed.is_set():
            if not self.queue:
                self.wake.wait(5.0)
                self.wake.clear()
                continue
            pause = self.wait_fn()
            if pause > 0:                   # rate-limited: wait, keep the queue
                self.closed.wait(pause)
                continue
            incident_id = self.queue.popleft()
            try:
                if self.start_fn(incident_id):
                    self.started += 1
                    self.closed.wait(gap)
            except Exception:  # noqa: BLE001 - one failed summary must not stop the queue
                log.exception("Background summary failed for %s", incident_id)
