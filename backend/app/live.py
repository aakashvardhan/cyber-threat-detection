"""Live feed: the backend plays the held-out test traffic as a live stream, one batch after another.

We have no real network to watch, so the console simulates one with the UWF-ZeekData24 test split (never seen in
training). A background thread sends the next batch (one 5-minute window of that traffic) to the live model at a
chosen speed: x1 = one batch per second, x2, x4 (the default) or x8. Every batch is stamped with the time it arrives
(app.incidents), so the console shows current times; when the data runs out the feed starts over from the first
batch. The console starts the feed when an analyst signs in (LIVE_AUTOSTART=true: with the backend); every console
only watches it.

"Next attack" helps a demo: it skips ahead to just before the next labelled attack episode of a kind (scanning,
brute force, ...) and keeps playing from there. The labels only choose where to play; the live model still has to
detect the attack on its own.
"""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable

import numpy as np
import pandas as pd

from app.incidents import ReplayController, ReplayError
from app.replay_data import ReplayData
from app.timeutil import iso

log = logging.getLogger(__name__)

WINDOW_SECONDS = 300            # one batch = one 5-minute window of the test traffic
SPEEDS = (1, 2, 4, 8)           # batches per second offered in the console (x1 ... x8)
DEFAULT_SPEED = 4
LEAD_WINDOWS = 3                # "next attack" starts this many batches before the attack
ANY = "any"


def _labels(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, np.ndarray)):
        return [str(v) for v in value if v is not None and str(v)]
    return []


def attack_episodes(data: ReplayData) -> dict[str, list[int]]:
    """Window positions where a labelled attack episode starts, per tactic and for any attack.

    An episode of tactic k starts at window i when some edge of window i is labelled k and none of window i-1 is, or
    when window i-1 is not the 5 minutes just before (the test split samples days, so attacks rarely stop at a gap).
    Needs the test split's label columns (binary_target, tactic_targets); without them there are no scenarios."""
    frame = data.frame
    if "binary_target" not in frame.columns or not len(data):
        return {}
    attack = frame[frame["binary_target"].fillna(0).astype(float) >= 0.5]
    per_window: dict[int, set[str]] = {}
    for w, labels in zip(attack["window_start"], attack["tactic_targets"] if "tactic_targets" in attack.columns
                         else [None] * len(attack)):
        kinds = per_window.setdefault(data.window_position[w], set())
        kinds.add(ANY)
        kinds.update(_labels(labels))
    episodes: dict[str, list[int]] = {}
    times = [pd.Timestamp(w) for w in data.windows]
    for i in sorted(per_window):
        gap = i == 0 or (times[i] - times[i - 1]).total_seconds() > WINDOW_SECONDS
        for kind in per_window[i]:
            if gap or kind not in per_window.get(i - 1, set()):
                episodes.setdefault(kind, []).append(i)
    return episodes


class LiveFeed:
    def __init__(self, data: ReplayData, controller_of: Callable[[], ReplayController], speed: int = DEFAULT_SPEED,
                 loop: bool = True):
        self.data = data
        self._controller_of = controller_of          # the live model can be switched, which replaces the controller
        self.speed = speed if speed in SPEEDS else DEFAULT_SPEED
        self.loop = loop                             # start over from the first batch when the data runs out
        self.on_batch: Callable[[dict], None] | None = None   # e.g. queue summaries for the new incidents
        self.idle_pause_s = 0.0                      # > 0: pause when no analyst console has looked for this long
        self.watched_at = time.monotonic()
        self.running = False
        self.finished = False
        self.error: str | None = None
        self.episodes = attack_episodes(data)
        self._wake = threading.Event()
        self._closed = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    # ----- controls -----
    @property
    def interval_s(self) -> float:
        return 1.0 / self.speed

    def update(self, running: bool | None = None, speed: int | None = None) -> dict:
        with self._lock:
            if speed is not None:
                if speed not in SPEEDS:
                    raise ValueError(f"speed must be one of {list(SPEEDS)}")
                self.speed = speed
            if running is True:
                self.error = None
                self.finished = self._at_end() and not self.loop
                self.running = not self.finished
                self._ensure_thread()
            elif running is False:
                self.running = False
        self._wake.set()
        return self.status()

    def watched(self) -> None:
        """An analyst console asked for data (GET /incidents or /live): someone is watching the feed."""
        self.watched_at = time.monotonic()

    def pause(self) -> None:
        self.update(running=False)

    def reset(self) -> None:
        """After a reset or a model switch: stopped, and not finished any more."""
        with self._lock:
            self.running = False
            self.finished = False
            self.error = None
        self._wake.set()

    def close(self) -> None:
        self._closed.set()
        self._wake.set()

    def status(self) -> dict:
        position = self._position()
        state = self._controller_of().state
        return {
            "running": self.running, "finished": self.finished, "speed": self.speed, "speeds": list(SPEEDS),
            "interval_s": round(self.interval_s, 3), "error": self.error,
            "batches": state.batch_count, "cycle": state.cycle,
            "scenarios": [{"kind": kind, "remaining": sum(1 for p in starts if p > position)}
                          for kind, starts in sorted(self.episodes.items(), key=lambda kv: (kv[0] != ANY, -len(kv[1]), kv[0]))],
        }

    def next_attack(self, kind: str = ANY) -> dict:
        """Skip ahead to LEAD_WINDOWS before the next episode of `kind` and play from there."""
        starts = self.episodes.get(kind)
        if not starts:
            raise ValueError(f"No labelled {kind!r} attacks in the replay data")
        with self._lock:
            position = self._position()
            upcoming = [p for p in starts if p > position]
            if not upcoming:
                if not self.loop:
                    raise LookupError(f"No {kind!r} attack after the current window; reset to play from the start")
                self._controller_of().new_cycle()     # none left in this pass: start the next pass of the data
                position = -1
                upcoming = list(starts)
            attack = upcoming[0]
            start = max(position + 1, attack - LEAD_WINDOWS)
            if start > position + 1:            # skip the quiet stretch; the windows in between are not processed
                self._controller_of().detect(window_start=self.data.windows[start])
            slowed = None
            self.error = None
            self.finished = False
            self.running = True
            self._ensure_thread()
        self._wake.set()
        return {"kind": kind, "attack_window_start": iso(self.data.windows[attack]),
                "start_window_start": iso(self.data.windows[start]), "skipped_windows": start - position - 1,
                "slowed_to": slowed}

    # ----- loop -----
    def _position(self) -> int:
        last = self._controller_of().state.last_window
        return self.data.window_position[last] if last is not None else -1

    def _at_end(self) -> bool:
        return len(self.data) == 0 or self._position() >= len(self.data) - 1

    def _start_over(self) -> bool:
        """At the end of the data: start the next pass (True), or stop when looping is off (False)."""
        if not self.loop or not len(self.data):
            return False
        self._controller_of().new_cycle()
        log.info("Live feed reached the end of the data; starting over")
        return True

    def _ensure_thread(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._run, name="live-feed", daemon=True)
            self._thread.start()

    def _run(self) -> None:
        while not self._closed.is_set():
            if not self.running:
                self._wake.wait(1.0)
                self._wake.clear()
                continue
            if self.idle_pause_s and time.monotonic() - self.watched_at > self.idle_pause_s:
                log.info("Live feed paused: no analyst console for %.0f s", self.idle_pause_s)
                with self._lock:
                    self.running = False         # the next analyst who signs in starts it again
                continue
            started = time.monotonic()
            try:
                result = self._controller_of().detect()
                if self.on_batch is not None and not result.get("already_processed"):
                    try:
                        self.on_batch(result)
                    except Exception:  # noqa: BLE001 - a failed hook must not stop the feed
                        log.exception("Live feed batch hook failed")
            except ReplayError as exc:
                if exc.status_code == 409 and self._start_over():
                    continue
                with self._lock:
                    self.running = False
                    if exc.status_code == 409:
                        self.finished = True
                    else:
                        self.error = exc.detail
                continue
            except Exception as exc:          # keep the thread alive; the console shows the error
                log.exception("Live feed stopped")
                with self._lock:
                    self.running = False
                    self.error = str(exc)
                continue
            wait = self.interval_s - (time.monotonic() - started)
            if wait > 0:
                self._wake.wait(wait)
                self._wake.clear()
