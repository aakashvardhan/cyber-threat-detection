"""Live feed: the backend replays the held-out test traffic by itself, one 5-minute window after another.

Before this, the browser drove the replay (one POST /detect per tick), so nothing happened while no console was open
and two consoles could fight over the replay. Now a background thread calls the replay controller at a chosen speed
(a multiple of real time: 1x = one window every 5 minutes, 300x = one window per second), and every console only
watches. The traffic is real (the UWF-ZeekData24 test split, never seen in training); only the clock is simulated.

"Play next attack" helps a demo: it skips ahead to just before the next labelled attack episode of a kind
(scanning, brute force, ...) and keeps playing from there, at 60x if the feed was faster. The labels only choose where to
play; the live model still has to detect the attack on its own.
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

WINDOW_SECONDS = 300            # one replay window = 5 minutes of traffic
SPEEDS = (1, 60, 300, 1200)     # multiples of real time offered in the console
LEAD_WINDOWS = 3                # "next attack" starts this many windows before the attack (15 minutes of lead-in)
WATCH_SPEED = 60                # "next attack" slows a faster feed to this, so the episode can be followed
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
    def __init__(self, data: ReplayData, controller_of: Callable[[], ReplayController], speed: int = 300):
        self.data = data
        self._controller_of = controller_of          # the live model can be switched, which replaces the controller
        self.speed = speed if speed in SPEEDS else 300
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
        return WINDOW_SECONDS / self.speed

    def update(self, running: bool | None = None, speed: int | None = None) -> dict:
        with self._lock:
            if speed is not None:
                if speed not in SPEEDS:
                    raise ValueError(f"speed must be one of {list(SPEEDS)}")
                self.speed = speed
            if running is True:
                self.error = None
                self.finished = self._at_end()
                self.running = not self.finished
                self._ensure_thread()
            elif running is False:
                self.running = False
        self._wake.set()
        return self.status()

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
        return {
            "running": self.running, "finished": self.finished, "speed": self.speed, "speeds": list(SPEEDS),
            "interval_s": round(self.interval_s, 3), "error": self.error,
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
                raise LookupError(f"No {kind!r} attack after the current window; reset to play from the start")
            attack = upcoming[0]
            start = max(position + 1, attack - LEAD_WINDOWS)
            if start > position + 1:            # skip the quiet stretch; the windows in between are not processed
                self._controller_of().detect(window_start=self.data.windows[start])
            slowed = None
            if self.speed > WATCH_SPEED:
                self.speed = slowed = WATCH_SPEED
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
            started = time.monotonic()
            try:
                self._controller_of().detect()
            except ReplayError as exc:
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
