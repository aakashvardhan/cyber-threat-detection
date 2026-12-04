"""Backend-driven live feed (GET/PUT /live, POST /live/next-attack)."""
from __future__ import annotations

import time

import pandas as pd

from app.live import attack_episodes
from app.replay_data import ReplayData
from conftest import window


def processed(client) -> list[str]:
    return [w["window_start"] for w in client.get("/incidents").json()["windows"]]


def wait_for(predicate, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_status_lists_speeds_and_scenarios(client):
    body = client.get("/live").json()
    assert body["running"] is False and body["finished"] is False
    assert body["speeds"] == [1, 60, 300, 1200] and body["speed"] == 300 and body["interval_s"] == 1.0
    assert body["scenarios"] == [{"kind": "any", "remaining": 2}]       # the scans in windows 2-4 and window 11


def test_feed_plays_windows_on_its_own_and_pauses(client):
    assert client.put("/live", json={"speed": 1200, "running": True}).json()["running"] is True
    assert wait_for(lambda: len(processed(client)) >= 3)
    assert client.put("/live", json={"running": False}).json()["running"] is False
    n = len(processed(client))
    time.sleep(0.6)
    assert len(processed(client)) <= n + 1                  # at most the window that was in flight


def test_feed_stops_at_the_end(client):
    client.post("/detect", json={"window_start": window(11).strftime("%Y-%m-%dT%H:%M:%SZ")})
    body = client.put("/live", json={"running": True}).json()
    assert body["running"] is False and body["finished"] is True
    assert client.post("/detect", json={"reset": True}).status_code == 200
    assert client.get("/live").json()["finished"] is False


def test_next_attack_skips_the_quiet_stretch(client):
    for _ in range(6):                                      # windows 0-5 processed
        client.post("/detect")
    body = client.post("/live/next-attack", json={"kind": "any"}).json()
    client.put("/live", json={"running": False})
    assert body["attack_window_start"].startswith(window(11).strftime("%Y-%m-%dT%H:%M"))
    assert body["start_window_start"].startswith(window(8).strftime("%Y-%m-%dT%H:%M"))
    assert body["skipped_windows"] == 2
    assert body["slowed_to"] == 60 and client.get("/live").json()["speed"] == 60     # 300x is too fast to follow
    seen = processed(client)
    assert window(6).strftime("%Y-%m-%dT%H:%M:%SZ") not in seen and window(8).strftime("%Y-%m-%dT%H:%M:%SZ") in seen
    assert client.get("/live").json()["scenarios"] == [{"kind": "any", "remaining": 1}]


def test_next_attack_errors(client):
    assert client.post("/live/next-attack", json={"kind": "Exfiltration"}).status_code == 400
    assert client.put("/live", json={"speed": 7}).status_code == 400
    client.post("/detect", json={"window_start": window(11).strftime("%Y-%m-%dT%H:%M:%SZ")})
    assert client.post("/live/next-attack").status_code == 409


def test_episodes_per_tactic():
    rows = []
    for w, tactics in [(0, None), (1, ["Reconnaissance"]), (2, ["Reconnaissance", "Credential Access"]),
                       (3, None), (4, ["Reconnaissance"])]:
        rows.append(dict(window_start=window(w), src_ip_zeek="10.0.0.1", dest_ip_zeek="10.0.0.2",
                         binary_target=int(tactics is not None), tactic_targets=tactics))
    data = ReplayData(pd.DataFrame(rows), source="test")
    assert attack_episodes(data) == {"any": [1, 4], "Reconnaissance": [1, 4], "Credential Access": [2]}
