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
    # x1 ... x8 batches per second; x4 by default (one batch every 0.25 s)
    assert body["speeds"] == [1, 2, 4, 8] and body["speed"] == 4 and body["interval_s"] == 0.25
    assert body["batches"] == 0 and body["cycle"] == 1
    assert body["scenarios"] == [{"kind": "any", "remaining": 2}]       # the scans in windows 2-4 and window 11


def test_feed_plays_windows_on_its_own_and_pauses(client):
    assert client.put("/live", json={"speed": 8, "running": True}).json()["running"] is True
    assert wait_for(lambda: len(processed(client)) >= 3)
    assert client.put("/live", json={"running": False}).json()["running"] is False
    n = len(processed(client))
    time.sleep(0.6)
    assert len(processed(client)) <= n + 1                  # at most the window that was in flight


def test_feed_starts_over_at_the_end(client):
    """The live feed never stops: after the last batch it plays the data again, keeping the incidents so far."""
    client.post("/detect", json={"window_start": window(11).strftime("%Y-%m-%dT%H:%M:%SZ")})
    before = {i["incident_id"] for i in client.get("/incidents").json()["incidents"]}
    body = client.put("/live", json={"speed": 8, "running": True}).json()
    assert body["running"] is True and body["finished"] is False
    assert wait_for(lambda: client.get("/live").json()["cycle"] == 2 and len(processed(client)) >= 6)
    client.put("/live", json={"running": False})
    after = client.get("/incidents").json()
    assert after["replay"]["cycle"] == 2
    ids = {i["incident_id"] for i in after["incidents"]}
    assert before <= ids and len(ids) > len(before)         # earlier incidents kept; the repeat gets new IDs
    batches = [w["batch"] for w in after["windows"]]
    assert batches == sorted(batches) and len(set(batches)) == len(batches)


def test_feed_stops_at_the_end_when_looping_is_off(make_settings):
    from fastapi.testclient import TestClient
    from app.main import create_app
    from conftest import API_KEY
    with TestClient(create_app(make_settings(live_loop=False)), headers={"X-API-Key": API_KEY}) as client:
        client.post("/detect", json={"window_start": window(11).strftime("%Y-%m-%dT%H:%M:%SZ")})
        body = client.put("/live", json={"running": True}).json()
        assert body["running"] is False and body["finished"] is True
        assert client.post("/detect", json={"reset": True}).status_code == 200
        assert client.get("/live").json()["finished"] is False
        assert client.post("/live/next-attack").status_code == 200       # window 11 is still ahead after the reset
        client.post("/detect", json={"window_start": window(11).strftime("%Y-%m-%dT%H:%M:%SZ")})
        client.put("/live", json={"running": False})
        assert client.post("/live/next-attack").status_code == 409


def test_next_attack_skips_the_quiet_stretch(client):
    for _ in range(6):                                      # windows 0-5 processed
        client.post("/detect")
    body = client.post("/live/next-attack", json={"kind": "any"}).json()
    client.put("/live", json={"running": False})
    assert body["attack_window_start"].startswith(window(11).strftime("%Y-%m-%dT%H:%M"))
    assert body["start_window_start"].startswith(window(8).strftime("%Y-%m-%dT%H:%M"))
    assert body["skipped_windows"] == 2
    assert "slowed_to" not in body and client.get("/live").json()["speed"] == 4      # the speed is kept
    seen = processed(client)
    assert window(6).strftime("%Y-%m-%dT%H:%M:%SZ") not in seen and window(8).strftime("%Y-%m-%dT%H:%M:%SZ") in seen
    assert client.get("/live").json()["scenarios"] == [{"kind": "any", "remaining": 1}]


def test_next_attack_errors(client):
    assert client.post("/live/next-attack", json={"kind": "Exfiltration"}).status_code == 400
    assert client.put("/live", json={"speed": 7}).status_code == 400
    assert client.put("/live", json={"speed": 300}).status_code == 400      # the old multiples of real time are gone


def test_next_attack_after_the_last_one_starts_the_next_pass(client):
    client.post("/detect", json={"window_start": window(11).strftime("%Y-%m-%dT%H:%M:%SZ")})
    body = client.post("/live/next-attack").json()
    client.put("/live", json={"running": False})
    assert body["attack_window_start"].startswith(window(2).strftime("%Y-%m-%dT%H:%M"))
    assert client.get("/live").json()["cycle"] == 2


def test_episodes_per_tactic():
    rows = []
    for w, tactics in [(0, None), (1, ["Reconnaissance"]), (2, ["Reconnaissance", "Credential Access"]),
                       (3, None), (4, ["Reconnaissance"])]:
        rows.append(dict(window_start=window(w), src_ip_zeek="10.0.0.1", dest_ip_zeek="10.0.0.2",
                         binary_target=int(tactics is not None), tactic_targets=tactics))
    data = ReplayData(pd.DataFrame(rows), source="test")
    assert attack_episodes(data) == {"any": [1, 4], "Reconnaissance": [1, 4], "Credential Access": [2]}


def test_feed_pauses_when_no_analyst_is_watching(client):
    live = client.app.state.app_state.live
    live.idle_pause_s = 0.3
    client.put("/live", json={"speed": 8, "running": True})
    assert wait_for(lambda: len(processed(client)) >= 1)
    live.watched_at -= 10                                    # nobody has polled for a while
    assert wait_for(lambda: live.running is False, timeout=3)
    assert client.put("/live", json={"running": True}).json()["running"] is True     # an analyst starts it again


def test_background_summaries_wait_after_a_rate_limit():
    from app.summaries import SummaryQueue
    started = []
    q = SummaryQueue(lambda i: started.append(i) or True, per_minute=600, level_fn=lambda: 0.5, wait_fn=lambda: 30.0)
    q.offer(["INC-0001"], lambda i: 0.9)
    time.sleep(0.3)
    assert started == [] and list(q.queue) == ["INC-0001"]   # kept, not dropped, while rate-limited
    q.close()
