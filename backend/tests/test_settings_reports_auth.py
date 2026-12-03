"""Settings page (GET/PUT /settings), Reports (GET/POST /reports) and the opt-in console login (/auth/*)."""
from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from app.auth import COOKIE, Sessions
from app.config import parse_users
from app.main import create_app
from app.store import MemoryStore, SafeStore
from conftest import API_KEY, window


def iso(i):
    return window(i).strftime("%Y-%m-%dT%H:%M:%SZ")


def incidents_of(client):
    client.post("/detect", json={"window_start": iso(2)})
    return client.get("/incidents").json()


# ---------------------------------------------------------------- settings
def test_settings_default_and_validation(client):
    s = client.get("/settings").json()
    assert s["high_confidence"] == 0.8 and s["high_confidence_range"] == [0.5, 0.98]
    assert s["updated_at"] is None
    assert client.put("/settings", json={"high_confidence": 0.49}).status_code == 422
    assert client.put("/settings", json={"high_confidence": 0.99}).status_code == 422
    assert client.get("/settings").json()["high_confidence"] == 0.8


def test_high_confidence_level_changes_the_counts_not_the_detection(client):
    before = incidents_of(client)
    w = next(x for x in before["windows"] if x["attack_edges"])
    assert before["high_confidence"] == 0.8
    s = client.put("/settings", json={"high_confidence": 0.98}).json()
    assert s["high_confidence"] == 0.98 and s["updated_by"] == "analyst" and s["updated_at"]
    after = client.get("/incidents").json()
    w2 = next(x for x in after["windows"] if x["window_start"] == w["window_start"])
    assert after["high_confidence"] == 0.98
    assert w2["attack_edges"] == w["attack_edges"]                       # detection unchanged
    assert w2["high_confidence_edges"] <= w["high_confidence_edges"]
    assert [i["incident_id"] for i in after["incidents"]] == [i["incident_id"] for i in before["incidents"]]


def test_settings_survive_a_restart_through_the_store(make_settings):
    store = SafeStore(MemoryStore())
    import app.main as main
    original = main.load_store
    main.load_store = lambda settings: store
    try:
        with TestClient(create_app(make_settings()), headers={"X-API-Key": API_KEY}) as c:
            c.put("/settings", json={"high_confidence": 0.9})
        with TestClient(create_app(make_settings()), headers={"X-API-Key": API_KEY}) as c:
            assert c.get("/settings").json()["high_confidence"] == 0.9
    finally:
        main.load_store = original


# ---------------------------------------------------------------- reports
def test_incident_report_is_a_snapshot(make_settings):
    with TestClient(create_app(make_settings(report_wait_s=5)), headers={"X-API-Key": API_KEY}) as c:
        incident_id = incidents_of(c)["incidents"][0]["incident_id"]
        r = c.post("/reports", json={"type": "incident", "incident_ids": [incident_id]})
        assert r.status_code == 201
        report = r.json()
        assert report["report_id"] == "RPT-0001" and report["type"] == "incident"
        assert report["title"].startswith(incident_id) and report["incident_ids"] == [incident_id]
        section = report["sections"][0]
        assert section["incident_id"] == incident_id and section["status"] == "new"
        assert section["explanation"]["status"] in ("ready", "error")
        assert section["window"]["targets"] >= 1 and set(section["window"]["outcomes"]) >= {"answered", "refused"}
        assert all("applied" in m for m in section["mitigations"])
        # a later edit does not change the saved report
        c.patch(f"/incidents/{incident_id}", json={"status": "confirmed", "note": "checked"})
        again = c.get(f"/reports/{report['report_id']}").json()
        assert again["sections"][0]["status"] == "new"
        listing = c.get("/reports").json()["reports"]
        assert listing[0]["report_id"] == "RPT-0001" and listing[0]["incident_count"] == 1
        assert c.get("/reports/rpt-0001").status_code == 200
        assert c.get("/reports/RPT-0099").status_code == 404


def test_summary_report_counts_and_scope(client):
    body = incidents_of(client)
    ids = [i["incident_id"] for i in body["incidents"]]
    client.patch(f"/incidents/{ids[0]}", json={"status": "dismissed", "reason": "Known benign activity"})
    report = client.post("/reports", json={"type": "summary", "title": "Shift report"}).json()
    summary = report["summary"]
    assert report["title"] == "Shift report" and report["incident_count"] == len(ids)
    assert sum(summary["by_status"].values()) == len(ids) and summary["by_status"]["dismissed"] == 1
    assert sum(t["incidents"] for t in summary["by_technique"]) == len(ids)
    assert summary["overview"] and summary["top_sources"][0]["incidents"] >= 1
    dismissed = client.post("/reports", json={"type": "summary", "statuses": ["dismissed"]}).json()
    assert dismissed["incident_count"] == 1 and dismissed["report_id"] == "RPT-0002"
    assert dismissed["summary"]["incidents"][0]["incident_id"] == ids[0]


def test_report_requests_are_validated(client):
    incidents_of(client)
    assert client.post("/reports", json={"type": "incident"}).status_code == 400
    assert client.post("/reports", json={"type": "incident", "incident_ids": ["INC-9999"]}).status_code == 404
    assert client.post("/reports", json={"type": "summary", "statuses": ["closed"]}).status_code == 400
    assert client.post("/reports", json={"type": "other"}).status_code == 422


def test_reports_are_kept_in_the_store(make_settings):
    store = SafeStore(MemoryStore())
    import app.main as main
    original = main.load_store
    main.load_store = lambda settings: store
    try:
        with TestClient(create_app(make_settings()), headers={"X-API-Key": API_KEY}) as c:
            incidents_of(c)
            c.post("/reports", json={"type": "summary"})
        with TestClient(create_app(make_settings()), headers={"X-API-Key": API_KEY}) as c:
            assert [r["report_id"] for r in c.get("/reports").json()["reports"]] == ["RPT-0001"]
            incidents_of(c)
            assert c.post("/reports", json={"type": "summary"}).json()["report_id"] == "RPT-0002"
    finally:
        main.load_store = original


# ---------------------------------------------------------------- login
def test_parse_users():
    assert parse_users("") == {}
    assert parse_users("alice:password1, bob:pass:word2") == {"alice": "password1", "bob": "pass:word2"}
    for bad in ("alice", "alice:short", ":password1"):
        with pytest.raises(ValueError):
            parse_users(bad)


def test_login_is_on_by_default_when_read_from_the_environment(monkeypatch):
    from app.config import Settings
    monkeypatch.setenv("API_KEY", "a-long-key")
    monkeypatch.delenv("CONSOLE_USERS", raising=False)
    monkeypatch.delenv("LOGIN", raising=False)
    with pytest.raises(ValueError, match="CONSOLE_USERS"):
        Settings.from_env()
    monkeypatch.setenv("CONSOLE_USERS", "jane:a-long-password")
    assert Settings.from_env().console_users == {"jane": "a-long-password"}
    monkeypatch.setenv("LOGIN", "off")                     # local development and e2e
    assert Settings.from_env().console_users == {}
    monkeypatch.setenv("LOGIN", "maybe")
    with pytest.raises(ValueError, match="LOGIN"):
        Settings.from_env()


def test_login_is_off_without_users(client):
    me = client.get("/auth/me").json()
    assert me["login_required"] is False and me["user"] is None and me["role"] is None
    assert client.get("/incidents").status_code == 200
    assert client.post("/auth/login", json={"username": "a", "password": "b"}).status_code == 400


def test_login_flow(make_settings):
    app = create_app(make_settings(console_users={"alice": "correct-horse"}))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as c:
        assert c.get("/auth/me").json() == {"login_required": True, "user": None, "role": None, "must_change_password": False}
        r = c.get("/incidents")
        assert r.status_code == 401 and r.json()["detail"] == "Login required"
        assert c.post("/auth/login", json={"username": "alice", "password": "wrong"}).status_code == 401
        r = c.post("/auth/login", json={"username": "alice", "password": "correct-horse"})
        assert r.status_code == 200 and r.json()["user"] == "alice"
        cookie = r.headers["set-cookie"]
        assert "HttpOnly" in cookie and "SameSite=strict" in cookie
        assert c.get("/auth/me").json()["user"] == "alice"
        incident_id = incidents_of(c)["incidents"][0]["incident_id"]
        c.patch(f"/incidents/{incident_id}", json={"status": "confirmed"})
        activity = c.get(f"/incidents/{incident_id}").json()["activity"]
        assert activity[-1]["actor"] == "alice"                          # edits name the signed-in user
        assert c.put("/settings", json={"high_confidence": 0.9}).json()["updated_by"] == "alice"
        c.post("/auth/logout")
        assert c.get("/incidents").status_code == 401
    # the API key is still needed with a valid session
    with TestClient(app) as anonymous:
        assert anonymous.get("/auth/me").status_code == 401


def test_session_cookie_cannot_be_forged_or_kept_after_removal():
    sessions = Sessions({"alice": "correct-horse"}, None, API_KEY, hours=1)
    token = sessions.issue("alice")
    assert sessions.verify(token) == "alice"
    payload, sig = token.rsplit(".", 1)
    assert sessions.verify(payload + "." + sig[:-2] + "AA") is None
    assert sessions.verify(None) is None and sessions.verify("garbage") is None
    other = Sessions({"alice": "correct-horse"}, "another-secret", API_KEY)
    assert other.verify(token) is None                                    # signed with a different secret
    removed = Sessions({"bob": "password-b"}, None, API_KEY)
    assert removed.verify(token) is None                                  # alice no longer a user
    expired = Sessions({"alice": "correct-horse"}, None, API_KEY, hours=-1)
    assert expired.verify(expired.issue("alice")) is None


def test_repeated_wrong_passwords_lock_the_name(make_settings):
    app = create_app(make_settings(console_users={"alice": "correct-horse"}))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as c:
        for _ in range(5):
            assert c.post("/auth/login", json={"username": "alice", "password": "nope"}).status_code == 401
        assert c.post("/auth/login", json={"username": "alice", "password": "correct-horse"}).status_code == 429


def test_hashed_passwords_and_the_user_script(make_settings):
    from app.auth import hash_password, password_matches
    stored = hash_password("correct horse 42")
    assert stored.startswith("scrypt:") and "correct" not in stored and "," not in stored and "$" not in stored
    assert password_matches("correct horse 42", stored) and not password_matches("wrong password", stored)
    assert hash_password("same-password") != hash_password("same-password")          # salted
    users = parse_users(f"jane:{stored},bob:plain-password")
    assert users["jane"] == stored and users["bob"] == "plain-password"
    s = Sessions(users, "secret", "api-key-123456")
    assert s.check("jane", "correct horse 42") and not s.check("jane", "plain-password")
    assert s.check("bob", "plain-password")                                          # plain still works locally
    assert not s.check("nobody", "correct horse 42")
    with TestClient(create_app(make_settings(console_users={"jane": stored})), headers={"X-API-Key": API_KEY}) as c:
        assert c.post("/auth/login", json={"username": "jane", "password": "nope-nope"}).status_code == 401
        assert c.post("/auth/login", json={"username": "jane", "password": "correct horse 42"}).status_code == 200
        assert c.get("/auth/me").json()["user"] == "jane"
