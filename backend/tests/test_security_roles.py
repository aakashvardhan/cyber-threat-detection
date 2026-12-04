"""Security tests: login required, analyst vs admin, lockout, own alert threshold, and the API key never leaks."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.auth import hash_password
from app.main import create_app
from conftest import API_KEY

ADMIN_PW = "admin-password-1"


def login(c, name, password):
    return c.post("/auth/login", json={"username": name, "password": password})


def analyst(app, admin, name="ana", password="quiet-forest-42"):
    temp = admin.post("/users", json={"name": name, "role": "analyst"}).json()["temporary_password"]
    c = TestClient(app, headers={"X-API-Key": API_KEY})
    login(c, name, temp)
    assert c.post("/auth/password", json={"current_password": temp, "new_password": password}).status_code == 200
    return c


def test_every_api_call_needs_a_login_and_the_key(make_settings):
    app = create_app(make_settings(console_users={"jane": hash_password(ADMIN_PW)}))
    with TestClient(app) as nokey, TestClient(app, headers={"X-API-Key": API_KEY}) as c:
        assert nokey.get("/incidents").status_code == 401                        # no API key
        for method, path in [("get", "/incidents"), ("get", "/live"), ("get", "/reports"), ("get", "/settings"),
                             ("get", "/system"), ("get", "/users"), ("post", "/models/active")]:
            assert getattr(c, method)(path).status_code == 401, path                # no session cookie


def test_analysts_get_403_on_admin_actions(make_settings):
    app = create_app(make_settings(console_users={"jane": hash_password(ADMIN_PW)}))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as admin:
        assert login(admin, "jane", ADMIN_PW).status_code == 200
        ana = analyst(app, admin)
        # analyst work is allowed: the live feed, incidents, reports, own settings
        assert ana.get("/incidents").status_code == 200
        assert ana.put("/live", json={"running": False, "speed": 2}).status_code == 200
        assert ana.post("/detect").status_code == 200
        assert ana.get("/reports").status_code == 200
        # admin actions are refused
        for method, path, body in [("get", "/users", None), ("post", "/users", {"name": "x1"}),
                                   ("get", "/system", None), ("post", "/models/active", {"model": "hgt"}),
                                   ("post", "/knowledge-base/documents", {"title": "t", "text": "x" * 300}),
                                   ("delete", "/knowledge-base/documents/DOC-0001", None),
                                   ("post", "/knowledge-base/sync", None)]:
            r = ana.request(method.upper(), path, json=body)
            assert r.status_code == 403 and r.json()["detail"] == "Only an admin can do this", path
        # the admin can
        system = admin.get("/system")
        assert system.status_code == 200
        names = [c["name"] for c in system.json()["components"]]
        assert {"Backend API", "Live detector", "Live feed", "Incident store", "LLM"} <= set(names)


def test_each_analyst_has_their_own_alert_threshold(make_settings):
    app = create_app(make_settings(console_users={"jane": hash_password(ADMIN_PW)}))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as admin:
        login(admin, "jane", ADMIN_PW)
        ana = analyst(app, admin, "ana", "quiet-forest-42")
        bob = analyst(app, admin, "bob", "silver-lake-93")
        assert ana.get("/settings").json()["high_confidence"] == 0.8
        r = ana.put("/settings", json={"high_confidence": 0.95})
        assert r.status_code == 200 and r.json()["high_confidence"] == 0.95 and r.json()["personal"] is True
        assert ana.get("/settings").json()["high_confidence"] == 0.95
        assert ana.get("/incidents").json()["high_confidence"] == 0.95
        assert bob.get("/settings").json()["high_confidence"] == 0.8                # unchanged for others
        assert bob.get("/incidents").json()["high_confidence"] == 0.8


def test_wrong_passwords_lock_the_name(make_settings):
    app = create_app(make_settings(console_users={"jane": hash_password(ADMIN_PW)}))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as c:
        codes = [login(c, "jane", f"wrong-password-{i}").status_code for i in range(6)]
        assert codes[:5] == [401] * 5 and codes[5] == 429
        assert login(c, "jane", ADMIN_PW).status_code == 429                      # locked even with the right one


def test_the_api_key_never_appears_in_responses(make_settings):
    app = create_app(make_settings(console_users={"jane": hash_password(ADMIN_PW)}))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as c:
        bodies = [login(c, "jane", ADMIN_PW).text]
        c.post("/detect")
        for path in ["/auth/me", "/incidents", "/live", "/settings", "/system", "/models", "/users", "/reports"]:
            bodies.append(c.get(path).text)
        assert all(API_KEY not in b for b in bodies)
        assert all(ADMIN_PW not in b and "scrypt:" not in b for b in bodies)
