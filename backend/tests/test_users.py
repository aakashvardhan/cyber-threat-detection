"""Console accounts: the Users page (admins), temporary passwords, changing your own password, disabling."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.auth import hash_password
from app.main import create_app
from app.store import MemoryStore
from app.users import PARTITION, UserDirectory
from conftest import API_KEY

ADMIN_PW = "admin-password-1"


def login(c, name, password):
    return c.post("/auth/login", json={"username": name, "password": password})


def test_accounts_are_seeded_once_and_never_store_passwords():
    store = MemoryStore()
    d = UserDirectory(store, {"jane": hash_password(ADMIN_PW), "sai": "plain-password-2"})
    saved = store.load_all(PARTITION)
    assert set(saved) == {"jane", "sai"} and all(v["user"]["role"] == "admin" for v in saved.values())
    assert all(v["user"]["hash"].startswith("scrypt:") for v in saved.values())          # plain seed hashed too
    assert "plain-password-2" not in str(saved)
    assert all("hash" not in u for u in d.listing())
    again = UserDirectory(store, {"someone-else": "whatever-123"})                       # store wins after the first run
    assert {u["name"] for u in again.listing()} == {"jane", "sai"}


def test_admin_adds_resets_and_disables_accounts(make_settings):
    app = create_app(make_settings(console_users={"jane": hash_password(ADMIN_PW)}))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as admin, TestClient(app, headers={"X-API-Key": API_KEY}) as sai:
        assert login(admin, "jane", ADMIN_PW).json()["role"] == "admin"
        r = admin.post("/users", json={"name": "sai", "role": "analyst"})
        assert r.status_code == 201
        temp = r.json()["temporary_password"]
        assert r.json()["user"]["must_change_password"] is True and len(temp) >= 12
        assert admin.post("/users", json={"name": "sai"}).status_code == 409
        assert admin.post("/users", json={"name": "bad name!"}).status_code == 400

        # first sign-in with the temporary password: only /auth/* works until a new one is chosen
        me = login(sai, "sai", temp).json()
        assert me["must_change_password"] is True and me["role"] == "analyst"
        r = sai.get("/incidents")
        assert r.status_code == 403 and "new password" in r.json()["detail"]
        assert sai.post("/auth/password", json={"current_password": temp, "new_password": "short"}).status_code == 400
        assert sai.post("/auth/password", json={"current_password": temp, "new_password": "sai-is-great-1"}).status_code == 400
        r = sai.post("/auth/password", json={"current_password": temp, "new_password": "blue-river-77"})
        assert r.status_code == 200 and r.json()["must_change_password"] is False
        assert sai.get("/incidents").status_code == 200
        # analysts can switch models and work, but not manage accounts
        assert sai.get("/users").status_code == 403
        assert sai.post("/users", json={"name": "x1"}).status_code == 403

        # every account can change its own password; the wrong current password is refused
        assert sai.post("/auth/password", json={"current_password": "nope-nope-1", "new_password": "green-hill-88"}).status_code == 400
        assert sai.post("/auth/password", json={"current_password": "blue-river-77", "new_password": "green-hill-88"}).status_code == 200
        assert sai.get("/incidents").status_code == 200                       # this session got a new cookie

        # reset: a new temporary password, and the old sessions end
        r = admin.post("/users/sai/reset-password")
        assert r.status_code == 200 and r.json()["temporary_password"] != temp
        assert sai.get("/incidents").status_code == 401
        assert login(sai, "sai", "green-hill-88").status_code == 401
        assert login(sai, "sai", r.json()["temporary_password"]).json()["must_change_password"] is True

        # disable: sign-in refused and sessions end; enable again
        assert admin.patch("/users/sai", json={"status": "disabled"}).json()["status"] == "disabled"
        assert sai.get("/auth/me").json()["user"] is None
        assert login(sai, "sai", r.json()["temporary_password"]).status_code == 403
        assert admin.patch("/users/sai", json={"status": "active"}).json()["status"] == "active"

        listing = admin.get("/users").json()["users"]
        assert [u["name"] for u in listing] == ["jane", "sai"] and all("hash" not in u for u in listing)
        assert next(u for u in listing if u["name"] == "jane")["last_login"]


def test_admins_cannot_lock_themselves_out(make_settings):
    app = create_app(make_settings(console_users={"jane": hash_password(ADMIN_PW)}))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as admin:
        login(admin, "jane", ADMIN_PW)
        assert admin.patch("/users/jane", json={"status": "disabled"}).status_code == 400
        assert admin.patch("/users/jane", json={"role": "analyst"}).status_code == 400
        assert admin.post("/users/jane/reset-password").status_code == 400          # use Change password instead
        admin.post("/users", json={"name": "shriansh", "role": "admin"})
        assert admin.patch("/users/nobody", json={"status": "disabled"}).status_code == 404
        d = app.state.sessions.directory
        assert d.update("shriansh", "jane", status="disabled")["status"] == "disabled"
        try:
            d.update("jane", "shriansh", status="disabled")                    # the last active admin
            raise AssertionError("expected a refusal")
        except Exception as exc:  # noqa: BLE001
            assert "at least one active admin" in str(exc)


def test_admin_deletes_accounts(make_settings):
    from app.store import MemoryStore
    store_app = create_app(make_settings(console_users={"jane": hash_password(ADMIN_PW)}))
    with TestClient(store_app, headers={"X-API-Key": API_KEY}) as admin, TestClient(store_app, headers={"X-API-Key": API_KEY}) as other:
        login(admin, "jane", ADMIN_PW)
        temp = admin.post("/users", json={"name": "vedika"}).json()["temporary_password"]
        assert login(other, "vedika", temp).status_code == 200
        assert admin.delete("/users/jane").status_code == 400                   # not yourself
        assert admin.delete("/users/vedika").status_code == 204
        assert other.get("/auth/me").json()["user"] is None                    # signed out at once
        assert login(other, "vedika", temp).status_code == 401
        assert admin.delete("/users/vedika").status_code == 404
        assert [u["name"] for u in admin.get("/users").json()["users"]] == ["jane"]
        assert admin.post("/users", json={"name": "vedika"}).status_code == 201  # the name can be used again
    store = MemoryStore()
    d = UserDirectory(store, {"jane": hash_password(ADMIN_PW)})
    d.create("sai", "analyst", "jane")
    d.delete("sai", "jane")
    assert {u["name"] for u in UserDirectory(store, {}).listing()} == {"jane"}   # the deletion is saved
