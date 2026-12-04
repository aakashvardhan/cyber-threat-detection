"""Console accounts (Users page; /users, /auth/password).

Accounts live in the incident store under a reserved partition key (DynamoDB on AWS, memory locally), so admins can
add people, reset passwords and disable accounts without a redeploy. Only a salted scrypt hash of each password is
kept (app.auth.hash_password).

  analyst   works on the live feed, incidents and reports (Overview, Incidents, Reports, My account)
  admin     runs the system: Models, Knowledge base, Users and System status (the API also lets an admin do
            everything an analyst does)

Each account keeps its own preferences (prefs), e.g. its alert threshold.

Admins add, edit (role, active / disabled), reset and delete accounts; nobody can delete or disable their own account,
and one active admin always remains.

Bootstrap: when the store has no accounts yet, the accounts in CONSOLE_USERS are created as admins (hashes made with
scripts/make_users.py). After that the store is the source of truth; CONSOLE_USERS is not read again.

A new or reset account gets a random temporary password, shown once to the admin; its owner must choose a new
password at the first sign-in. Every password change, reset or disable bumps the account's password version, which
is part of the session cookie, so existing sessions of that account end at once.
"""
from __future__ import annotations

import logging
import re
import secrets
import threading

from app.auth import HASH_PREFIX, hash_password, password_matches
from app.timeutil import now_iso

log = logging.getLogger(__name__)

PARTITION = "__users__"
ROLES = ("admin", "analyst")
MIN_PASSWORD = 10
NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_TEMP_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"


class UserError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code, self.detail = status_code, detail


def temporary_password() -> str:
    """Three groups of four, easy to read out: e.g. Kq7m-Rw4z-Ht2p."""
    return "-".join("".join(secrets.choice(_TEMP_ALPHABET) for _ in range(4)) for _ in range(3))


def public(record: dict) -> dict:
    """An account without its password hash."""
    return {k: record.get(k) for k in ("name", "role", "status", "must_change_password", "created_at", "created_by",
                                       "updated_at", "updated_by", "last_login")}


class UserDirectory:
    def __init__(self, store=None, seed: dict[str, str] | None = None):
        self.store = store
        self.lock = threading.Lock()
        self.users: dict[str, dict] = {}
        if store is not None:
            try:
                for name, fields in store.load_all(PARTITION).items():
                    if isinstance(fields.get("user"), dict):
                        self.users[name] = fields["user"]
            except Exception as exc:  # noqa: BLE001 - fall back to the seed accounts
                log.warning("Could not load console accounts (%s: %s)", type(exc).__name__, exc)
        if not self.users and seed:
            for name, password in seed.items():
                stored = password if password.startswith(HASH_PREFIX) else hash_password(password)
                self._save({"name": name, "role": "admin", "hash": stored, "status": "active",
                            "must_change_password": False, "version": 1, "created_at": now_iso(),
                            "created_by": "CONSOLE_USERS"})
            log.info("Created %d admin account(s) from CONSOLE_USERS", len(seed))

    # ----- storage -----
    def _save(self, record: dict) -> None:
        self.users[record["name"]] = record
        if self.store is not None:
            self.store.save(PARTITION, record["name"], {"user": record})

    def get(self, name: str | None) -> dict | None:
        return self.users.get(name) if name else None

    def any(self) -> bool:
        return bool(self.users)

    def listing(self) -> list[dict]:
        order = {"admin": 0, "analyst": 1}
        return [public(u) for u in sorted(self.users.values(), key=lambda u: (order.get(u["role"], 9), u["name"]))]

    # ----- sign-in -----
    def check(self, name: str, password: str, dummy: str) -> dict | None:
        """The account if the password matches (any status), else None. Always runs one scrypt."""
        record = self.users.get(name)
        ok = password_matches(password, record["hash"] if record else dummy)
        return record if ok and record else None

    def touch(self, name: str) -> None:
        with self.lock:
            record = self.users.get(name)
            if record:
                self._save({**record, "last_login": now_iso()})

    # ----- changes -----
    def _active_admins(self) -> list[str]:
        return [n for n, u in self.users.items() if u["role"] == "admin" and u["status"] == "active"]

    def create(self, name: str, role: str, actor: str) -> tuple[dict, str]:
        name = (name or "").strip()
        if not NAME_RE.fullmatch(name):
            raise UserError(400, "Names use letters, digits, '.', '_' and '-' (up to 64)")
        if role not in ROLES:
            raise UserError(400, f"Role must be one of {', '.join(ROLES)}")
        with self.lock:
            if name in self.users:
                raise UserError(409, f"There is already an account named {name}")
            temp = temporary_password()
            record = {"name": name, "role": role, "hash": hash_password(temp), "status": "active",
                      "must_change_password": True, "version": 1, "created_at": now_iso(), "created_by": actor}
            self._save(record)
        return public(record), temp

    def reset(self, name: str, actor: str) -> tuple[dict, str]:
        with self.lock:
            record = self._require(name)
            if name == actor:
                raise UserError(400, "Change your own password on the Users page")
            temp = temporary_password()
            record = {**record, "hash": hash_password(temp), "must_change_password": True,
                      "version": record.get("version", 1) + 1, "updated_at": now_iso(), "updated_by": actor}
            self._save(record)
        return public(record), temp

    def update(self, name: str, actor: str, role: str | None = None, status: str | None = None) -> dict:
        with self.lock:
            record = self._require(name)
            if role is not None and role not in ROLES:
                raise UserError(400, f"Role must be one of {', '.join(ROLES)}")
            if status is not None and status not in ("active", "disabled"):
                raise UserError(400, "Status must be active or disabled")
            if name == actor and (status == "disabled" or (role and role != record["role"])):
                raise UserError(400, "You can't disable your own account or change your own role")
            loses_admin = record["role"] == "admin" and record["status"] == "active" and (
                status == "disabled" or (role is not None and role != "admin"))
            if loses_admin and self._active_admins() == [name]:
                raise UserError(400, "Keep at least one active admin")
            changed = {**record, "updated_at": now_iso(), "updated_by": actor}
            if role is not None:
                changed["role"] = role
            if status is not None and status != record["status"]:
                changed["status"] = status
                changed["version"] = record.get("version", 1) + 1      # disabling ends its sessions
            self._save(changed)
        return public(changed)

    def delete(self, name: str, actor: str) -> None:
        """Remove an account: it can't sign in and its sessions end. Its name stays in past activity and reports."""
        with self.lock:
            record = self._require(name)
            if name == actor:
                raise UserError(400, "You can't delete your own account")
            if record["role"] == "admin" and record["status"] == "active" and self._active_admins() == [name]:
                raise UserError(400, "Keep at least one active admin")
            del self.users[name]
            if self.store is not None:       # the store has no delete: keep a marker, skipped when loading
                self.store.save(PARTITION, name, {"user": None, "deleted_at": now_iso(), "deleted_by": actor})
        log.info("Account %s deleted by %s", name, actor)

    def set_password(self, name: str, current: str, new: str) -> dict:
        with self.lock:
            record = self._require(name)
            if not password_matches(current or "", record["hash"]):
                raise UserError(400, "The current password is wrong")
            if len(new or "") < MIN_PASSWORD:
                raise UserError(400, f"Use at least {MIN_PASSWORD} characters")
            if new == current or name.lower() in new.lower():
                raise UserError(400, "Choose a password that is not the old one and does not contain your name")
            record = {**record, "hash": hash_password(new), "must_change_password": False,
                      "version": record.get("version", 1) + 1, "updated_at": now_iso(), "updated_by": name}
            self._save(record)
        return public(record)

    def preference(self, name: str | None, key: str, default=None):
        """One of the account's own settings (e.g. its alert threshold), or the default."""
        record = self.users.get(name) if name else None
        return (record or {}).get("prefs", {}).get(key, default)

    def set_preference(self, name: str, key: str, value) -> None:
        with self.lock:
            record = self._require(name)
            self._save({**record, "prefs": {**record.get("prefs", {}), key: value}})

    def _require(self, name: str) -> dict:
        record = self.users.get(name)
        if record is None:
            raise UserError(404, f"No account named {name}")
        return record
