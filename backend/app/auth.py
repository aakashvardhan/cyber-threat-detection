"""Console login (opt-in; POST /auth/login, POST /auth/logout, GET /auth/me).

On by default (LOGIN=off turns it off): every API call also needs a session cookie, which the login page gets from
POST /auth/login. The accounts are in app.users (stored in the incident store; CONSOLE_USERS creates the first
admins).

The session is a signed cookie (HMAC-SHA256), so nothing is stored on the server and a backend restart keeps people
signed in until the cookie expires (SESSION_HOURS). It is HttpOnly (page scripts cannot read it), SameSite=Strict
and, when the site is served over HTTPS, Secure. Disabling an account or changing its password ends its sessions.

Five wrong passwords for one name within five minutes lock that name for five minutes.

Passwords in CONSOLE_USERS should be stored as salted scrypt hashes, "name:scrypt:<salt>:<hash>", made with
scripts/make_users.py; the plain password then never appears in .env or in the task definition. A plain
"name:password" still works (local development) but is logged as a warning at start-up.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import threading
import time

log = logging.getLogger(__name__)

COOKIE = "console_session"
HASH_PREFIX = "scrypt:"
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32}      # about 50 ms and 16 MB per check
MAX_FAILURES = 5
LOCK_SECONDS = 300


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class LockedOut(Exception):
    pass


def hash_password(password: str, salt: bytes | None = None) -> str:
    """"scrypt:<salt>:<hash>" for CONSOLE_USERS (base64url, no ':' ',' or '$', so it is safe in .env files)."""
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
    return f"{HASH_PREFIX}{_b64(salt)}:{_b64(digest)}"


def password_matches(password: str, stored: str) -> bool:
    if stored.startswith(HASH_PREFIX):
        try:
            salt, digest = stored[len(HASH_PREFIX):].split(":")
            want = _unb64(digest)
            got = hashlib.scrypt((password or "").encode(), salt=_unb64(salt), **SCRYPT)
        except (ValueError, TypeError):
            return False
        return hmac.compare_digest(got, want)
    return hmac.compare_digest((password or "").encode(), stored.encode())


class Sessions:
    """Signed session cookies over the console accounts (app.users.UserDirectory). Passing a plain dict of
    name -> password (or hash) makes a directory of admins kept in memory (tests, older callers)."""

    def __init__(self, users, secret: str | None, api_key: str, hours: float = 12.0):
        from app.users import UserDirectory
        if isinstance(users, dict):
            plain = sorted(n for n, p in users.items() if not p.startswith(HASH_PREFIX))
            if plain:
                log.warning("CONSOLE_USERS has plain-text passwords for %s; store hashes made with "
                            "scripts/make_users.py", ", ".join(plain))
            users = UserDirectory(None, users)
        self.directory = users
        self._dummy = hash_password(secrets.token_hex(8))   # checked for unknown names, so timing reveals nothing
        # without SESSION_SECRET, derive one from API_KEY: changing the key also signs everyone out
        key = secret or hmac.new(api_key.encode(), b"console-session", hashlib.sha256).hexdigest()
        self.secret = key.encode()
        self.max_age = int(hours * 3600)
        self.failures: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return self.directory.any()

    def _sign(self, payload: str) -> str:
        return _b64(hmac.new(self.secret, payload.encode(), hashlib.sha256).digest())

    def issue(self, user: str) -> str:
        version = (self.directory.get(user) or {}).get("version", 1)
        payload = _b64(json.dumps({"u": user, "v": version, "exp": int(time.time()) + self.max_age,
                                   "n": secrets.token_hex(8)}).encode())
        return f"{payload}.{self._sign(payload)}"

    def verify(self, token: str | None) -> str | None:
        """The user a cookie belongs to, or None if it is missing, forged, expired or the user was removed."""
        if not token or "." not in token:
            return None
        payload, signature = token.rsplit(".", 1)
        if not hmac.compare_digest(signature, self._sign(payload)):
            return None
        try:
            data = json.loads(_unb64(payload))
        except (ValueError, json.JSONDecodeError):
            return None
        user = data.get("u")
        record = self.directory.get(user) if isinstance(user, str) else None
        if record is None or record.get("status") != "active" or int(data.get("exp", 0)) < time.time():
            return None
        if int(data.get("v", 1)) != int(record.get("version", 1)):      # password changed or reset since
            return None
        return user

    def account(self, token: str | None) -> dict | None:
        """The signed-in account (with role and must_change_password), or None."""
        return self.directory.get(self.verify(token))

    def check(self, name: str, password: str) -> dict | None:
        """The account when the password is right (it may still be disabled), else None."""
        now = time.time()
        with self.lock:
            recent = [t for t in self.failures.get(name, []) if now - t < LOCK_SECONDS]
            if len(recent) >= MAX_FAILURES:
                raise LockedOut(name)
            # one scrypt even for an unknown name, so the time taken does not tell which names exist
            record = self.directory.check(name, password, self._dummy)
            if record:
                self.failures.pop(name, None)
            else:
                self.failures[name] = recent + [now]
            return record
