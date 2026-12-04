"""Make the first admin account(s): a random password per name, and the CONSOLE_USERS line with salted scrypt hashes.

    python scripts/make_users.py jane

Put the CONSOLE_USERS line in backend/.env (and in the AWS secret). On the first start the backend creates these
accounts as admins in the store (app/users.py); everyone else is added on the Users page, with a temporary password
they change at the first sign-in. The passwords printed here are shown once and stored nowhere; change yours from the
Users page after signing in.
"""
from __future__ import annotations

import argparse
import re
import secrets
import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.auth import hash_password  # noqa: E402

ALPHABET = string.ascii_letters + string.digits


def make_password(n: int = 14) -> str:
    while True:
        pw = "".join(secrets.choice(ALPHABET) for _ in range(n))
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw):
            return pw


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("names", nargs="+", help="login names (letters, digits, . _ -)")
    ap.add_argument("--length", type=int, default=14)
    args = ap.parse_args()
    bad = [n for n in args.names if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", n)]
    if bad:
        sys.exit(f"Names may only use letters, digits, '.', '_' and '-': {', '.join(bad)}")
    rows = [(n, make_password(max(8, args.length))) for n in dict.fromkeys(args.names)]
    print("\nPasswords (give each person only their own; they are not saved anywhere):\n")
    for n, pw in rows:
        print(f"  {n:<12} {pw}")
    print("\nPut this line in backend/.env (and the deployment's secret):\n")
    print("CONSOLE_USERS=" + ",".join(f"{n}:{hash_password(pw)}" for n, pw in rows))
    print()


if __name__ == "__main__":
    main()
