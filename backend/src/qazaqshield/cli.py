"""Operator commands. Secrets are printed once to stdout and never logged."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from qazaqshield.config import get_settings
from qazaqshield.db.models import ROLES, ApiKey, User
from qazaqshield.db.session import get_engine
from qazaqshield.ml.registry import ModelIntegrityError, load_current
from qazaqshield.services import demo, scans
from qazaqshield.services.crypto import generate_api_key
from qazaqshield.services.threat_intel import import_csv


def _session() -> Session:
    return Session(get_engine(), expire_on_commit=False)


class RoleMismatchError(Exception):
    """The user exists with another role. Roles are not changed by issuing a key."""


def create_user(email: str, role: str, label: str) -> None:
    with _session() as s, s.begin():
        user = s.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if user is not None and user.role != role:
            raise RoleMismatchError(
                f"{email} already has role {user.role!r}, not {role!r}; no key issued"
            )
        if user is None:
            user = User(email=email, role=role)
            s.add(user)
            s.flush()
        key = generate_api_key()
        s.add(ApiKey(user_id=user.id, prefix=key.prefix, digest=key.digest, label=label))
        scans.audit(s, "api_key.create", None, str(user.id), None, role=user.role, label=label)
    print(f"user={user.id} role={user.role}")
    print(f"api_key={key.token}")
    print("Store this key now. It cannot be shown again.", file=sys.stderr)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="qazaqshield")
    sub = ap.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("create-user", help="create a user (if needed) and issue an API key")
    u.add_argument("--email", required=True)
    u.add_argument("--role", choices=ROLES, default="member")
    u.add_argument("--label", default="cli")
    sub.add_parser("purge-expired", help="delete scans past retention")
    i = sub.add_parser("import-indicators", help="import a CSV of threat indicators")
    i.add_argument("--file", type=Path, required=True)
    i.add_argument("--source", required=True)
    d = sub.add_parser("demo-data", help="load demo scans and cases (refused in production)")
    d.add_argument("--clear", action="store_true", help="delete demo rows instead")
    d.add_argument("--count", type=int, default=240)
    args = ap.parse_args(argv)

    if args.cmd == "create-user":
        try:
            create_user(args.email, args.role, args.label)
        except RoleMismatchError as exc:
            print(f"error: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
    elif args.cmd == "purge-expired":
        with _session() as s, s.begin():
            print(json.dumps(scans.purge_expired(s)))
    elif args.cmd == "import-indicators":
        with _session() as s, s.begin():
            n = import_csv(s, args.file, args.source)
            scans.audit(s, "threat_indicator.import", None, args.source, None, rows=n)
        print(json.dumps({"imported": n}))
    elif args.cmd == "demo-data":
        run_demo(clear=args.clear, count=args.count)


def run_demo(clear: bool, count: int) -> None:
    settings = get_settings()
    if settings.env == "production":
        print("error: demo data is never loaded in production", file=sys.stderr)
        raise SystemExit(2)
    with _session() as s, s.begin():
        if clear:
            print(json.dumps(demo.clear(s)))
            return
        try:
            model = load_current(settings.model_dir, settings.model_sha256)
        except (FileNotFoundError, ModelIntegrityError, KeyError):
            model = None
            print("no model found; demo scans use rules only", file=sys.stderr)
        demo.clear(s)
        print(json.dumps(demo.load(s, model, count)))


if __name__ == "__main__":
    main()
