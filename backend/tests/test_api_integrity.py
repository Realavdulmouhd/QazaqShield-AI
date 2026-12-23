"""Commit timing, concurrent requests and operator commands, against PostgreSQL."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from qazaqshield.services.ratelimit import MemoryRateLimiter

pytestmark = pytest.mark.db


def test_failed_commit_returns_500_not_201(db: None, stub_model) -> None:  # type: ignore[no-untyped-def]
    from qazaqshield.api.app import create_app
    from qazaqshield.db.session import db_session

    def failing_commit():  # type: ignore[no-untyped-def]
        gen = db_session()
        session = next(gen)

        def boom() -> None:
            raise RuntimeError("commit failed")

        session.commit = boom  # type: ignore[method-assign]
        try:
            yield session
        except BaseException as exc:
            gen.throw(exc)
        else:
            next(gen, None)

    app = create_app(model=stub_model, limiter=MemoryRateLimiter())
    app.dependency_overrides[db_session] = failing_commit
    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.post("/v1/scans/message", json={"text": "hello there"})
    assert r.status_code == 500
    assert "receipt" not in r.text


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def live_url(db: None, stub_model) -> Iterator[str]:  # type: ignore[no-untyped-def]
    from qazaqshield.api.app import create_app

    port = _free_port()
    app = create_app(model=stub_model, limiter=MemoryRateLimiter())
    server = uvicorn.Server(uvicorn.Config(app, port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.02)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(5)


def _parallel(n: int, fn):  # type: ignore[no-untyped-def]
    barrier = threading.Barrier(n)

    def run(i: int):  # type: ignore[no-untyped-def]
        barrier.wait()
        return fn(i)

    with ThreadPoolExecutor(n) as pool:
        return list(pool.map(run, range(n)))


def test_parallel_first_scans_register_the_model_once(live_url: str, migrated_db: str) -> None:
    codes = _parallel(
        8,
        lambda i: (
            httpx.post(
                f"{live_url}/v1/scans/message", json={"text": f"hello {i}"}, timeout=20
            ).status_code
        ),
    )
    assert codes == [201] * 8
    eng = create_engine(migrated_db)
    with eng.connect() as c:
        assert c.execute(text("SELECT count(*) FROM model_versions")).scalar_one() == 1
        assert c.execute(text("SELECT count(*) FROM scans")).scalar_one() == 8
    eng.dispose()


def test_parallel_feedback_gives_one_201_and_409s(live_url: str) -> None:
    body = httpx.post(f"{live_url}/v1/scans/message", json={"text": "hi"}, timeout=20).json()
    url = f"{live_url}/v1/scans/{body['scan_id']}/feedback"
    codes = _parallel(
        6,
        lambda i: (
            httpx.post(
                url, json={"verdict": "correct", "receipt": body["receipt"]}, timeout=20
            ).status_code
        ),
    )
    assert sorted(codes) == [201] + [409] * 5


def test_create_user_refuses_role_change(db: None, migrated_db: str) -> None:
    import contextlib
    import io

    from qazaqshield.cli import RoleMismatchError, create_user

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        create_user("same@example.test", "member", "t")
        with pytest.raises(RoleMismatchError):
            create_user("same@example.test", "admin", "t")
    eng = create_engine(migrated_db)
    with eng.connect() as c:
        role = c.execute(text("SELECT role FROM users WHERE email = 'same@example.test'")).scalar()
        keys = c.execute(text("SELECT count(*) FROM api_keys")).scalar_one()
        logged = [
            r[0]
            for r in c.execute(
                text("SELECT details->>'role' FROM audit_events WHERE action = 'api_key.create'")
            )
        ]
    eng.dispose()
    assert role == "member"
    assert keys == 1
    assert logged == ["member"]
