from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

TEST_DB = os.environ.get(
    "QS_TEST_DATABASE_URL",
    "postgresql+psycopg://qazaqshield:devpass@localhost:5432/qazaqshield_test",
)
os.environ["QS_DATABASE_URL"] = TEST_DB
os.environ["QS_ENV"] = "test"
os.environ["QS_HASH_KEY"] = "test-key-0123456789abcdef0123456789abcdef"
os.environ["QS_RATE_LIMIT_ANONYMOUS_PER_MINUTE"] = "1000"
os.environ["QS_LOG_LEVEL"] = "WARNING"

MODEL_DIR = Path(__file__).resolve().parents[2] / "models"


@pytest.fixture(scope="session")
def model():  # type: ignore[no-untyped-def]
    from qazaqshield.ml.registry import load_current

    if not (MODEL_DIR / "CURRENT").exists():
        pytest.skip("no trained model; run `make train`")
    return load_current(MODEL_DIR)


@pytest.fixture(scope="session")
def migrated_db() -> Iterator[str]:
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text

    try:
        eng = create_engine(TEST_DB)
        with eng.connect() as c:
            c.execute(text("SELECT 1"))
    except Exception as exc:  # pragma: no cover - environment dependent
        pytest.skip(f"PostgreSQL not available: {exc}")
    with eng.begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    cfg.attributes["database_url"] = TEST_DB
    command.upgrade(cfg, "head")
    yield TEST_DB
    eng.dispose()


@pytest.fixture
def db(migrated_db: str) -> Iterator[None]:
    from sqlalchemy import create_engine, text

    yield
    eng = create_engine(migrated_db)
    with eng.begin() as c:
        c.execute(
            text(
                "TRUNCATE scans, scan_indicators, feedback, audit_events, web_logins, cases, "
                "case_scans, case_events, stored_messages, "
                "api_keys, users, threat_indicators, model_versions RESTART IDENTITY CASCADE"
            )
        )
    eng.dispose()


class StubClassifier:
    """Stands in for the trained model in API tests, so they run on a fresh clone.
    Rule hits push the score away from benign; no hits keep it benign."""

    classes_ = ("benign", "credential_harvesting")

    def predict_proba(self, texts: list[str]):  # type: ignore[no-untyped-def]
        from qazaqshield.engine.rules import match_rules

        return [[0.2, 0.8] if match_rules(x) else [0.9, 0.1] for x in texts]


@pytest.fixture(scope="session")
def stub_model():  # type: ignore[no-untyped-def]
    from qazaqshield.ml.registry import LoadedModel

    return LoadedModel(
        name="stub",
        version="test-1",
        sha256="0" * 64,
        labels=StubClassifier.classes_,
        model=StubClassifier(),
        manifest={"system": "stub", "data": {"kind": "test"}, "evaluation": {"results": {}}},
    )
