from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from qazaqshield import __version__
from qazaqshield.api.auth import router as auth_router
from qazaqshield.api.middleware import BodySizeLimit, SecurityHeaders
from qazaqshield.api.routes import ops, router
from qazaqshield.api.workspace import router as workspace_router
from qazaqshield.config import Settings, get_settings
from qazaqshield.ml.registry import LoadedModel, ModelIntegrityError, load_current
from qazaqshield.services.ratelimit import MemoryRateLimiter, RateLimiter, RedisRateLimiter

log = structlog.get_logger("qazaqshield")


def configure_logging(level: str) -> None:
    logging.basicConfig(level=level, format="%(message)s")
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.getLevelName(level)),
    )


def _load_model(settings: Settings) -> LoadedModel | None:
    try:
        model = load_current(settings.model_dir, settings.model_sha256)
    except (FileNotFoundError, ModelIntegrityError, KeyError) as exc:
        if settings.env == "production" and isinstance(exc, ModelIntegrityError):
            raise
        log.warning("model_unavailable", reason=str(exc))
        return None
    log.info("model_loaded", version=model.version, sha256=model.sha256[:12])
    return model


def create_app(
    settings: Settings | None = None,
    *,
    model: LoadedModel | bool | None = True,
    limiter: RateLimiter | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        yield

    app = FastAPI(
        title="QazaqShield API",
        version=__version__,
        summary="Multilingual (kk/ru/en) phishing, fraud and malicious-URL assessment.",
        description=(
            "Scores are risk rankings with evidence, not verdicts. Message text is not "
            "stored. See /v1/model for the active model's published evaluation."
        ),
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        lifespan=lifespan,
    )
    app.state.model = _load_model(settings) if model is True else (model or None)
    app.state.limiter = limiter or (
        RedisRateLimiter(settings.redis_url) if settings.redis_url else MemoryRateLimiter()
    )
    app.state.metrics_public = settings.env != "production"

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Request-ID"],
        expose_headers=[
            "X-Request-ID",
            "RateLimit-Limit",
            "RateLimit-Remaining",
            "RateLimit-Reset",
            "Retry-After",
        ],
        allow_credentials=False,
        max_age=600,
    )
    app.add_middleware(SecurityHeaders)
    app.add_middleware(BodySizeLimit, max_bytes=settings.max_body_bytes)

    def problem(
        request: Request,
        status: int,
        title: str,
        detail: str | None = None,
        errors: list[dict[str, object]] | None = None,
        headers: dict[str, str] | None = None,
    ) -> JSONResponse:
        body: dict[str, object] = {
            "type": "about:blank",
            "title": title,
            "status": status,
            "request_id": getattr(request.state, "request_id", None),
        }
        if detail:
            body["detail"] = detail
        if errors:
            body["errors"] = errors
        return JSONResponse(
            body, status_code=status, headers=headers, media_type="application/problem+json"
        )

    @app.exception_handler(HTTPException)
    async def http_exc(request: Request, exc: HTTPException) -> JSONResponse:
        from http import HTTPStatus

        title = HTTPStatus(exc.status_code).phrase
        return problem(
            request,
            exc.status_code,
            title,
            str(exc.detail),
            headers=dict(exc.headers) if exc.headers else None,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exc(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Echoing the rejected input back could reflect user content; drop "input".
        errors = [
            {"loc": list(e.get("loc", ())), "msg": e.get("msg"), "type": e.get("type")}
            for e in exc.errors()
        ]
        return problem(request, 422, "Unprocessable Content", "request validation failed", errors)

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> JSONResponse:
        log.error("unhandled_error", error_type=type(exc).__name__)
        return problem(request, 500, "Internal Server Error")

    app.include_router(router)
    app.include_router(auth_router)
    app.include_router(workspace_router)
    app.include_router(ops)
    return app
