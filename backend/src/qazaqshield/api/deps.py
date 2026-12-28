"""Request-scoped dependencies: caller identity, rate limits, model."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Response
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from qazaqshield.config import get_settings
from qazaqshield.db.session import db_session
from qazaqshield.ml.registry import LoadedModel
from qazaqshield.services import auth
from qazaqshield.services.crypto import ip_pseudonym
from qazaqshield.services.ratelimit import RateLimiter

api_key_header = APIKeyHeader(
    name="X-API-Key", auto_error=False, description="Format: qs_<prefix>_<secret>"
)
login_bearer = HTTPBearer(
    auto_error=False, description="Browser sign-in token from POST /v1/auth/sessions"
)

DbSession = Annotated[Session, Depends(db_session, scope="function")]


@dataclass(frozen=True, slots=True)
class Caller:
    user_id: uuid.UUID | None
    role: str | None
    ip: str | None
    login_id: uuid.UUID | None = None
    key_id: uuid.UUID | None = None

    @property
    def authenticated(self) -> bool:
        return self.user_id is not None

    @property
    def ip_pseudonym(self) -> str | None:
        return ip_pseudonym(self.ip)


def client_ip(request: Request) -> str | None:
    hops = get_settings().trusted_proxy_hops
    if hops > 0:
        xff = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p]
        if len(xff) >= hops:
            return xff[-hops]
    return request.client.host if request.client else None


def get_caller(
    request: Request,
    session: DbSession,
    token: Annotated[str | None, Depends(api_key_header)] = None,
    bearer: Annotated[HTTPAuthorizationCredentials | None, Depends(login_bearer)] = None,
) -> Caller:
    ip = client_ip(request)
    if token and bearer:
        raise HTTPException(400, "send either X-API-Key or a bearer token, not both")
    if bearer:
        found = auth.find_login(session, bearer.credentials)
        if found is None:
            raise HTTPException(
                401, "sign-in expired or revoked", headers={"WWW-Authenticate": "Bearer"}
            )
        login, user = found
        return Caller(user.id, user.role, ip, login.id, login.api_key_id)
    if not token:
        return Caller(None, None, ip)
    key = auth.find_key(session, token)
    if key is None:
        raise HTTPException(401, "invalid API key", headers={"WWW-Authenticate": "ApiKey"})
    return Caller(key[1].id, key[1].role, ip, key_id=key[0].id)


CallerDep = Annotated[Caller, Depends(get_caller)]


def require_user(caller: CallerDep) -> Caller:
    if not caller.authenticated:
        raise HTTPException(401, "authentication required", headers={"WWW-Authenticate": "ApiKey"})
    return caller


def require_role(*roles: str):  # type: ignore[no-untyped-def]
    def check(caller: Annotated[Caller, Depends(require_user)]) -> Caller:
        if caller.role not in roles:
            raise HTTPException(403, "insufficient role")
        return caller

    return check


def rate_limit(request: Request, response: Response, caller: CallerDep) -> Caller:
    s = get_settings()
    limiter: RateLimiter = request.app.state.limiter
    if caller.authenticated:
        key, limit = f"u:{caller.user_id}", s.rate_limit_key_per_minute
    else:
        key, limit = f"ip:{caller.ip_pseudonym}", s.rate_limit_anonymous_per_minute
    d = limiter.hit(key, limit)
    headers = {
        "RateLimit-Limit": str(d.limit),
        "RateLimit-Remaining": str(d.remaining),
        "RateLimit-Reset": str(d.reset_seconds),
    }
    response.headers.update(headers)
    if not d.allowed:
        raise HTTPException(
            429, "rate limit exceeded", headers=headers | {"Retry-After": str(d.reset_seconds)}
        )
    return caller


def get_model(request: Request) -> LoadedModel | None:
    model: LoadedModel | None = request.app.state.model
    return model


ModelDep = Annotated[LoadedModel | None, Depends(get_model)]
LimitedCaller = Annotated[Caller, Depends(rate_limit)]
UserCaller = Annotated[Caller, Depends(require_user)]
AdminCaller = Annotated[Caller, Depends(require_role("admin"))]
AnalystCaller = Annotated[Caller, Depends(require_role("admin", "analyst"))]
