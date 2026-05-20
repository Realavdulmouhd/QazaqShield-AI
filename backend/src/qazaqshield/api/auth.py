"""Browser sign-in: trade an API key for an 8-hour bearer token the web server keeps
in an HttpOnly cookie, so the key itself never sits in the browser."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import select

from qazaqshield.api import schemas as s
from qazaqshield.api.deps import DbSession, UserCaller, client_ip
from qazaqshield.config import get_settings
from qazaqshield.db.models import User, WebLogin
from qazaqshield.services import auth, scans
from qazaqshield.services.crypto import ip_pseudonym
from qazaqshield.services.ratelimit import RateLimiter

router = APIRouter(prefix="/v1/auth", tags=["auth"])

_PROBLEM = {"model": s.Problem, "content": {"application/problem+json": {}}}


def _account(user: User) -> s.AccountUser:
    return s.AccountUser(id=user.id, email=user.email, role=user.role)


@router.post(
    "/sessions",
    response_model=s.SignInOut,
    status_code=201,
    responses={401: _PROBLEM, 422: _PROBLEM, 429: _PROBLEM},
    summary="Sign in with an API key",
)
def sign_in(
    body: s.SignInRequest, request: Request, response: Response, session: DbSession
) -> s.SignInOut:
    ip = ip_pseudonym(client_ip(request))
    limiter: RateLimiter = request.app.state.limiter
    d = limiter.hit(f"signin:{ip}", get_settings().rate_limit_signin_per_minute)
    if not d.allowed:
        raise HTTPException(
            429, "too many sign-in attempts", headers={"Retry-After": str(d.reset_seconds)}
        )
    found = auth.find_key(session, body.api_key)
    if found is None:
        # Only the public prefix goes in the log; the rest of the key is the secret.
        scans.audit(
            session, "auth.signin_failed", None, None, ip, key_prefix=auth.key_prefix(body.api_key)
        )
        # The request ends in an error, which rolls the request's transaction back.
        session.commit()
        raise HTTPException(401, "invalid API key")
    key, user = found
    login = auth.open_login(session, key)
    scans.audit(session, "auth.signin", user.id, str(login.id), ip, key_prefix=key.prefix)
    response.headers["Cache-Control"] = "no-store"
    return s.SignInOut(token=login.token, expires_at=login.expires_at, user=_account(user))


@router.delete(
    "/sessions/current",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={400: _PROBLEM, 401: _PROBLEM},
    summary="Sign out the bearer token used for this request",
)
def sign_out(session: DbSession, caller: UserCaller) -> Response:
    if caller.login_id is None:
        raise HTTPException(400, "this request did not use a sign-in token")
    auth.close_login(session, caller.login_id)
    scans.audit(session, "auth.signout", caller.user_id, str(caller.login_id), caller.ip_pseudonym)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=s.AccountOut, responses={401: _PROBLEM}, summary="Who am I")
def me(session: DbSession, caller: UserCaller) -> s.AccountOut:
    user = session.get_one(User, caller.user_id)
    expires = (
        session.execute(
            select(WebLogin.expires_at).where(WebLogin.id == caller.login_id)
        ).scalar_one()
        if caller.login_id
        else None
    )
    return s.AccountOut(user=_account(user), expires_at=expires)
