from dataclasses import dataclass
import time
from typing import Callable

from . import api_http, constants, crypto_util, login_client, proto, proxy_pool
from .models import Session

SESSION_TTL_MS = 1800000


@dataclass
class FollowResult:
    status: int
    decoded: dict
    error: str | None = None

    def http_ok(self) -> bool:
        return self.error is None and 200 <= self.status < 300


@dataclass
class FollowAttemptOutcome:
    ok: bool
    session: Session | None
    level: str
    message: str
    rate_limited: bool = False


def build_body(target_uid: int) -> bytes:
    return crypto_util.aes_enc(
        proto.serialize({1: target_uid}),
        constants.AES_KEY,
        constants.AES_IV,
    )


def follow(session: Session, target_uid: int) -> FollowResult:
    proxy = session.proxy or None
    body = build_body(target_uid)
    resp = api_http.post(
        constants.FOLLOW_HOST,
        constants.FOLLOW_PATH,
        session.jwt,
        body,
        proxy=proxy,
    )
    if resp.error is not None and proxy and proxy_pool.is_proxy_error(resp.error):
        proxy_pool.note_proxy_failure(proxy)
        resp = api_http.post(
            constants.FOLLOW_HOST,
            constants.FOLLOW_PATH,
            session.jwt,
            body,
            proxy=None,
        )
    return FollowResult(status=resp.status, decoded=proto.parse(resp.body), error=resp.error)


def is_session_expired(session: Session | None, ttl_ms: int = SESSION_TTL_MS) -> bool:
    """Return True when the cached STORMY-FX session is missing or past TTL."""
    return (
        session is None
        or (int(time.time() * 1000) - session.login_ts) > ttl_ms
    )


def evaluate_follow_result(
    res: FollowResult,
    target_uid: int,
    finished_matches: int | None = None,
) -> tuple[bool, bool, str]:
    """Interpret FollowResult identically to STORMY-FX-VPS BotRunner._send_follow.

    Returns (ok, retry_auth, log_message).
    """
    if res.error is not None:
        return False, False, f"follow {target_uid} network error: {res.error}"
    if res.http_ok():
        suffix = f" after {finished_matches} match(es)" if finished_matches is not None else ""
        return (
            True,
            False,
            f"follow {target_uid} sent{suffix} · HTTP {res.status} · {res.decoded}",
        )
    msg = f"follow {target_uid} HTTP {res.status} · {res.decoded}"
    return False, res.status in (401, 403), msg


def send_follow_with_retry(
    uid: str,
    password: str,
    target_uid: int,
    session: Session | None = None,
    stop_check: Callable[[], bool] | None = None,
    finished_matches: int | None = None,
    before_login: Callable[[], None] | None = None,
    login_fn: Callable[[str, str], Session] | None = None,
) -> FollowAttemptOutcome:
    """Run STORMY-FX-VPS login + /Follow with 401/403 session refresh retry."""
    do_login = login_fn or login_client.login
    cur = session
    for attempt in range(2):
        if stop_check and stop_check():
            return FollowAttemptOutcome(False, cur, "WARN", "Cancelled")
        if attempt > 0 or is_session_expired(cur):
            try:
                if before_login is not None:
                    before_login()
                if stop_check and stop_check():
                    return FollowAttemptOutcome(False, cur, "WARN", "Cancelled")
                cur = do_login(uid, password)
            except Exception as exc:
                msg = str(exc)
                rate_limited = bool(getattr(exc, "rate_limited", False)) or (
                    "429" in msg.lower() or "too_many_requests" in msg.lower()
                )
                return FollowAttemptOutcome(
                    False,
                    None,
                    "WARN",
                    f"follow: login failed: {exc}",
                    rate_limited=rate_limited,
                )

        assert cur is not None
        res = follow(cur, target_uid)
        ok, retry_auth, msg = evaluate_follow_result(
            res, target_uid, finished_matches=finished_matches
        )
        if ok:
            return FollowAttemptOutcome(True, cur, "OK", msg)
        if retry_auth:
            cur = None
            if attempt == 1:
                return FollowAttemptOutcome(False, None, "WARN", msg)
            continue
        return FollowAttemptOutcome(False, cur, "WARN", msg)

    return FollowAttemptOutcome(False, None, "WARN", f"follow {target_uid} failed")
