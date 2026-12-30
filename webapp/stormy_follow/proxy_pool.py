"""Shared proxy pool for STORMY-FX login & follow requests.

Reads `proxies.txt` (or `webapp/ind_proxies.txt`) and assigns one stable
HTTP/HTTPS proxy per account UID, with dead-proxy tracking and automatic
direct fallback when proxy ports are blocked.
"""
from __future__ import annotations

import os
from pathlib import Path
import threading

_LOCK = threading.Lock()
_POOL: list[str] | None = None
_ASSIGNED: dict[str, str] = {}
_DEAD: set[str] = set()
_FAIL_COUNT = 0
_POOL_DISABLED = False
_FAIL_LIMIT = 5


def _proxy_files() -> tuple[Path, ...]:
    here = Path(__file__).resolve()
    webapp_dir = here.parent.parent
    root_dir = webapp_dir.parent
    return (
        root_dir / "proxies.txt",
        webapp_dir / "ind_proxies.txt",
        here.parent / "proxies.txt",
    )


def _load_pool() -> list[str]:
    global _POOL
    if _POOL is not None:
        return _POOL
    items: list[str] = []
    for path in _proxy_files():
        if path.exists():
            try:
                for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    s = raw.strip()
                    if s and not s.startswith("#"):
                        items.append(s)
                if items:
                    break
            except Exception:
                continue
    _POOL = items
    return items


def reload() -> int:
    """Clear cached proxy assignments/failures and reload from disk."""
    global _POOL, _FAIL_COUNT, _POOL_DISABLED
    with _LOCK:
        _POOL = None
        _ASSIGNED.clear()
        _DEAD.clear()
        _FAIL_COUNT = 0
        _POOL_DISABLED = False
        return len(_load_pool())


def is_proxy_error(exc_or_msg: object) -> bool:
    em = str(exc_or_msg).lower()
    return (
        "proxy" in em
        or "tunnel" in em
        or "407" in em
        or "max retries exceeded" in em
        or "socks" in em
    )


def note_proxy_failure(proxy: str | None) -> None:
    global _FAIL_COUNT, _POOL_DISABLED
    with _LOCK:
        if proxy:
            p = str(proxy).strip()
            _DEAD.add(p)
            for k, v in list(_ASSIGNED.items()):
                if v == p:
                    _ASSIGNED.pop(k, None)
        _FAIL_COUNT += 1
        if _FAIL_COUNT >= _FAIL_LIMIT:
            _POOL_DISABLED = True


def proxy_for(uid: str | int | None) -> str | None:
    """Return a stable proxy URL for `uid`, or None when disabled/empty."""
    env = (os.environ.get("MIDX_PROXY") or "").strip()
    if env:
        if env.lower() in ("direct", "none", "off", "0", "false"):
            return None
        return env
    if (os.environ.get("MIDX_NO_PROXY") or "").strip().lower() not in ("", "0", "false"):
        return None
    with _LOCK:
        if _POOL_DISABLED:
            return None
        pool = _load_pool()
        if not pool:
            return None
        live = [p for p in pool if p not in _DEAD]
        if not live:
            return None
        key = str(uid or "default")
        cur = _ASSIGNED.get(key)
        if cur not in live:
            _ASSIGNED[key] = live[len(_ASSIGNED) % len(live)]
        return _ASSIGNED[key]


def requests_proxies(proxy: str | None) -> dict[str, str] | None:
    if not proxy:
        return None
    p = proxy.strip()
    if "://" not in p:
        p = "http://" + p
    return {"http": p, "https": p}
