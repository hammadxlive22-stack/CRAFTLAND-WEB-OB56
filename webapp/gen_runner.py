"""Guest Account Generator runner using MIDX_GEN_HPX_OKK (`midx_guestgen`).

Drives `midx_guestgen.generate_batch` for IND server only, using the
pre-loaded proxy pool (`webapp/ind_proxies.txt` / `proxies.txt`),
with `HPXM` prefix for both nickname and password by default,
auto-importing every created account into `bot_accounts`.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import threading
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PARENT_DIR = BASE_DIR.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))
if str(PARENT_DIR) not in sys.path:
    sys.path.insert(0, str(PARENT_DIR))

import midx_guestgen as g  # noqa: E402

DB_PATH = Path(os.environ.get("JNL_DATA_DIR", str(BASE_DIR / "instance"))).expanduser() / "jnlnalso.db"

MODE_CFG = {
    "safe": {"name": "SAFE", "workers": 10},
    "balanced": {"name": "BALANCED", "workers": 20},
    "fast": {"name": "FAST", "workers": 30},
    "turbo": {"name": "TURBO", "workers": 40},
}


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _open_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def get_proxy_count() -> int:
    try:
        return len(g._load_local_relays())
    except Exception:
        return 0


def reload_proxies() -> int:
    try:
        g._RELAY_DEAD.clear()
        g._RELAYS.clear()
        g._RELAYS.extend(g._load_local_relays())
        return len(g._RELAYS)
    except Exception:
        return 0


class _GenJob:
    def __init__(
        self,
        run_id: int,
        user_id: int,
        count: int,
        mode: str = "turbo",
        workers: int | None = None,
        prefix: str = "HPXM",
        region: str = "IND",
        active_mode: bool = True,
    ) -> None:
        self.run_id = run_id
        self.user_id = user_id
        self.count = max(1, int(count))
        self.mode_name = (mode or "turbo").strip().lower()
        self.mode_cfg = MODE_CFG.get(self.mode_name, MODE_CFG["turbo"])
        self.workers = max(1, min(100, int(workers or self.mode_cfg["workers"])))
        self.prefix = (prefix or "HPXM").strip() or "HPXM"
        self.region = "IND"  # IND server only
        self.active_mode = bool(active_mode)
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        self.thread = threading.Thread(
            target=self._run,
            name=f"gen-runner-{self.user_id}-{self.run_id}",
            daemon=True,
        )
        self.thread.start()

    def request_stop(self) -> None:
        self.stop_event.set()

    def _log(self, db: sqlite3.Connection, level: str, message: str) -> None:
        db.execute(
            "INSERT INTO bot_logs(user_id, job_id, level, message, created_at) "
            "VALUES(?, ?, ?, ?, ?)",
            (self.user_id, f"gen-{self.run_id}", level.upper(), message, _now()),
        )

    def _run(self) -> None:
        proxy_cnt = reload_proxies()
        g.BASE_NAME = self.prefix
        g.PASSWORD_PREFIX = self.prefix

        with _open_db() as db:
            self._log(
                db,
                "INFO",
                f"[HPX/OKK GEN] Starting {self.count} IND accounts · Prefix={self.prefix} · "
                f"Mode={self.mode_cfg['name']} · Workers={self.workers} · Relays={proxy_cnt}",
            )
            db.commit()

        results: list[dict] = []
        seen_uids: set[str] = set()
        failed = 0
        final_status = "completed"
        err_msg = None

        try:
            while len(results) < self.count and not self.stop_event.is_set():
                need = self.count - len(results)
                chunk = min(25, max(need, 5))
                batch = g.generate_batch(
                    chunk,
                    self.region,
                    workers=self.workers,
                    stop_evt=self.stop_event,
                ) or []

                if not batch:
                    failed += 1
                    with _open_db() as db:
                        db.execute(
                            "UPDATE gen_runs SET failed=? WHERE id=?",
                            (failed, self.run_id),
                        )
                        self._log(db, "WARN", "[HPX/OKK GEN] Batch returned 0 accounts, retrying...")
                        db.commit()
                    if self.stop_event.wait(1.0):
                        break
                    continue

                stamp = _now()
                with _open_db() as db:
                    for acc in batch:
                        if len(results) >= self.count:
                            break
                        uid = str(acc.get("uid") or "").strip()
                        pwd = str(acc.get("password") or acc.get("pass") or "").strip()
                        name = str(acc.get("name") or "").strip()
                        if not uid or not pwd or uid in seen_uids:
                            continue
                        seen_uids.add(uid)
                        results.append(acc)
                        db.execute(
                            "INSERT INTO bot_accounts(user_id,uid,password,status,created_at,updated_at) "
                            "VALUES(?,?,?,'idle',?,?) "
                            "ON CONFLICT(user_id,uid) DO UPDATE SET password=excluded.password, "
                            "status='idle', fail_streak=0, last_error=NULL, updated_at=excluded.updated_at",
                            (self.user_id, uid, pwd, stamp, stamp),
                        )
                        self._log(
                            db,
                            "OK",
                            f"[GEN {len(results)}/{self.count}] UID:{uid} · Name:{name} · Pass:{pwd} ({acc.get('region') or self.region})",
                        )
                    db.execute(
                        "UPDATE gen_runs SET created=?, failed=?, accounts_json=? WHERE id=?",
                        (len(results), failed, json.dumps(results), self.run_id),
                    )
                    db.commit()
        except Exception as exc:
            final_status = "failed"
            err_msg = str(exc)
        finally:
            if self.stop_event.is_set() and final_status == "completed":
                final_status = "stopped"
            with _open_db() as db:
                db.execute(
                    "UPDATE gen_runs SET status=?, created=?, failed=?, accounts_json=?, "
                    "stopped_at=?, error=? WHERE id=?",
                    (
                        final_status,
                        len(results),
                        failed,
                        json.dumps(results),
                        _now(),
                        err_msg,
                        self.run_id,
                    ),
                )
                self._log(
                    db,
                    "OK" if final_status == "completed" else "WARN",
                    f"[HPX/OKK GEN] Wave {final_status}: {len(results)}/{self.count} IND accounts created & imported to Vault.",
                )
                db.commit()


class GenManager:
    """Tracks one active guest generator job per user."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[int, _GenJob] = {}

    def is_running(self, user_id: int) -> bool:
        with self._lock:
            job = self._jobs.get(user_id)
            return bool(job and job.thread and job.thread.is_alive())

    def is_stopping(self, user_id: int) -> bool:
        with self._lock:
            job = self._jobs.get(user_id)
            return bool(job and job.thread and job.thread.is_alive() and job.stop_event.is_set())

    def start(
        self,
        run_id: int,
        user_id: int,
        count: int,
        mode: str = "turbo",
        workers: int | None = None,
        prefix: str = "HPXM",
        region: str = "IND",
        active_mode: bool = True,
    ) -> None:
        with self._lock:
            old = self._jobs.get(user_id)
            if old and old.thread and old.thread.is_alive():
                raise RuntimeError("A generator wave is already running.")
            job = _GenJob(
                run_id=run_id,
                user_id=user_id,
                count=count,
                mode=mode,
                workers=workers,
                prefix=prefix,
                region=region,
                active_mode=active_mode,
            )
            self._jobs[user_id] = job
            job.start()

    def stop(self, user_id: int, wait: float = 4.0) -> bool:
        with self._lock:
            job = self._jobs.get(user_id)
        if not job or not job.thread or not job.thread.is_alive():
            return False
        job.request_stop()
        job.thread.join(timeout=wait)
        return True
