"""STORMY-FX Follow wave runner for CP-JNL-WEB-MOD.

Runs once per imported account (1x each) using the exact STORMY-FX-VPS
login_client + api_http + follow_client stack (clientbp.freefireind.in/Follow),
with configurable concurrency, 429 rate-limit backoff, 401/403 session retry,
live SQLite progress, and live log streaming into `bot_logs`.
"""
from __future__ import annotations

import sqlite3
import sys
import threading
import time
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PARENT_DIR = BASE_DIR.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))
if str(PARENT_DIR) not in sys.path:
    sys.path.insert(0, str(PARENT_DIR))

from stormy_follow import login_client  # noqa: E402
from stormy_follow.follow_client import send_follow_with_retry  # noqa: E402
from stormy_follow.models import Session  # noqa: E402

DB_PATH = Path(os.environ.get("JNL_DATA_DIR", str(BASE_DIR / "instance"))).expanduser() / "jnlnalso.db"

MAX_LOGIN_RETRIES = 4
BACKOFF_BASE = 1.0
LOGIN_STAGGER_SEC = 0.08


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _open_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def _is_rate_limit(exc: Exception) -> bool:
    if getattr(exc, "rate_limited", False):
        return True
    low = str(exc).lower()
    return "429" in low or "rate" in low or "too many" in low or "too_many_requests" in low


class _FollowJob:
    def __init__(
        self,
        run_id: int,
        user_id: int,
        accounts: list[dict],
        target_uid: int,
        concurrency: int,
    ) -> None:
        self.run_id = run_id
        self.user_id = user_id
        self.accounts = accounts
        self.target_uid = int(target_uid)
        self.concurrency = max(1, min(int(concurrency), max(1, len(accounts))))
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self._pace_lock = threading.Lock()
        self._next_login_at = 0.0

    def start(self) -> None:
        self.thread = threading.Thread(
            target=self._run,
            name=f"follow-runner-{self.user_id}-{self.run_id}",
            daemon=True,
        )
        self.thread.start()

    def request_stop(self) -> None:
        self.stop_event.set()

    def _log(self, db: sqlite3.Connection, level: str, message: str) -> None:
        db.execute(
            "INSERT INTO bot_logs(user_id, job_id, level, message, created_at) "
            "VALUES(?, ?, ?, ?, ?)",
            (self.user_id, f"follow-{self.run_id}", level.upper(), message, _now()),
        )

    def _pace_login(self) -> None:
        with self._pace_lock:
            now = time.monotonic()
            if now < self._next_login_at:
                wait = self._next_login_at - now
                self._next_login_at += LOGIN_STAGGER_SEC
            else:
                wait = 0.0
                self._next_login_at = now + LOGIN_STAGGER_SEC
        if wait > 0:
            self.stop_event.wait(wait)

    def _login_with_backoff(self, uid: str, password: str) -> Session:
        last_exc: Exception | None = None
        for attempt in range(1, MAX_LOGIN_RETRIES + 1):
            if self.stop_event.is_set():
                raise InterruptedError("Cancelled")
            self._pace_login()
            if self.stop_event.is_set():
                raise InterruptedError("Cancelled")
            try:
                return login_client.login(uid, password)
            except Exception as exc:
                last_exc = exc
                if attempt < MAX_LOGIN_RETRIES and _is_rate_limit(exc):
                    delay = BACKOFF_BASE * (2 ** (attempt - 1))
                    if self.stop_event.wait(delay):
                        raise InterruptedError("Cancelled") from exc
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def _process_one(self, acc: dict) -> tuple[str, bool, str]:
        uid = str(acc["uid"])
        pwd = str(acc["password"])
        if self.stop_event.is_set():
            return uid, False, "Cancelled"

        outcome = send_follow_with_retry(
            uid=uid,
            password=pwd,
            target_uid=self.target_uid,
            stop_check=self.stop_event.is_set,
            login_fn=self._login_with_backoff,
        )
        return uid, outcome.ok, outcome.message

    def _run(self) -> None:
        total = len(self.accounts)
        processed = 0
        succeeded = 0
        failed = 0

        with _open_db() as db:
            self._log(
                db,
                "INFO",
                f"[STORMY-FX FOLLOW] Starting wave -> Target UID {self.target_uid} · {total} accounts (1x each)",
            )
            db.commit()

        final_status = "completed"
        err_msg = None
        try:
            with ThreadPoolExecutor(max_workers=self.concurrency) as pool:
                futures = [pool.submit(self._process_one, acc) for acc in self.accounts]
                for fut in as_completed(futures):
                    if self.stop_event.is_set():
                        final_status = "stopped"
                    try:
                        uid, ok_flag, msg = fut.result()
                    except Exception as exc:
                        uid, ok_flag, msg = "unknown", False, str(exc)

                    processed += 1
                    if ok_flag:
                        succeeded += 1
                    else:
                        failed += 1

                    with _open_db() as db:
                        db.execute(
                            "UPDATE follow_runs SET processed=?, succeeded=?, failed=? WHERE id=?",
                            (processed, succeeded, failed, self.run_id),
                        )
                        lvl = "OK" if ok_flag else "WARN"
                        self._log(
                            db,
                            lvl,
                            f"[FOLLOW] {uid} -> {msg} ({processed}/{total})",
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
                    "UPDATE follow_runs SET status=?, processed=?, succeeded=?, failed=?, "
                    "stopped_at=?, error=? WHERE id=?",
                    (final_status, processed, succeeded, failed, _now(), err_msg, self.run_id),
                )
                self._log(
                    db,
                    "OK" if final_status == "completed" else "WARN",
                    f"[STORMY-FX FOLLOW] Wave {final_status}: {succeeded} succeeded, {failed} failed out of {total}.",
                )
                db.commit()


class FollowManager:
    """Tracks one active STORMY-FX Follow job per user."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[int, _FollowJob] = {}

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
        accounts: list[dict],
        target_uid: int,
        action: str = "follow",
        region: str = "IND",
        concurrency: int = 20,
    ) -> None:
        if (action or "follow").strip().lower() != "follow":
            raise ValueError("Only 'follow' action is supported (STORMY-FX parity).")
        with self._lock:
            old = self._jobs.get(user_id)
            if old and old.thread and old.thread.is_alive():
                raise RuntimeError("A follow wave is already running.")
            job = _FollowJob(
                run_id=run_id,
                user_id=user_id,
                accounts=accounts,
                target_uid=target_uid,
                concurrency=concurrency,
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
