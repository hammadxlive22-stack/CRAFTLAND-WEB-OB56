"""Guest Account Generator runner using MIDx GuestGen engine.

Runs `midx_gen.AccountGenerator.create_one` concurrently with proxy
rotation (`proxies.txt`), IND server only, `HPXM` prefix for both
nickname and password by default, auto-importing every created account
into `bot_accounts` and streaming live logs into `bot_logs`.
"""
from __future__ import annotations

import json
import os
import random
import sqlite3
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PARENT_DIR = BASE_DIR.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))
if str(PARENT_DIR) not in sys.path:
    sys.path.insert(0, str(PARENT_DIR))

import midx_gen  # noqa: E402

DB_PATH = Path(os.environ.get("JNL_DATA_DIR", str(BASE_DIR / "instance"))).expanduser() / "jnlnalso.db"

MODE_CFG = {
    "safe": {"name": "SAFE", "workers": 2, "stagger": (0.8, 1.5)},
    "balanced": {"name": "BALANCED", "workers": 4, "stagger": (0.4, 0.9)},
    "fast": {"name": "FAST", "workers": 8, "stagger": (0.2, 0.5)},
    "turbo": {"name": "TURBO", "workers": 12, "stagger": (0.05, 0.25)},
}


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _open_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def get_proxy_count() -> int:
    return len(midx_gen.PROXY_LIST)


def reload_proxies() -> int:
    midx_gen.PROXY_LIST = midx_gen.load_proxies()
    return len(midx_gen.PROXY_LIST)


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
        self.workers = max(1, min(50, int(workers or self.mode_cfg["workers"])))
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
        reload_proxies()
        proxy_cnt = len(midx_gen.PROXY_LIST)
        stagger_range = self.mode_cfg["stagger"]

        with _open_db() as db:
            self._log(
                db,
                "INFO",
                f"[MIDx GENERATOR] Starting {self.count} IND accounts · Prefix={self.prefix} · "
                f"Mode={self.mode_cfg['name']} · Workers={self.workers} · Proxies={proxy_cnt}",
            )
            db.commit()

        results: list[dict] = []
        res_lock = threading.Lock()
        reserved = 0
        failed = 0
        final_status = "completed"
        err_msg = None

        def _worker(worker_idx: int) -> None:
            nonlocal reserved, failed
            if worker_idx > 0:
                if self.stop_event.wait(worker_idx * random.uniform(*stagger_range)):
                    return
            while not self.stop_event.is_set():
                with res_lock:
                    if len(results) >= self.count or reserved >= self.count:
                        return
                    reserved += 1
                try:
                    acc = midx_gen.AccountGenerator.create_one(
                        region=self.region,
                        prefix=self.prefix,
                        password_prefix=self.prefix,
                        active_mode=self.active_mode,
                    )
                    if not isinstance(acc, dict):
                        raise RuntimeError("Account creation returned None (rate limit or proxy error)")
                    uid = str(acc.get("uid") or "").strip()
                    pwd = str(acc.get("password") or "").strip()
                    name = str(acc.get("name") or "").strip()
                    if not uid or not pwd:
                        raise RuntimeError("Empty UID/password returned")

                    stamp = _now()
                    with res_lock:
                        results.append(acc)
                        cur_created = len(results)
                        cur_failed = failed

                    with _open_db() as db:
                        db.execute(
                            "INSERT INTO bot_accounts(user_id,uid,password,status,created_at,updated_at) "
                            "VALUES(?,?,?,'idle',?,?) "
                            "ON CONFLICT(user_id,uid) DO UPDATE SET password=excluded.password, "
                            "status='idle', fail_streak=0, last_error=NULL, updated_at=excluded.updated_at",
                            (self.user_id, uid, pwd, stamp, stamp),
                        )
                        db.execute(
                            "UPDATE gen_runs SET created=?, failed=?, accounts_json=? WHERE id=?",
                            (cur_created, cur_failed, json.dumps(results), self.run_id),
                        )
                        self._log(
                            db,
                            "OK",
                            f"[MIDx {cur_created}/{self.count}] UID:{uid} · Name:{name} · Pass:{pwd} ({self.region})",
                        )
                        db.commit()
                except Exception as exc:
                    with res_lock:
                        reserved -= 1
                        failed += 1
                        cur_created = len(results)
                        cur_failed = failed
                    with _open_db() as db:
                        db.execute(
                            "UPDATE gen_runs SET created=?, failed=? WHERE id=?",
                            (cur_created, cur_failed, self.run_id),
                        )
                        self._log(db, "WARN", f"[MIDx RETRY] {str(exc)[:140]}")
                        db.commit()
                    if self.stop_event.wait(random.uniform(0.5, 1.4)):
                        return

        try:
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                futs = [pool.submit(_worker, i) for i in range(self.workers)]
                for fut in as_completed(futs):
                    fut.result()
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
                    f"[MIDx GENERATOR] Wave {final_status}: {len(results)}/{self.count} IND accounts created & imported to Vault.",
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
