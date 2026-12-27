#!/usr/bin/env python3
"""JNL CRAFTS — Web Control Center (Railway-ready Flask server)."""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import sqlite3
import sys
import time
from pathlib import Path

from flask import Flask, jsonify, render_template, request
from werkzeug.security import generate_password_hash

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "webapp"
if str(WEB) not in sys.path:
    sys.path.insert(0, str(WEB))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from envloader import load_env  # noqa: E402

load_env(ROOT / ".env", WEB / ".env")
os.environ.setdefault("JNL_EMBEDDED_WORKER", "0")
os.environ.setdefault("JNL_TG_BOT", "0")
os.environ.setdefault("JNL_POOL_MONITOR", "0")
os.environ.setdefault("JNL_TG_BACKUP", "0")
os.environ.setdefault("JNL_ROTATION", "0")

import schema  # noqa: E402
from runner import RunnerManager  # noqa: E402

DATA_DIR = Path(os.environ.get("JNL_DATA_DIR", str(WEB / "instance"))).expanduser()
DB_PATH = DATA_DIR / "jnlnalso.db"
LEGACY_DB_PATH = DATA_DIR / "xnfcrafts.db"

app = Flask(__name__, template_folder=str(ROOT / "templates"))
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB upload limit

manager = RunnerManager()
_LOCAL_USER_ID: int | None = None


def now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def dbconn() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=20000")
    return conn


def init_app_state() -> int:
    """Initialize SQLite schema and ensure local operator user exists."""
    global _LOCAL_USER_ID
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not DB_PATH.exists() and LEGACY_DB_PATH.exists():
        shutil.copy2(LEGACY_DB_PATH, DB_PATH)
    with dbconn() as db:
        schema.ensure_schema(db, stamp=now())
        db.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('registration_open','1')")
        row = db.execute("SELECT id FROM users WHERE username='__jnl_local__'").fetchone()
        if row is None:
            row = db.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
        if row is None:
            cur = db.execute(
                "INSERT INTO users(username,password_hash,role,status,created_at) "
                "VALUES(?,?,'admin','approved',?)",
                ("__jnl_local__", generate_password_hash(secrets.token_urlsafe(48)), now()),
            )
            _LOCAL_USER_ID = int(cur.lastrowid)
        else:
            _LOCAL_USER_ID = int(row["id"])
        db.commit()
    return _LOCAL_USER_ID


def get_user_id() -> int:
    if _LOCAL_USER_ID is None:
        return init_app_state()
    return _LOCAL_USER_ID


def parse_map_code(raw: str) -> tuple[str, str]:
    code = (raw or "").strip().lstrip("#").strip()
    if code.upper().startswith("FREEFIRE"):
        code = code[len("FREEFIRE") :].split("/", 1)[0]
        if len(code) != 36:
            raise ValueError("Craftland ID must contain 36 characters.")
        return code, "CRAFTLAND"
    if len(code) == 36:
        return code, "CRAFTLAND"
    if len(code) == 6:
        return code.upper(), "BR"
    raise ValueError("Use a 6-character BR code or 36-character Craftland ID.")


def parse_accounts_text(raw: str) -> list[tuple[str, str]]:
    """Parse JSON or TXT account lists using the exact same rules as cli.py."""
    accounts: list[tuple[str, str]] = []
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            for key in ("accounts", "data", "users", "ids", "list"):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break
        if not isinstance(data, list):
            raise ValueError("JSON must contain a list of accounts.")
        for item in data:
            if isinstance(item, dict):
                uid = str(item.get("uid") or item.get("id") or "").strip()
                pwd = str(item.get("password") or item.get("pass") or "").strip()
                if uid and pwd:
                    accounts.append((uid, pwd))
    except json.JSONDecodeError:
        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = re.split(r"[\s|:,]+", line, maxsplit=1)
            if len(parts) == 2 and all(parts):
                accounts.append((parts[0].strip(), parts[1].strip()))

    unique = {uid: (uid, pwd) for uid, pwd in accounts}
    return list(unique.values())


def normalize_brand(msg: str) -> str:
    return (
        msg.replace("XNF LIVE", "HAMMAD PAPA")
        .replace("XNF", "HAMMAD PAPA")
        .replace("JNL CRAFTS", "HAMMAD PAPA")
    )


init_app_state()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/health")
def api_health():
    return jsonify({"ok": True, "service": "jnl-crafts-web"})


@app.route("/api/state")
def api_state():
    uid = get_user_id()
    with dbconn() as db:
        cnt = db.execute(
            "SELECT COUNT(*) total, "
            "COALESCE(SUM(status='idle'),0) idle, "
            "COALESCE(SUM(status='online'),0) playing, "
            "COALESCE(SUM(status='offline'),0) offline "
            "FROM bot_accounts WHERE user_id=?",
            (uid,),
        ).fetchone()
        latest = db.execute(
            "SELECT id,map_code,code_type,match_time,delay,rounds,concurrency,"
            "status,total_bots,joined,points,started_at,stopped_at,error "
            "FROM match_runs WHERE user_id=? ORDER BY id DESC LIMIT 1",
            (uid,),
        ).fetchone()
        log_rows = db.execute(
            "SELECT id,level,message,uid,created_at FROM bot_logs "
            "WHERE user_id=? ORDER BY id DESC LIMIT 80",
            (uid,),
        ).fetchall()
        hist_rows = db.execute(
            "SELECT id,map_code,code_type,status,joined,total_bots,rounds,points,started_at,stopped_at "
            "FROM match_runs WHERE user_id=? ORDER BY id DESC LIMIT 20",
            (uid,),
        ).fetchall()

    running = manager.is_running(uid)
    stopping = manager.is_stopping(uid)
    activity = manager.activity_counts(uid)

    logs = [
        {
            "id": r["id"],
            "level": str(r["level"] or "INFO").upper(),
            "message": normalize_brand(str(r["message"] or "")),
            "uid": r["uid"] or "",
            "time": str(r["created_at"] or "")[-8:],
            "created_at": r["created_at"],
        }
        for r in reversed(log_rows)
    ]

    return jsonify(
        {
            "running": running,
            "stopping": stopping,
            "likes": activity.get("likes", 0),
            "accounts": {
                "total": int(cnt["total"] or 0),
                "idle": int(cnt["idle"] or 0),
                "playing": int(cnt["playing"] or 0),
                "offline": int(cnt["offline"] or 0),
            },
            "latest_run": dict(latest) if latest else None,
            "logs": logs,
            "history": [dict(r) for r in hist_rows],
        }
    )


@app.route("/api/accounts")
def api_accounts():
    uid = get_user_id()
    with dbconn() as db:
        rows = db.execute(
            "SELECT id,uid,status,fail_streak,matches_joined,last_error,updated_at "
            "FROM bot_accounts WHERE user_id=? ORDER BY id LIMIT 500",
            (uid,),
        ).fetchall()
    return jsonify({"accounts": [dict(r) for r in rows]})


@app.route("/api/accounts/upload", methods=["POST"])
def api_accounts_upload():
    uid = get_user_id()
    if manager.is_running(uid):
        return jsonify({"ok": False, "error": "Stop the active session before modifying accounts."}), 409

    mode = "replace"
    raw = ""
    if request.files.get("file"):
        f = request.files["file"]
        raw = f.read().decode("utf-8-sig", errors="replace")
        mode = (request.form.get("mode") or "replace").strip().lower()
    else:
        payload = request.get_json(silent=True) or {}
        raw = str(payload.get("raw") or "")
        mode = str(payload.get("mode") or "replace").strip().lower()

    if not raw.strip():
        return jsonify({"ok": False, "error": "Empty account file or text."}), 400

    try:
        accounts = parse_accounts_text(raw)
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    if not accounts:
        return jsonify({"ok": False, "error": "No valid UID/password pairs found."}), 400

    stamp = now()
    with dbconn() as db:
        if mode != "append":
            db.execute("DELETE FROM bot_accounts WHERE user_id=?", (uid,))
            db.executemany(
                "INSERT INTO bot_accounts(user_id,uid,password,status,created_at,updated_at) "
                "VALUES(?,?,?,'idle',?,?)",
                [(uid, u, p, stamp, stamp) for u, p in accounts],
            )
        else:
            db.executemany(
                "INSERT INTO bot_accounts(user_id,uid,password,status,created_at,updated_at) "
                "VALUES(?,?,?,'idle',?,?) "
                "ON CONFLICT(user_id,uid) DO UPDATE SET password=excluded.password, "
                "status='idle', fail_streak=0, last_error=NULL, updated_at=excluded.updated_at",
                [(uid, u, p, stamp, stamp) for u, p in accounts],
            )
        total = db.execute("SELECT COUNT(*) FROM bot_accounts WHERE user_id=?", (uid,)).fetchone()[0]
        db.commit()

    return jsonify({"ok": True, "imported": len(accounts), "total": int(total), "mode": mode})


@app.route("/api/accounts/clear", methods=["POST"])
def api_accounts_clear():
    uid = get_user_id()
    if manager.is_running(uid):
        return jsonify({"ok": False, "error": "Stop the active session first."}), 409
    with dbconn() as db:
        db.execute("DELETE FROM bot_accounts WHERE user_id=?", (uid,))
        db.commit()
    return jsonify({"ok": True})


@app.route("/api/run/start", methods=["POST"])
def api_run_start():
    uid = get_user_id()
    if manager.is_running(uid):
        return jsonify({"ok": False, "error": "A session is already running."}), 409

    payload = request.get_json(silent=True) or {}
    try:
        map_id, kind = parse_map_code(str(payload.get("map_code") or ""))
        match_time = float(payload.get("match_time", 150))
        delay = float(payload.get("delay", 3))
        rounds = int(payload.get("rounds", 1))
        concurrency = int(payload.get("concurrency", 100))
    except Exception as exc:
        return jsonify({"ok": False, "error": f"Invalid settings: {exc}"}), 400

    match_time = max(10.0, min(86400.0, match_time))
    delay = max(0.0, min(86400.0, delay))
    rounds = max(1, min(999999999, rounds))
    concurrency = max(1, min(1000, concurrency))

    with dbconn() as db:
        rows = db.execute("SELECT * FROM bot_accounts WHERE user_id=? ORDER BY id", (uid,)).fetchall()
        if not rows:
            return jsonify({"ok": False, "error": "Import accounts first before starting."}), 400
        stamp = now()
        db.execute(
            "UPDATE bot_accounts SET status='idle',fail_streak=0,last_error=NULL WHERE user_id=?",
            (uid,),
        )
        cur = db.execute(
            "INSERT INTO match_runs(user_id,map_code,code_type,match_time,delay,rounds,concurrency,"
            "status,total_bots,started_at) VALUES(?,?,?,?,?,?,?,'starting',?,?)",
            (uid, map_id, kind, match_time, delay, rounds, concurrency, len(rows), stamp),
        )
        run_id = int(cur.lastrowid)
        db.commit()

    accounts = [dict(r) for r in rows]
    like_url = os.environ.get("LIKE_API_URL", "https://clientbp.freefireind.in/SendWorkshopLike").strip()
    try:
        manager.start(
            run_id=run_id,
            user_id=uid,
            accounts=accounts,
            map_code=map_id,
            match_time=match_time,
            delay=delay,
            rounds=rounds,
            concurrency=concurrency,
            like_api_url=like_url,
        )
    except Exception as exc:
        with dbconn() as db:
            db.execute(
                "UPDATE match_runs SET status='failed',stopped_at=?,error=? WHERE id=?",
                (now(), str(exc), run_id),
            )
            db.commit()
        return jsonify({"ok": False, "error": f"Could not start: {exc}"}), 500

    return jsonify(
        {
            "ok": True,
            "run_id": run_id,
            "map_code": map_id,
            "kind": kind,
            "total_bots": len(accounts),
        }
    )


@app.route("/api/run/stop", methods=["POST"])
def api_run_stop():
    uid = get_user_id()
    stopped = manager.stop(uid, wait=4)
    return jsonify({"ok": True, "stopped": stopped})


@app.route("/api/logs/clear", methods=["POST"])
def api_logs_clear():
    uid = get_user_id()
    with dbconn() as db:
        db.execute("DELETE FROM bot_logs WHERE user_id=?", (uid,))
        db.commit()
    return jsonify({"ok": True})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, threaded=True)
