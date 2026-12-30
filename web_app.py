#!/usr/bin/env python3
"""JNL CRAFTS — Web Control Center (Railway-ready Flask server)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import sys
import time
from functools import wraps
from pathlib import Path

from flask import Flask, Response, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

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
from follow_runner import FollowManager  # noqa: E402
from gen_runner import GenManager, get_proxy_count, reload_proxies  # noqa: E402
from runner import RunnerManager  # noqa: E402

DATA_DIR = Path(os.environ.get("JNL_DATA_DIR", str(WEB / "instance"))).expanduser()
DB_PATH = DATA_DIR / "jnlnalso.db"
LEGACY_DB_PATH = DATA_DIR / "xnfcrafts.db"
DEFAULT_ACCESS_KEY_DIGEST = "e1187343a32f74c72369606c1986fbdd0609550ff9a52b7d492d8b7cec7de0ae"

app = Flask(__name__, template_folder=str(ROOT / "templates"))
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB upload limit


def _load_secret_key() -> str:
    env_key = os.environ.get("JNL_SECRET_KEY", "").strip()
    if env_key:
        return env_key
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    key_file = DATA_DIR / ".secret_key"
    if key_file.exists():
        saved = key_file.read_text(encoding="utf-8").strip()
        if saved:
            return saved
    generated = secrets.token_hex(32)
    key_file.write_text(generated, encoding="utf-8")
    return generated


app.secret_key = _load_secret_key()

manager = RunnerManager()
follow_manager = FollowManager()
gen_manager = GenManager()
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
    if session.get("user_id"):
        return int(session["user_id"])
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


@app.before_request
def _auth_gate():
    open_paths = {"/login", "/signup", "/api/login", "/api/signup", "/api/health"}
    if request.path in open_paths or request.path.startswith("/static/"):
        return None
    if session.get("user_id"):
        return None
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "error": "Authentication required"}), 401
    return redirect(url_for("login_page"))


@app.route("/login")
@app.route("/signup")
def login_page():
    if session.get("user_id"):
        return redirect(url_for("index"))
    mode = "signup" if request.path == "/signup" else "login"
    return render_template("login.html", initial_mode=mode)


@app.route("/api/signup", methods=["POST"])
def api_signup():
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username") or "").strip()
    email = str(payload.get("email") or "").strip() or None
    password = str(payload.get("password") or "")

    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        return jsonify({"ok": False, "error": "Username must be 3-32 chars (letters, numbers, _ . -)."}), 400
    if len(password) < 4:
        return jsonify({"ok": False, "error": "Password must be at least 4 characters."}), 400

    stamp = now()
    with dbconn() as db:
        existing = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
        if existing:
            return jsonify({"ok": False, "error": "Username already exists."}), 409
        if email:
            existing_email = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
            if existing_email:
                return jsonify({"ok": False, "error": "Email already registered."}), 409
        cur = db.execute(
            "INSERT INTO users(username,email,password_hash,role,status,created_at,last_login) "
            "VALUES(?,?,?,'user','approved',?,?)",
            (username, email, generate_password_hash(password), stamp, stamp),
        )
        new_id = int(cur.lastrowid)
        db.commit()

    session["user_id"] = new_id
    session["username"] = username
    session.permanent = True
    return jsonify({"ok": True, "username": username})


@app.route("/api/login", methods=["POST"])
def api_login():
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")
    if not username or not password:
        return jsonify({"ok": False, "error": "Username and password are required."}), 400

    with dbconn() as db:
        row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not row or not check_password_hash(row["password_hash"], password):
            return jsonify({"ok": False, "error": "Invalid username or password."}), 401
        if row["status"] != "approved":
            return jsonify({"ok": False, "error": f"Account status: {row['status']}."}), 403
        db.execute("UPDATE users SET last_login=? WHERE id=?", (now(), row["id"]))
        db.commit()

    session["user_id"] = int(row["id"])
    session["username"] = row["username"]
    session.permanent = True
    return jsonify({"ok": True, "username": row["username"]})


@app.route("/logout")
def logout_page():
    session.clear()
    return redirect(url_for("login_page"))


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify({"ok": True})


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
            "status,total_bots,joined,points,follow_target_uid,follow_after_matches,"
            "follows_sent,follows_failed,started_at,stopped_at,error "
            "FROM match_runs WHERE user_id=? ORDER BY id DESC LIMIT 1",
            (uid,),
        ).fetchone()
        log_rows = db.execute(
            "SELECT id,level,message,created_at FROM bot_logs "
            "WHERE user_id=? ORDER BY id DESC LIMIT 80",
            (uid,),
        ).fetchall()
        hist_rows = db.execute(
            "SELECT id,map_code,code_type,status,joined,total_bots,rounds,points,"
            "follow_target_uid,follow_after_matches,follows_sent,follows_failed,"
            "started_at,stopped_at "
            "FROM match_runs WHERE user_id=? ORDER BY id DESC LIMIT 20",
            (uid,),
        ).fetchall()
        follow_latest = db.execute(
            "SELECT id,target_uid,action,region,concurrency,status,total_accounts,"
            "processed,succeeded,failed,started_at,stopped_at,error "
            "FROM follow_runs WHERE user_id=? ORDER BY id DESC LIMIT 1",
            (uid,),
        ).fetchone()
        follow_hist = db.execute(
            "SELECT id,target_uid,action,region,status,total_accounts,processed,"
            "succeeded,failed,started_at,stopped_at "
            "FROM follow_runs WHERE user_id=? ORDER BY id DESC LIMIT 20",
            (uid,),
        ).fetchall()
        gen_latest = db.execute(
            "SELECT id,count,region,prefix,mode,workers,status,created,failed,"
            "started_at,stopped_at,error "
            "FROM gen_runs WHERE user_id=? ORDER BY id DESC LIMIT 1",
            (uid,),
        ).fetchone()
        gen_hist = db.execute(
            "SELECT id,count,region,prefix,mode,status,created,failed,started_at,stopped_at "
            "FROM gen_runs WHERE user_id=? ORDER BY id DESC LIMIT 20",
            (uid,),
        ).fetchall()

    running = manager.is_running(uid)
    stopping = manager.is_stopping(uid)
    follow_running = follow_manager.is_running(uid)
    follow_stopping = follow_manager.is_stopping(uid)
    gen_running = gen_manager.is_running(uid)
    gen_stopping = gen_manager.is_stopping(uid)
    activity = manager.activity_counts(uid)

    logs = [
        {
            "id": r["id"],
            "level": str(r["level"] or "INFO").upper(),
            "message": normalize_brand(str(r["message"] or "")),
            "time": str(r["created_at"] or "")[-8:],
            "created_at": r["created_at"],
        }
        for r in reversed(log_rows)
    ]

    return jsonify(
        {
            "username": session.get("username", "OPERATOR"),
            "running": running,
            "stopping": stopping,
            "likes": activity.get("likes", 0),
            "follows": activity.get("follows", 0),
            "follows_failed": activity.get("follows_failed", 0),
            "accounts": {
                "total": int(cnt["total"] or 0),
                "idle": int(cnt["idle"] or 0),
                "playing": int(cnt["playing"] or 0),
                "offline": int(cnt["offline"] or 0),
            },
            "latest_run": dict(latest) if latest else None,
            "logs": logs,
            "history": [dict(r) for r in hist_rows],
            "follow": {
                "running": follow_running,
                "stopping": follow_stopping,
                "latest_run": dict(follow_latest) if follow_latest else None,
                "history": [dict(r) for r in follow_hist],
            },
            "gen": {
                "running": gen_running,
                "stopping": gen_stopping,
                "proxy_count": get_proxy_count(),
                "latest_run": dict(gen_latest) if gen_latest else None,
                "history": [dict(r) for r in gen_hist],
            },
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
    if manager.is_running(uid) or follow_manager.is_running(uid):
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
    if manager.is_running(uid) or follow_manager.is_running(uid):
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
        raw_follow_uid = str(payload.get("follow_target_uid") or "0").strip() or "0"
        if not raw_follow_uid.isdigit():
            raise ValueError("Follow Target UID must be numeric (0 to disable).")
        follow_target_uid = int(raw_follow_uid)
        follow_after_matches = int(payload.get("follow_after_matches", 3))
        if follow_after_matches < 0:
            raise ValueError("Follow After Matches must be >= 0.")
    except Exception as exc:
        return jsonify({"ok": False, "error": f"Invalid settings: {exc}"}), 400

    match_time = max(10.0, min(86400.0, match_time))
    delay = max(0.0, min(86400.0, delay))
    rounds = max(1, min(999999999, rounds))
    concurrency = max(1, min(1000, concurrency))
    follow_after_matches = max(0, min(100000, follow_after_matches))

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
            "follow_target_uid,follow_after_matches,status,total_bots,started_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,'starting',?,?)",
            (
                uid, map_id, kind, match_time, delay, rounds, concurrency,
                follow_target_uid, follow_after_matches, len(rows), stamp,
            ),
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
            follow_target_uid=follow_target_uid,
            follow_after_matches=follow_after_matches,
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
            "follow_target_uid": follow_target_uid,
            "follow_after_matches": follow_after_matches,
        }
    )


@app.route("/api/run/stop", methods=["POST"])
def api_run_stop():
    uid = get_user_id()
    stopped = manager.stop(uid, wait=4)
    return jsonify({"ok": True, "stopped": stopped})


@app.route("/api/follow/start", methods=["POST"])
def api_follow_start():
    uid = get_user_id()
    if follow_manager.is_running(uid):
        return jsonify({"ok": False, "error": "A Craftland Follow wave is already running."}), 409

    payload = request.get_json(silent=True) or {}
    raw_target = str(payload.get("target_uid") or "").strip()
    if not raw_target.isdigit() or int(raw_target) <= 0:
        return jsonify({"ok": False, "error": "Enter a valid numeric Target UID."}), 400
    target_uid = int(raw_target)

    action = str(payload.get("action") or "follow").strip().lower()
    if action != "follow":
        return jsonify({"ok": False, "error": "Only follow is supported (STORMY-FX parity)."}), 400

    region = "IND"

    try:
        concurrency = int(payload.get("concurrency", 20))
    except (TypeError, ValueError):
        concurrency = 20
    concurrency = max(1, min(200, concurrency))

    with dbconn() as db:
        rows = db.execute("SELECT * FROM bot_accounts WHERE user_id=? ORDER BY id", (uid,)).fetchall()
        if not rows:
            return jsonify({"ok": False, "error": "Import accounts first before starting Follow."}), 400
        stamp = now()
        cur = db.execute(
            "INSERT INTO follow_runs(user_id,target_uid,action,region,concurrency,"
            "status,total_accounts,started_at) VALUES(?,?,?,?,?,'running',?,?)",
            (uid, str(target_uid), action, region, concurrency, len(rows), stamp),
        )
        run_id = int(cur.lastrowid)
        db.commit()

    accounts = [dict(r) for r in rows]
    try:
        follow_manager.start(
            run_id=run_id,
            user_id=uid,
            accounts=accounts,
            target_uid=target_uid,
            action=action,
            region=region,
            concurrency=concurrency,
        )
    except Exception as exc:
        with dbconn() as db:
            db.execute(
                "UPDATE follow_runs SET status='failed',stopped_at=?,error=? WHERE id=?",
                (now(), str(exc), run_id),
            )
            db.commit()
        return jsonify({"ok": False, "error": f"Could not start follow wave: {exc}"}), 500

    return jsonify(
        {
            "ok": True,
            "run_id": run_id,
            "target_uid": str(target_uid),
            "action": action,
            "region": region,
            "total_accounts": len(accounts),
        }
    )


@app.route("/api/follow/stop", methods=["POST"])
def api_follow_stop():
    uid = get_user_id()
    stopped = follow_manager.stop(uid, wait=4)
    return jsonify({"ok": True, "stopped": stopped})


@app.route("/api/gen/start", methods=["POST"])
def api_gen_start():
    uid = get_user_id()
    if gen_manager.is_running(uid):
        return jsonify({"ok": False, "error": "A generator wave is already running."}), 409

    payload = request.get_json(silent=True) or {}
    try:
        count = int(payload.get("count", 10))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Enter a valid account count."}), 400
    count = max(1, min(5000, count))

    mode = str(payload.get("mode") or "turbo").strip().lower()
    if mode not in ("safe", "balanced", "fast", "turbo"):
        mode = "turbo"

    prefix = re.sub(r"[^A-Za-z0-9_]", "", str(payload.get("prefix") or "HPXM").strip()) or "HPXM"
    region = "IND"  # IND server only
    active_mode = bool(payload.get("active_mode", True))

    try:
        workers = int(payload.get("workers") or 0) or None
    except (TypeError, ValueError):
        workers = None
    if workers is not None:
        workers = max(1, min(100, workers))

    stamp = now()
    with dbconn() as db:
        cur = db.execute(
            "INSERT INTO gen_runs(user_id,count,region,prefix,mode,workers,status,started_at) "
            "VALUES(?,?,?,?,?,?,'running',?)",
            (uid, count, region, prefix, mode, workers or 0, stamp),
        )
        run_id = int(cur.lastrowid)
        db.commit()

    try:
        gen_manager.start(
            run_id=run_id,
            user_id=uid,
            count=count,
            mode=mode,
            workers=workers,
            prefix=prefix,
            region=region,
            active_mode=active_mode,
        )
    except Exception as exc:
        with dbconn() as db:
            db.execute(
                "UPDATE gen_runs SET status='failed',stopped_at=?,error=? WHERE id=?",
                (now(), str(exc), run_id),
            )
            db.commit()
        return jsonify({"ok": False, "error": f"Could not start generator: {exc}"}), 500

    return jsonify(
        {
            "ok": True,
            "run_id": run_id,
            "count": count,
            "region": region,
            "prefix": prefix,
            "mode": mode,
            "proxy_count": get_proxy_count(),
        }
    )


@app.route("/api/gen/stop", methods=["POST"])
def api_gen_stop():
    uid = get_user_id()
    stopped = gen_manager.stop(uid, wait=4)
    return jsonify({"ok": True, "stopped": stopped})


@app.route("/api/gen/download")
def api_gen_download():
    uid = get_user_id()
    fmt = (request.args.get("format") or "json").strip().lower()
    run_id = request.args.get("run_id")
    with dbconn() as db:
        if run_id and str(run_id).isdigit():
            row = db.execute(
                "SELECT id,accounts_json FROM gen_runs WHERE id=? AND user_id=?",
                (int(run_id), uid),
            ).fetchone()
        else:
            row = db.execute(
                "SELECT id,accounts_json FROM gen_runs WHERE user_id=? ORDER BY id DESC LIMIT 1",
                (uid,),
            ).fetchone()
    if not row or not row["accounts_json"]:
        return jsonify({"ok": False, "error": "No generated accounts found yet."}), 404
    try:
        accs = json.loads(row["accounts_json"])
    except Exception:
        accs = []
    if fmt == "txt":
        lines = [f"{a.get('uid')}:{a.get('password')}" for a in accs if a.get("uid") and a.get("password")]
        return Response(
            "\n".join(lines) + ("\n" if lines else ""),
            mimetype="text/plain",
            headers={"Content-Disposition": f"attachment; filename=HPXM_IND_gen_{row['id']}.txt"},
        )
    return Response(
        json.dumps(accs, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename=HPXM_IND_gen_{row['id']}.json"},
    )


@app.route("/api/gen/proxies", methods=["POST"])
def api_gen_proxies():
    payload = request.get_json(silent=True) or {}
    raw = str(payload.get("raw") or "").strip()
    if not raw:
        return jsonify({"ok": False, "error": "Proxy list cannot be empty."}), 400
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        return jsonify({"ok": False, "error": "No valid proxy lines found."}), 400
    text = "\n".join(lines) + "\n"
    (ROOT / "proxies.txt").write_text(text, encoding="utf-8")
    (WEB / "ind_proxies.txt").write_text(text, encoding="utf-8")
    cnt = reload_proxies()
    try:
        import protocol
        protocol.reload_proxy_pool()
    except Exception:
        pass
    try:
        from stormy_follow import proxy_pool
        proxy_pool.reload()
    except Exception:
        pass
    return jsonify({"ok": True, "proxy_count": cnt})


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
