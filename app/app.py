"""Simplified Webmail used as the target application of the DevSecOps platform."""
import hmac
import logging
import os
import secrets
import sqlite3
import time
from functools import wraps
from urllib.parse import urlparse

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from werkzeug.security import check_password_hash, generate_password_hash

import telemetry as tm

log = logging.getLogger("webmail")

DEMO_USERS = {
    # Demo accounts; passwords can be overridden through the environment
    "alice": os.environ.get("ALICE_PASSWORD", "alice-demo"),
    "bob": os.environ.get("BOB_PASSWORD", "bob-demo"),
}

PAGE_SIZE = 50

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS emails (
    id INTEGER PRIMARY KEY,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    sent_at REAL NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_emails_recipient ON emails (recipient, sent_at);
CREATE INDEX IF NOT EXISTS idx_emails_sender ON emails (sender, sent_at);
"""


# ------------------------------------------------------------------ database
def get_db():
    if "db" not in g:
        # Wait up to 15 s for the write lock instead of failing after 5 s
        g.db = sqlite3.connect(g.db_path, timeout=15)
        g.db.row_factory = sqlite3.Row
    return g.db


def init_db(db_path):
    conn = sqlite3.connect(db_path)
    # WAL: readers never block on the writer (found by the k6 load test:
    # "database is locked" errors with 50 concurrent users)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        for name, pwd in DEMO_USERS.items():
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (name, generate_password_hash(pwd)),
            )
        conn.execute(
            "INSERT INTO emails (sender, recipient, subject, body, sent_at)"
            " VALUES (?, ?, ?, ?, ?)",
            ("bob", "alice", "Welcome", "Hi Alice, welcome to Webmail!",
             time.time()),
        )
    conn.commit()
    conn.close()


# ------------------------------------------------------------------ helpers
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf", "")
    if not expected or not hmac.compare_digest(sent, expected):
        abort(400, "Invalid CSRF token")


def safe_next(target):
    # Only allow local paths (prevents open redirect, incl. //host and /\host)
    if not target or "\\" in target:
        return url_for("inbox")
    parts = urlparse(target)
    if parts.scheme or parts.netloc or not target.startswith("/"):
        return url_for("inbox")
    return target


# ------------------------------------------------------------------ app
def create_app(config=None):
    tm.setup_logging()
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DB_PATH=os.environ.get("DB_PATH", "/data/webmail.db"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=1024 * 1024,
    )
    if config:
        app.config.update(config)
    init_db(app.config["DB_PATH"])
    tm.setup_tracing(app)
    app.jinja_env.globals["csrf_token"] = csrf_token
    app.jinja_env.filters["datetime"] = lambda ts: time.strftime(
        "%Y-%m-%d %H:%M", time.localtime(ts)
    )

    @app.before_request
    def before():
        g.start = time.perf_counter()
        g.db_path = app.config["DB_PATH"]

    @app.after_request
    def after(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; "
            "base-uri 'self'; object-src 'none'"
        )
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        if "user" in session:
            response.headers["Cache-Control"] = "no-store"
        if request.path in ("/metrics", "/health"):
            return response
        endpoint = request.url_rule.rule if request.url_rule else "unmatched"
        duration = time.perf_counter() - g.get("start", time.perf_counter())
        status = response.status_code
        tm.REQUEST_COUNT.inc()
        tm.REQUEST_LATENCY.labels(request.method, endpoint).observe(duration)
        tm.REQUEST_BY_STATUS.labels(endpoint, f"{status // 100}xx").inc()
        if status >= 500:
            tm.REQUEST_ERRORS.labels(endpoint).inc()
        tm.log_event(
            log, "request",
            method=request.method, path=request.path, endpoint=endpoint,
            status=status, duration_ms=round(duration * 1000, 2),
            ip=request.remote_addr, user=session.get("user"),
        )
        return response

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.errorhandler(500)
    def server_error(err):
        log.exception("unhandled error")
        return "Internal Server Error", 500

    # -------------------------------------------------------------- routes
    @app.route("/")
    def home():
        return redirect(url_for("inbox" if "user" in session else "login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            check_csrf()
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            row = get_db().cursor().execute(
                "SELECT password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if row and check_password_hash(row["password_hash"], password):
                session.clear()
                session["user"] = username
                tm.LOGIN_ATTEMPTS.labels("success").inc()
                tm.ACTIVE_SESSIONS.inc()
                tm.log_event(log, "login_success", user=username,
                             ip=request.remote_addr)
                # Validated by safe_next(): local paths only
                return redirect(safe_next(request.args.get("next")))  # nosemgrep: python.flask.security.open-redirect.open-redirect
            tm.LOGIN_ATTEMPTS.labels("failure").inc()
            tm.log_event(log, "login_failure", logging.WARNING,
                         user=username, ip=request.remote_addr)
            flash("Invalid username or password")
            return render_template("login.html"), 401
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        check_csrf()
        tm.log_event(log, "logout", user=session["user"])
        session.clear()
        tm.ACTIVE_SESSIONS.dec()
        return redirect(url_for("login"))

    def mailbox(where, params, folder, query=None):
        """Render one page of a folder (pagination keeps latency flat)."""
        try:
            page = max(1, int(request.args.get("page", 1)))
        except ValueError:
            page = 1
        db = get_db()
        # `where` is one of the constant strings below, never user input
        total = db.cursor().execute(
            f"SELECT COUNT(*) FROM emails WHERE {where}", params  # nosemgrep
        ).fetchone()[0]
        emails = db.cursor().execute(
            f"SELECT * FROM emails WHERE {where}"  # nosemgrep
            " ORDER BY sent_at DESC LIMIT ? OFFSET ?",
            (*params, PAGE_SIZE, (page - 1) * PAGE_SIZE),
        ).fetchall()
        pages = max(1, -(-total // PAGE_SIZE))
        return render_template("mailbox.html", emails=emails, folder=folder,
                               query=query, page=page, pages=pages,
                               total=total)

    @app.route("/inbox")
    @login_required
    def inbox():
        return mailbox("recipient = ?", (session["user"],), "Inbox")

    @app.route("/sent")
    @login_required
    def sent():
        return mailbox("sender = ?", (session["user"],), "Sent")

    @app.route("/email/<int:email_id>")
    @login_required
    def read_email(email_id):
        db = get_db()
        user = session["user"]
        # Access control: only sender or recipient may read (prevents IDOR)
        email = db.cursor().execute(
            "SELECT * FROM emails WHERE id = ? AND (recipient = ? OR sender = ?)",
            (email_id, user, user),
        ).fetchone()
        if email is None:
            abort(404)
        if email["recipient"] == user and not email["is_read"]:
            db.cursor().execute("UPDATE emails SET is_read = 1 WHERE id = ?",
                       (email_id,))
            db.commit()
        return render_template("email.html", email=email)

    @app.route("/compose", methods=["GET", "POST"])
    @login_required
    def compose():
        if request.method == "POST":
            check_csrf()
            to = request.form.get("to", "").strip()
            subject = request.form.get("subject", "").strip()[:200]
            body = request.form.get("body", "")[:10000]
            db = get_db()
            exists = db.cursor().execute("SELECT 1 FROM users WHERE username = ?",
                                (to,)).fetchone()
            if not exists:
                flash("Unknown recipient")
                return render_template("compose.html"), 400
            db.cursor().execute(
                "INSERT INTO emails (sender, recipient, subject, body, sent_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (session["user"], to, subject or "(no subject)", body,
                 time.time()),
            )
            db.commit()
            tm.EMAILS_SENT.inc()
            tm.log_event(log, "email_sent", sender=session["user"],
                         recipient=to)
            flash("Message sent")
            return redirect(url_for("sent"))
        return render_template("compose.html")

    @app.route("/search")
    @login_required
    def search():
        q = request.args.get("q", "")[:100]
        tm.SEARCHES.inc()
        like = f"%{q}%"
        return mailbox("recipient = ? AND (subject LIKE ? OR body LIKE ?)",
                       (session["user"], like, like), "Search", q)

    @app.route("/health")
    def health():
        get_db().cursor().execute("SELECT 1")
        return {"status": "ok"}

    @app.route("/metrics")
    def metrics():
        return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)

    return app


if __name__ == "__main__":
    # Local development only; the container runs gunicorn (see Dockerfile)
    create_app().run(port=5000)
