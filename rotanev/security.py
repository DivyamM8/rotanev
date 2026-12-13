"""Web-layer security controls.

* Security headers on every response, including a Content-Security-Policy
  that only runs scripts served by Rotanev or carrying the per-request nonce.
* Sign-in throttling per client address (see LoginThrottle).
* Idle and absolute session timeouts, and sessions bound to the client.
* A request size cap for everything except the streamed evidence upload.
* Password rules shared by every place a password is set.
"""
import hashlib
import secrets
import threading
import time
from collections import deque

from flask import Flask, flash, g, redirect, request, session, url_for
from flask_login import current_user, logout_user
from werkzeug.security import generate_password_hash

# Endpoints whose body is streamed evidence and must not hit the request cap.
STREAMED_ENDPOINTS = {"evidence.upload"}

# Map tiles are the only third-party resource, loaded by the browser.
TILE_HOST = "https://tile.openstreetmap.org"

MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 256
# A short list of passwords that pass the length rule but are guessed first.
COMMON_PASSWORDS = {
    "password123", "password1234", "1234567890", "12345678910", "qwertyuiop",
    "administrator", "letmein123", "welcome123", "changeme123", "iloveyou123",
    "passw0rd123", "qwerty12345", "abc1234567", "rotanev123", "investigator",
}


def password_problem(password: str, username: str = "") -> str | None:
    """Why a new password is not acceptable, or None if it is."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"Password must be at most {MAX_PASSWORD_LENGTH} characters."
    lowered = password.lower()
    if username and username.lower() in lowered:
        return "Password must not contain the username."
    if lowered in COMMON_PASSWORDS or len(set(password)) < 4:
        return "Password is too easy to guess. Choose a longer or less common one."
    return None


_dummy_hash: str | None = None


def dummy_password_check(password: str) -> None:
    """Spend the same time as a real check when the username does not exist,
    so response times do not reveal which usernames are valid."""
    global _dummy_hash
    from werkzeug.security import check_password_hash

    if _dummy_hash is None:
        _dummy_hash = generate_password_hash(secrets.token_hex(16))
    check_password_hash(_dummy_hash, password)


class LoginThrottle:
    """Counts failed sign-ins per client address in a sliding window.

    Kept in memory: Rotanev runs as a single process, and a restart only
    resets the counters (per-account lockout is stored in the database).
    """

    def __init__(self, limit: int, window_seconds: int):
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> deque:
        hits = self._hits.setdefault(key, deque())
        while hits and hits[0] <= now - self.window:
            hits.popleft()
        return hits

    def blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._recent(key, time.monotonic())) >= self.limit

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._recent(key, now).append(now)
            if len(self._hits) > 10_000:  # forget idle addresses
                for k in [k for k, v in self._hits.items() if not v]:
                    del self._hits[k]

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


def _csp(nonce: str) -> str:
    return "; ".join([
        "default-src 'self'",
        f"script-src 'self' 'nonce-{nonce}'",
        "style-src 'self'",
        f"img-src 'self' data: {TILE_HOST}",
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ])


def client_fingerprint() -> str:
    """Address and browser of the current request. A session is bound to the
    one it signed in from: a stolen cookie replayed from elsewhere is dropped.
    (Flask-Login's own "strong" mode does not do this for permanent sessions.)"""
    raw = f"{request.remote_addr}|{request.headers.get('User-Agent', '')}"
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def init_app(app: Flask) -> None:
    app.extensions["login_throttle"] = LoginThrottle(
        app.config["LOGIN_THROTTLE_LIMIT"], app.config["LOGIN_THROTTLE_WINDOW"])

    @app.before_request
    def _prepare():
        g.csp_nonce = secrets.token_urlsafe(16)
        if request.endpoint not in STREAMED_ENDPOINTS:
            request.max_content_length = app.config["MAX_REQUEST_BYTES"]

    @app.before_request
    def _session_timeouts():
        if request.endpoint == "static" or not current_user.is_authenticated:
            return None
        if session.get("client") != client_fingerprint():
            logout_user()
            session.clear()
            flash("Your session was ended because it was used from a different browser or network. "
                  "Please sign in again.", "warning")
            return redirect(url_for("auth.login"))
        now = int(time.time())
        idle = now - session.get("last_seen", now)
        age = now - session.get("signed_in_at", now)
        if idle > app.config["SESSION_IDLE_MINUTES"] * 60 or age > app.config["SESSION_MAX_HOURS"] * 3600:
            logout_user()
            session.clear()
            flash("Your session expired. Please sign in again.", "warning")
            return redirect(url_for("auth.login", next=request.full_path if request.method == "GET" else None))
        session["last_seen"] = now
        return None

    @app.context_processor
    def _nonce():
        return {"csp_nonce": g.get("csp_nonce", "")}

    @app.after_request
    def _headers(response):
        h = response.headers
        # setdefault: views with stricter rules (the evidence viewer) keep theirs
        h.setdefault("Content-Security-Policy", _csp(g.get("csp_nonce", "")))
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        # same-origin: no Referer to the tile server, but Flask-WTF's HTTPS
        # CSRF check still gets one on our own forms
        h.setdefault("Referrer-Policy", "same-origin")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        # credentialless (not require-corp) so the map's tile images still load
        h.setdefault("Cross-Origin-Embedder-Policy", "credentialless")
        h.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        if app.config["HTTPS"]:
            h.setdefault("Strict-Transport-Security", "max-age=31536000")
        if request.endpoint != "static":
            # evidence details and files must not linger in shared caches
            h["Cache-Control"] = "no-store"
        return response
