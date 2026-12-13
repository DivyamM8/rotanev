import time
from datetime import timedelta
from urllib.parse import urlsplit

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import select

from .extensions import db
from .models import User
from .security import client_fingerprint, dummy_password_check, password_problem
from .services import custody
from .utils import utcnow

bp = Blueprint("auth", __name__)

# One message for every failed sign-in, so the page never reveals whether a
# username exists or an account is locked.
FAILED_MESSAGE = ("Invalid username or password. After {n} failed attempts an account "
                  "is locked for {m} minutes.")

def _safe_next(target: str | None) -> str:
    """Only allow redirects back into this site (prevents open redirects)."""
    if (target and target.startswith("/") and not target.startswith("//")
            and "\\" not in target and not urlsplit(target).netloc
            and not any(ord(c) < 32 for c in target)):
        return target
    return url_for("cases.dashboard")


def start_session(user: User) -> None:
    """Begin a fresh login session (nothing from before sign-in is kept)."""
    session.clear()
    login_user(user)
    session.permanent = True
    session["signed_in_at"] = session["last_seen"] = int(time.time())
    session["client"] = client_fingerprint()


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("cases.dashboard"))
    if request.method == "POST":
        cfg = current_app.config
        throttle = current_app.extensions["login_throttle"]
        client = request.remote_addr or "unknown"
        if throttle.blocked(client):
            flash("Too many failed sign-in attempts from this address. Try again later.", "danger")
            return render_template("auth/login.html"), 429

        username = request.form.get("username", "").strip()[:64]
        password = request.form.get("password", "")[:1024]
        user = db.session.scalar(select(User).where(User.username == username))
        now = utcnow()

        if user is None:
            dummy_password_check(password)
            ok = False
        elif user.is_locked(now):
            dummy_password_check(password)  # do not even test the password
            ok = False
        else:
            ok = user.check_password(password)

        if ok and not user.active:
            flash("This account is disabled. Contact an administrator.", "danger")
        elif ok:
            user.failed_logins, user.locked_until = 0, None
            start_session(user)
            custody.log_event("LOGIN", user=user)
            db.session.commit()
            return redirect(_safe_next(request.args.get("next")))
        else:
            throttle.record_failure(client)
            reason = "unknown user" if user is None else ("account locked" if user.is_locked(now) else "wrong password")
            custody.log_event("LOGIN_FAILED", actor="unknown", details={"username": username, "reason": reason})
            if user is not None and reason == "wrong password":
                user.failed_logins += 1
                if user.failed_logins >= cfg["LOGIN_MAX_FAILURES"]:
                    user.locked_until = now + timedelta(minutes=cfg["LOGIN_LOCKOUT_MINUTES"])
                    user.failed_logins = 0
                    custody.log_event("ACCOUNT_LOCKED", actor="system", details={
                        "username": user.username, "minutes": cfg["LOGIN_LOCKOUT_MINUTES"]})
            db.session.commit()
            flash(FAILED_MESSAGE.format(n=cfg["LOGIN_MAX_FAILURES"], m=cfg["LOGIN_LOCKOUT_MINUTES"]), "danger")
    return render_template("auth/login.html")


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    custody.log_event("LOGOUT", user=current_user)
    db.session.commit()
    logout_user()
    session.clear()
    flash("Signed out.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        if not current_user.check_password(current):
            flash("Current password is incorrect.", "danger")
        elif problem := password_problem(new, current_user.username):
            flash(problem, "danger")
        elif new != confirm:
            flash("New passwords do not match.", "danger")
        elif new == current:
            flash("The new password must be different from the current one.", "danger")
        else:
            current_user.set_password(new)
            current_user.rotate_session_token()  # signs out every other session
            custody.log_event("PASSWORD_CHANGED", user=current_user)
            db.session.commit()
            start_session(current_user._get_current_object())  # keep this one, with the new token
            flash("Password changed. Other sessions were signed out.", "success")
            return redirect(url_for("cases.dashboard"))
    return render_template("auth/change_password.html")
