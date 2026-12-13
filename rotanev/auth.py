from urllib.parse import urlsplit

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import select

from .extensions import db
from .models import User
from .services import custody

bp = Blueprint("auth", __name__)

MIN_PASSWORD_LENGTH = 8


def _safe_next(target: str | None) -> str:
    """Only allow redirects back into this site (prevents open redirects)."""
    if target and not urlsplit(target).netloc and target.startswith("/"):
        return target
    return url_for("cases.dashboard")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("cases.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.session.scalar(select(User).where(User.username == username))
        if user and user.check_password(password):
            if not user.active:
                flash("This account is disabled. Contact an administrator.", "danger")
            else:
                login_user(user)
                custody.log_event("LOGIN", user=user)
                db.session.commit()
                return redirect(_safe_next(request.args.get("next")))
        else:
            custody.log_event("LOGIN_FAILED", actor="unknown", details={"username": username[:64]})
            db.session.commit()
            flash("Invalid username or password.", "danger")
    return render_template("auth/login.html")


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    custody.log_event("LOGOUT", user=current_user)
    db.session.commit()
    logout_user()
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
        elif len(new) < MIN_PASSWORD_LENGTH:
            flash(f"New password must be at least {MIN_PASSWORD_LENGTH} characters.", "danger")
        elif new != confirm:
            flash("New passwords do not match.", "danger")
        else:
            current_user.set_password(new)
            custody.log_event("PASSWORD_CHANGED", user=current_user)
            db.session.commit()
            flash("Password changed.", "success")
            return redirect(url_for("cases.dashboard"))
    return render_template("auth/change_password.html")
