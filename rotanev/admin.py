from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import select

from .access import admin_required
from .extensions import db
from .models import ROLES, User
from .security import password_problem
from .utils import utcnow
from .services import checkpoint, custody

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/users")
@admin_required
def users():
    all_users = db.session.scalars(select(User).order_by(User.username)).all()
    return render_template("admin/users.html", users=all_users, roles=ROLES, now=utcnow())


@bp.route("/users/new", methods=["POST"])
@admin_required
def create_user():
    username = request.form.get("username", "").strip().lower()
    full_name = request.form.get("full_name", "").strip()
    role = request.form.get("role", "")
    password = request.form.get("password", "")

    error = None
    if not username or not full_name:
        error = "Username and full name are required."
    elif role not in ROLES:
        error = "Invalid role."
    elif problem := password_problem(password, username):
        error = problem
    elif db.session.scalar(select(User).where(User.username == username)):
        error = f"Username '{username}' is already taken."

    if error:
        flash(error, "danger")
    else:
        user = User(username=username, full_name=full_name, role=role)
        user.set_password(password)
        db.session.add(user)
        db.session.flush()
        custody.log_event("USER_CREATED", user=current_user,
                          details={"username": username, "role": role})
        db.session.commit()
        flash(f"User '{username}' created.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@admin_required
def toggle_user(user_id: int):
    user = db.get_or_404(User, user_id)
    if user.id == current_user.id:
        flash("You cannot disable your own account.", "danger")
    else:
        # Users are disabled, never deleted: custody records must keep
        # pointing at the real person who performed each action.
        user.active = not user.active
        if not user.active:
            user.rotate_session_token()  # end any session they still have open
        custody.log_event("USER_ENABLED" if user.active else "USER_DISABLED", user=current_user,
                          details={"username": user.username})
        db.session.commit()
        flash(f"User '{user.username}' {'enabled' if user.active else 'disabled'}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/reset-password", methods=["POST"])
@admin_required
def reset_password(user_id: int):
    user = db.get_or_404(User, user_id)
    password = request.form.get("password", "")
    if problem := password_problem(password, user.username):
        flash(problem, "danger")
    else:
        user.set_password(password)
        user.rotate_session_token()
        user.failed_logins, user.locked_until = 0, None
        custody.log_event("PASSWORD_RESET", user=current_user, details={"username": user.username})
        db.session.commit()
        flash(f"Password reset for '{user.username}'.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@admin_required
def unlock_user(user_id: int):
    user = db.get_or_404(User, user_id)
    user.failed_logins, user.locked_until = 0, None
    custody.log_event("USER_UNLOCKED", user=current_user, details={"username": user.username})
    db.session.commit()
    flash(f"User '{user.username}' unlocked.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/audit")
@admin_required
def audit_log():
    """System chain: logins, failed logins and user administration."""
    return render_template("admin/audit.html", events=custody.chain_events(None),
                           chain=custody.verify_chain(None))


@bp.route("/audit/checkpoint", methods=["POST"])
@admin_required
def audit_checkpoint():
    """Download a signed checkpoint of the system chain."""
    from .evidence import checkpoint_download

    document = checkpoint.issue(None, user=current_user)
    db.session.commit()
    return checkpoint_download(document)
