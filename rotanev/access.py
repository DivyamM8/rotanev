"""Authorisation helpers shared by the blueprints."""
from functools import wraps

from flask import abort
from flask_login import current_user, login_required

from .extensions import db
from .models import Case


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)

    return wrapper


def get_case_or_403(case_id: int) -> Case:
    """Load a case the current user may see: admins see all, investigators
    only the cases they are assigned to."""
    case = db.session.get(Case, case_id) or abort(404)
    if not case.can_access(current_user):
        abort(403)
    return case


def require_open(case: Case) -> None:
    """Closed cases are frozen: no new evidence, notes or edits."""
    if not case.is_open:
        abort(403, description="Case is closed")
