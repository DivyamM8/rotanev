from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import select

from .access import get_case_or_403, require_open
from .extensions import db
from .models import CASE_CLOSED, CASE_OPEN, ROLE_INVESTIGATOR, Case, User
from .services import custody, metadata, timeline

bp = Blueprint("cases", __name__)


def _visible_cases():
    stmt = select(Case).order_by(Case.created_at.desc())
    if not current_user.is_admin:
        stmt = stmt.where(Case.investigators.any(User.id == current_user.id))
    return db.session.scalars(stmt).all()


@bp.route("/")
@login_required
def dashboard():
    return render_template("cases/dashboard.html", cases=_visible_cases())


@bp.route("/cases/new", methods=["GET", "POST"])
@login_required
def new_case():
    form = {"case_number": "", "title": "", "description": ""}
    if request.method == "POST":
        form = {k: request.form.get(k, "").strip() for k in form}
        if not form["case_number"] or not form["title"]:
            flash("Case number and title are required.", "danger")
        elif db.session.scalar(select(Case).where(Case.case_number == form["case_number"])):
            flash(f"Case number '{form['case_number']}' already exists.", "danger")
        else:
            case = Case(**form, created_by=current_user)
            case.investigators.append(current_user)
            db.session.add(case)
            db.session.flush()
            custody.log_event("CASE_OPENED", user=current_user, case=case, details=form)
            db.session.commit()
            flash(f"Case {case.case_number} opened.", "success")
            return redirect(url_for("cases.view_case", case_id=case.id))
    return render_template("cases/new.html", form=form)


@bp.route("/cases/<int:case_id>")
@login_required
def view_case(case_id: int):
    case = get_case_or_403(case_id)
    investigators = db.session.scalars(
        select(User).where(User.role == ROLE_INVESTIGATOR, User.active).order_by(User.full_name)
    ).all()
    return render_template("cases/view.html", case=case, all_investigators=investigators,
                           tools=metadata.tool_status(current_app.config))


@bp.route("/cases/<int:case_id>/edit", methods=["POST"])
@login_required
def edit_case(case_id: int):
    case = get_case_or_403(case_id)
    require_open(case)
    title = request.form.get("title", "").strip()
    if not title:
        flash("Title is required.", "danger")
    else:
        description = request.form.get("description", "").strip()
        changes = {}
        if title != case.title:
            changes["title"] = {"from": case.title, "to": title}
        if description != case.description:
            changes["description"] = {"from": case.description, "to": description}
        if changes:
            case.title, case.description = title, description
            custody.log_event("CASE_UPDATED", user=current_user, case=case, details=changes)
            db.session.commit()
        flash("Case details updated.", "success")
    return redirect(url_for("cases.view_case", case_id=case.id))


@bp.route("/cases/<int:case_id>/assign", methods=["POST"])
@login_required
def assign(case_id: int):
    if not current_user.is_admin:
        abort(403)
    case = get_case_or_403(case_id)
    selected = {int(x) for x in request.form.getlist("investigators")}
    users = db.session.scalars(select(User).where(User.id.in_(selected))).all() if selected else []
    # Admins never need an assignment to see a case; keep only investigators.
    before = sorted(u.username for u in case.investigators)
    case.investigators = [u for u in users if not u.is_admin]
    after = sorted(u.username for u in case.investigators)
    if before != after:
        custody.log_event("ASSIGNMENT_CHANGED", user=current_user, case=case,
                          details={"from": before, "to": after})
    db.session.commit()
    flash("Case assignments updated.", "success")
    return redirect(url_for("cases.view_case", case_id=case.id))


@bp.route("/cases/<int:case_id>/status", methods=["POST"])
@login_required
def set_status(case_id: int):
    case = get_case_or_403(case_id)
    target = request.form.get("status")
    if target not in (CASE_OPEN, CASE_CLOSED):
        abort(400)
    if target == CASE_OPEN and not current_user.is_admin:
        abort(403)  # only an admin may reopen a frozen case
    if case.status != target:
        case.status = target
        custody.log_event("CASE_REOPENED" if target == CASE_OPEN else "CASE_CLOSED",
                          user=current_user, case=case)
        db.session.commit()
    flash(f"Case {case.case_number} {'reopened' if target == CASE_OPEN else 'closed'}.", "success")
    return redirect(url_for("cases.view_case", case_id=case.id))


@bp.route("/cases/<int:case_id>/map")
@login_required
def case_map(case_id: int):
    case = get_case_or_403(case_id)
    points = []
    for item in case.evidence:
        if not item.has_gps:
            continue
        points.append({
            "id": item.id, "label": item.label, "filename": item.original_filename,
            "lat": item.gps_lat, "lon": item.gps_lon, "alt": item.gps_alt,
            "captured": item.captured_at_raw, "tz_known": item.captured_tz_known,
            # sortable value for the movement path (naive times compared as-is)
            "order": (item.captured_at.isoformat() if item.captured_at else ""),
            "device": item.device, "category": item.category,
            "url": url_for("evidence.detail", evidence_id=item.id),
            "flags": item.flag_count("high") + item.flag_count("warning"),
        })
    without_gps = [item for item in case.evidence if not item.has_gps]
    return render_template("cases/map.html", case=case, points=points, without_gps=without_gps)


@bp.route("/cases/<int:case_id>/timeline")
@login_required
def case_timeline(case_id: int):
    case = get_case_or_403(case_id)
    include_custody = request.args.get("custody") == "1"
    events = custody.chain_events(case.id) if include_custody else None
    entries = timeline.build(case, events)
    return render_template("cases/timeline.html", case=case, entries=entries,
                           include_custody=include_custody, kind_labels=timeline.KIND_LABELS)
