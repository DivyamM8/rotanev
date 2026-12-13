import uuid

from flask import (Blueprint, abort, current_app, flash, redirect, render_template, request, send_file,
                   url_for)
from flask_login import current_user, login_required
from sqlalchemy import func, select

from . import __version__
from .access import get_case_or_403
from .extensions import db
from .models import INTEGRITY_INTACT, Report
from .processing import verify_integrity
from .services import custody, metadata, vault
from .services.hashing import hash_file, hash_fileobj
from .services.report import ReportContext, build_pdf
from .utils import utcnow

bp = Blueprint("reports", __name__)


@bp.route("/cases/<int:case_id>/reports")
@login_required
def case_reports(case_id: int):
    case = get_case_or_403(case_id)
    reports = db.session.scalars(select(Report).where(Report.case_id == case.id).order_by(Report.id.desc())).all()
    return render_template("cases/reports.html", case=case, reports=reports)


@bp.route("/cases/<int:case_id>/reports", methods=["POST"])
@login_required
def generate(case_id: int):
    """Allowed on closed cases: a report only reads the case."""
    case = get_case_or_403(case_id)
    cfg = current_app.config

    # 1. Fresh integrity check of every original, so the report states facts as of now
    for item in case.evidence:
        verify_integrity(item, current_user)
    db.session.flush()

    # 2. Verify the custody chain, then pin its head in the report
    chain = custody.verify_chain(case.id)
    events = custody.chain_events(case.id)
    head = events[-1].entry_hash if events else custody.GENESIS_HASH

    sequence = (db.session.scalar(select(func.max(Report.sequence)).where(Report.case_id == case.id)) or 0) + 1
    label = f"RPT-{case.case_number}-{sequence:02d}"
    relative = f"{case.id}/{uuid.uuid4().hex}.pdf"
    path = cfg["REPORTS_DIR"] / relative
    path.parent.mkdir(parents=True, exist_ok=True)

    generated_at = utcnow()
    build_pdf(path, ReportContext(
        label=label, case=case, evidence=list(case.evidence), events=events,
        chain_valid=chain.valid, chain_reason=chain.reason, chain_head=head,
        generated_by=current_user, generated_at=generated_at,
        tools=metadata.tool_status(cfg), app_version=__version__,
    ))
    path.chmod(vault.READ_ONLY)

    # 3. Hash the finished PDF and record it
    digests = hash_file(path)
    failures = sum(1 for e in case.evidence if e.integrity_status != INTEGRITY_INTACT)
    report = Report(case=case, sequence=sequence, generated_by=current_user, generated_at=generated_at,
                    stored_path=relative, sha256=digests.sha256, size_bytes=digests.size,
                    evidence_count=len(case.evidence), integrity_failures=failures,
                    chain_valid=chain.valid, chain_head=head)
    db.session.add(report)
    custody.log_event("REPORT_GENERATED", user=current_user, case=case, details={
        "report": label, "report_sha256": digests.sha256, "evidence_count": len(case.evidence),
        "integrity_failures": failures, "chain_valid": chain.valid, "chain_head": head,
    })
    db.session.commit()

    if failures or not chain.valid:
        flash(f"{label} generated, but it records problems: {failures} integrity failure(s), "
              f"custody chain {'intact' if chain.valid else 'BROKEN'}.", "warning")
    else:
        flash(f"{label} generated. SHA-256 {digests.sha256}", "success")
    return redirect(url_for("reports.case_reports", case_id=case.id))


@bp.route("/reports/<int:report_id>/download")
@login_required
def download(report_id: int):
    report = db.session.get(Report, report_id) or abort(404)
    get_case_or_403(report.case_id)
    path = vault.resolve(current_app.config["REPORTS_DIR"], report.stored_path)
    if not path.exists():
        abort(410)
    custody.log_event("REPORT_DOWNLOADED", user=current_user, case=report.case,
                      details={"report": report.label, "report_sha256": report.sha256})
    db.session.commit()
    return send_file(path, mimetype="application/pdf", as_attachment=True,
                     download_name=f"{report.label}.pdf", max_age=0, etag=False)


@bp.route("/reports/verify", methods=["GET", "POST"])
@login_required
def verify():
    """Check whether a report file is an unaltered Rotanev report."""
    result = None
    if request.method == "POST":
        upload = request.files.get("report")
        if not upload or not upload.filename:
            flash("Choose a report file to verify.", "danger")
        else:
            digests = hash_fileobj(upload.stream)
            report = db.session.scalar(select(Report).where(Report.sha256 == digests.sha256))
            result = {"sha256": digests.sha256, "filename": upload.filename, "report": report,
                      "visible": bool(report and report.case.can_access(current_user))}
            if report:
                custody.log_event("REPORT_VERIFIED", user=current_user, case=report.case,
                                  details={"report": report.label, "report_sha256": digests.sha256,
                                           "submitted_filename": upload.filename})
                db.session.commit()
    return render_template("reports/verify.html", result=result)
