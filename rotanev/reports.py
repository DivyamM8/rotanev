import json
import uuid
from pathlib import Path

from flask import (Blueprint, Response, abort, current_app, flash, redirect, render_template, request,
                   send_file, url_for)
from flask_login import current_user, login_required
from sqlalchemy import func, select

from . import __version__, keys
from .access import get_case_or_403
from .extensions import db
from .models import INTEGRITY_INTACT, Report
from .processing import verify_integrity
from .services import custody, metadata, signing, vault
from .services.hashing import hash_file, hash_fileobj
from .services.report import ReportContext, build_pdf
from .utils import utcnow

bp = Blueprint("reports", __name__)


def signature_path(report: Report) -> Path:
    """The detached signature stored next to the report PDF."""
    relative = report.stored_path.removesuffix(".pdf") + ".sig.json"
    return vault.resolve(current_app.config["REPORTS_DIR"], relative)


def signature_status(report: Report) -> tuple[bool | None, str]:
    """(True, ...) valid, (False, ...) invalid, (None, ...) report predates signing."""
    path = signature_path(report)
    if not path.exists():
        return None, "not signed (generated before report signing was enabled)"
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, "signature file is unreadable"
    ok, reason = keys.verify(document)
    if not ok:
        return False, reason
    if document["signed"].get("files", {}).get(f"{report.label}.pdf") != report.sha256:
        return False, "signature covers a different file hash"
    return True, f"signed by this instance: {reason}"


@bp.route("/cases/<int:case_id>/reports")
@login_required
def case_reports(case_id: int):
    case = get_case_or_403(case_id)
    reports = db.session.scalars(select(Report).where(Report.case_id == case.id).order_by(Report.id.desc())).all()
    signed = {r.id for r in reports if signature_path(r).exists()}
    return render_template("cases/reports.html", case=case, reports=reports, signed=signed)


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

    # 3. Hash the finished PDF, sign the facts it states, and record both
    digests = hash_file(path)
    failures = sum(1 for e in case.evidence if e.integrity_status != INTEGRITY_INTACT)
    sig_path = path.with_name(path.stem + ".sig.json")
    sig_path.write_text(signing.dumps(keys.sign({
        "type": "report", "report": label, "case_number": case.case_number,
        "generated_at": generated_at.isoformat(timespec="seconds"),
        "generated_by": f"{current_user.full_name} ({current_user.username})",
        "evidence_count": len(case.evidence), "integrity_failures": failures,
        "chain_valid": chain.valid, "chain_head": head, "rotanev_version": __version__,
        "files": {f"{label}.pdf": digests.sha256},
    })), encoding="utf-8")
    sig_path.chmod(vault.READ_ONLY)
    report = Report(case=case, sequence=sequence, generated_by=current_user, generated_at=generated_at,
                    stored_path=relative, sha256=digests.sha256, size_bytes=digests.size,
                    evidence_count=len(case.evidence), integrity_failures=failures,
                    chain_valid=chain.valid, chain_head=head)
    db.session.add(report)
    custody.log_event("REPORT_GENERATED", user=current_user, case=case, details={
        "report": label, "report_sha256": digests.sha256, "evidence_count": len(case.evidence),
        "integrity_failures": failures, "chain_valid": chain.valid, "chain_head": head,
        "signature_key": keys.fingerprint(),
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


@bp.route("/cases/<int:case_id>/export", methods=["POST"])
@login_required
def export_case(case_id: int):
    """Download the signed forensic export package (works on closed cases too)."""
    from .export import build

    case = get_case_or_403(case_id)
    package = build(case, current_user)
    db.session.commit()
    # Open, then unlink: the temporary copy disappears however the download ends.
    fh = open(package.path, "rb")
    package.path.unlink()
    return send_file(fh, mimetype="application/zip", as_attachment=True, download_name=package.filename,
                     max_age=0, etag=False)


@bp.route("/reports/<int:report_id>/signature")
@login_required
def signature(report_id: int):
    report = db.session.get(Report, report_id) or abort(404)
    get_case_or_403(report.case_id)
    path = signature_path(report)
    if not path.exists():
        abort(404)
    return send_file(path, mimetype="application/json", as_attachment=True,
                     download_name=f"{report.label}.pdf.sig.json", max_age=0, etag=False)


@bp.route("/signing-key")
@login_required
def signing_key():
    return render_template("reports/signing_key.html", fingerprint=keys.fingerprint(), pem=keys.public_pem(),
                           retired=list(reversed(keys.retired_keys())))


@bp.route("/signing-keys/<fp>.pem")
@login_required
def retired_key_pem(fp: str):
    entry = keys.retired_key(fp) or abort(404)
    return Response(entry["public_pem"], mimetype="application/x-pem-file",
                    headers={"Content-Disposition": f"attachment; filename=rotanev-signing-key-{fp[:16]}.pem"})


@bp.route("/signing-key.pem")
@login_required
def signing_key_pem():
    return Response(keys.public_pem(), mimetype="application/x-pem-file",
                    headers={"Content-Disposition": "attachment; filename=rotanev-signing-key.pem"})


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
                      "visible": bool(report and report.case.can_access(current_user)),
                      "signature": signature_status(report) if report else None}
            if report:
                custody.log_event("REPORT_VERIFIED", user=current_user, case=report.case,
                                  details={"report": report.label, "report_sha256": digests.sha256,
                                           "submitted_filename": upload.filename})
                db.session.commit()
    return render_template("reports/verify.html", result=result)
