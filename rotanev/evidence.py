from datetime import UTC, datetime
from urllib.parse import unquote

from flask import (Blueprint, Response, abort, current_app, flash, jsonify, redirect,
                   render_template, request, send_file, url_for)
from flask_login import current_user, login_required
from sqlalchemy import func, select

from .access import get_case_or_403, require_open
from .extensions import db
from .models import INTEGRITY_INTACT, CustodyEvent, Evidence, EvidenceNote
from .processing import analyze_evidence, verify_integrity
from .services import checkpoint, custody, filetype, metadata, signing, vault

bp = Blueprint("evidence", __name__)

# Content types the browser may display inline without risk. Anything else
# is only offered as a download, so evidence is never rendered as HTML/JS.
INLINE_SAFE_MIMES = {
    "image/jpeg", "image/png", "image/gif", "image/webp", "image/bmp",
    "application/pdf", "video/mp4", "video/webm", "audio/mpeg", "audio/wav",
    "audio/ogg", "audio/flac", "audio/mp4", "text/plain",
}


def get_evidence_or_403(evidence_id: int) -> Evidence:
    item = db.session.get(Evidence, evidence_id) or abort(404)
    get_case_or_403(item.case_id)
    return item


def _header(name: str) -> str:
    return unquote(request.headers.get(name, "")).strip()


def _client_mtime() -> datetime | None:
    raw = request.headers.get("X-Last-Modified", "")
    try:
        return datetime.fromtimestamp(int(raw) / 1000, tz=UTC)
    except (ValueError, OverflowError, OSError):
        return None


@bp.route("/cases/<int:case_id>/evidence", methods=["POST"])
@login_required
def upload(case_id: int):
    """Receive one evidence file as the raw request body (streamed, not a
    multipart form) so multi-GB files never sit in memory."""
    case = get_case_or_403(case_id)
    require_open(case)

    filename = _header("X-Filename")
    if not filename:
        return jsonify(ok=False, error="Missing filename."), 400
    client_sha256 = request.headers.get("X-Client-SHA256", "").lower() or None
    cfg = current_app.config

    try:
        stored = vault.store_stream(
            request.stream,
            vault_dir=cfg["VAULT_DIR"], tmp_dir=cfg["UPLOAD_TMP_DIR"], case_id=case.id,
            filename=filename, expected_size=request.content_length,
            max_bytes=cfg["MAX_EVIDENCE_BYTES"], chunk_size=cfg["HASH_CHUNK_SIZE"],
        )
    except vault.IntakeError as exc:
        custody.log_event("INTAKE_REJECTED", user=current_user, case=case,
                          details={"filename": filename, "reason": str(exc)})
        db.session.commit()
        return jsonify(ok=False, error=str(exc)), 400

    ftype = filetype.sniff(stored.absolute_path)
    duplicate = db.session.scalar(
        select(Evidence).where(Evidence.case_id == case.id, Evidence.sha256 == stored.digests.sha256)
    )
    next_seq = (db.session.scalar(select(func.max(Evidence.sequence)).where(Evidence.case_id == case.id)) or 0) + 1

    item = Evidence(
        case=case, sequence=next_seq, original_filename=filename,
        stored_path=stored.relative_path, size_bytes=stored.digests.size,
        sha256=stored.digests.sha256, md5=stored.digests.md5,
        detected_type=ftype.label, mime_type=ftype.mime, category=ftype.category,
        source=_header("X-Source"), client_last_modified=_client_mtime(),
        client_sha256=client_sha256, acquired_by=current_user,
    )
    db.session.add(item)
    db.session.flush()

    details = {
        "filename": filename, "size_bytes": item.size_bytes,
        "sha256": item.sha256, "md5": item.md5, "detected_type": ftype.label,
        "source": item.source,
    }
    if client_sha256:
        details["transfer_verified"] = item.transfer_verified
    if duplicate:
        details["duplicate_of"] = duplicate.label
    custody.log_event("EVIDENCE_ACQUIRED", user=current_user, evidence=item, details=details)
    analyze_evidence(item, current_user)
    db.session.commit()

    warnings = []
    if item.transfer_verified is False:
        warnings.append("Browser and server hashes differ: the file may have been corrupted in transfer.")
    if duplicate:
        warnings.append(f"Identical content already exists in this case as {duplicate.label}.")
    return jsonify(ok=True, id=item.id, label=item.label, sha256=item.sha256,
                   url=url_for("evidence.detail", evidence_id=item.id), warnings=warnings,
                   flags={s: item.flag_count(s) for s in ("high", "warning")})


@bp.route("/evidence/<int:evidence_id>")
@login_required
def detail(evidence_id: int):
    item = get_evidence_or_403(evidence_id)
    events = db.session.scalars(
        select(CustodyEvent).where(CustodyEvent.evidence_id == item.id).order_by(CustodyEvent.id)
    ).all()
    return render_template("evidence/detail.html", item=item, case=item.case, events=events,
                           can_view_inline=item.mime_type in INLINE_SAFE_MIMES,
                           meta=item.meta, exif_groups=metadata.grouped(item.meta.get("exiftool")))


@bp.route("/evidence/<int:evidence_id>/verify", methods=["POST"])
@login_required
def verify(evidence_id: int):
    """Integrity checks are read-only, so they are allowed on closed cases too."""
    item = get_evidence_or_403(evidence_id)
    status = verify_integrity(item, current_user)
    db.session.commit()
    if status == INTEGRITY_INTACT:
        flash(f"{item.label}: integrity verified, SHA-256 matches the intake hash.", "success")
    else:
        flash(f"{item.label}: INTEGRITY FAILURE ({status}). The stored file no longer matches its intake hash.", "danger")
    return redirect(request.referrer or url_for("evidence.detail", evidence_id=item.id))


@bp.route("/cases/<int:case_id>/verify", methods=["POST"])
@login_required
def verify_case(case_id: int):
    case = get_case_or_403(case_id)
    failed = [item.label for item in case.evidence if verify_integrity(item, current_user) != INTEGRITY_INTACT]
    db.session.commit()
    if failed:
        flash(f"INTEGRITY FAILURE for {', '.join(failed)}. All other items verified.", "danger")
    else:
        flash(f"All {len(case.evidence)} evidence items verified: hashes match intake.", "success")
    return redirect(url_for("cases.view_case", case_id=case.id))


@bp.route("/evidence/<int:evidence_id>/reanalyze", methods=["POST"])
@login_required
def reanalyze(evidence_id: int):
    item = get_evidence_or_403(evidence_id)
    require_open(item.case)
    analyze_evidence(item, current_user)
    db.session.commit()
    flash("Metadata re-extracted and anomaly checks re-run.", "success")
    return redirect(url_for("evidence.detail", evidence_id=item.id))


def _send_original(item: Evidence, *, inline: bool):
    path = vault.resolve(current_app.config["VAULT_DIR"], item.stored_path)
    if not path.exists():
        abort(410, description="Evidence file is missing from the vault.")
    custody.log_event("EVIDENCE_VIEWED" if inline else "EVIDENCE_EXPORTED", user=current_user,
                      evidence=item, details={"sha256": item.sha256})
    db.session.commit()
    return send_file(path, mimetype=item.mime_type if inline else "application/octet-stream",
                     as_attachment=not inline, download_name=item.original_filename,
                     max_age=0, etag=False)


@bp.route("/evidence/<int:evidence_id>/download")
@login_required
def download(evidence_id: int):
    return _send_original(get_evidence_or_403(evidence_id), inline=False)


@bp.route("/evidence/<int:evidence_id>/view")
@login_required
def view_inline(evidence_id: int):
    item = get_evidence_or_403(evidence_id)
    if item.mime_type not in INLINE_SAFE_MIMES:
        abort(415)
    response = _send_original(item, inline=True)
    response.headers["Content-Security-Policy"] = "default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@bp.route("/evidence/<int:evidence_id>/notes", methods=["POST"])
@login_required
def add_note(evidence_id: int):
    item = get_evidence_or_403(evidence_id)
    require_open(item.case)
    body = request.form.get("body", "").strip()
    if not body:
        flash("Note cannot be empty.", "danger")
    else:
        note = EvidenceNote(evidence=item, author=current_user, body=body)
        db.session.add(note)
        db.session.flush()
        custody.log_event("NOTE_ADDED", user=current_user, evidence=item,
                          details={"note_id": note.id, "text": body})
        db.session.commit()
        flash("Note added.", "success")
    return redirect(url_for("evidence.detail", evidence_id=item.id) + "#notes")


def normalise_tags(raw: str) -> str:
    seen = []
    for tag in raw.split(","):
        tag = " ".join(tag.strip().lower().split())[:40]
        if tag and tag not in seen:
            seen.append(tag)
    return ",".join(seen)


@bp.route("/evidence/<int:evidence_id>/tags", methods=["POST"])
@login_required
def set_tags(evidence_id: int):
    item = get_evidence_or_403(evidence_id)
    require_open(item.case)
    new_tags = normalise_tags(request.form.get("tags", ""))
    if new_tags != item.tags:
        old = item.tags
        item.tags = new_tags
        custody.log_event("TAGS_CHANGED", user=current_user, evidence=item,
                          details={"from": old, "to": new_tags})
        db.session.commit()
        flash("Tags updated.", "success")
    return redirect(url_for("evidence.detail", evidence_id=item.id))


@bp.route("/cases/<int:case_id>/custody")
@login_required
def custody_log(case_id: int):
    case = get_case_or_403(case_id)
    report = custody.verify_chain(case.id)
    return render_template("cases/custody.html", case=case, events=custody.chain_events(case.id),
                           chain=report)


@bp.route("/cases/<int:case_id>/custody/checkpoint", methods=["POST"])
@login_required
def custody_checkpoint(case_id: int):
    """Download a signed checkpoint of the case chain (works on closed cases too)."""
    case = get_case_or_403(case_id)
    document = checkpoint.issue(case, user=current_user)
    db.session.commit()
    return checkpoint_download(document)


def checkpoint_download(document: dict) -> Response:
    return Response(signing.dumps(document), mimetype="application/json", headers={
        "Content-Disposition": f"attachment; filename={checkpoint.filename(document)}"})
