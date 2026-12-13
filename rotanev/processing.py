"""Evidence workflows that combine services with the database and custody log."""
import json
from datetime import UTC

from flask import current_app
from sqlalchemy import select

from .extensions import db
from .models import INTEGRITY_INTACT, INTEGRITY_MISMATCH, INTEGRITY_MISSING, Evidence
from .services import anomalies, custody, filetype, metadata, vault
from .services.hashing import Digests, hash_file
from .utils import as_utc, utcnow


def evidence_path(item: Evidence):
    return vault.resolve(current_app.config["VAULT_DIR"], item.stored_path)


def analyze_evidence(item: Evidence, user) -> None:
    """Extract metadata, derive key facts and run anomaly checks. Reads the
    vault file only; the caller commits."""
    path = evidence_path(item)
    ftype = filetype.sniff(path)
    result = metadata.extract(path, item.category, current_app.config)
    facts = metadata.summarize(result)

    duplicate = db.session.scalar(
        select(Evidence).where(Evidence.case_id == item.case_id, Evidence.sha256 == item.sha256,
                               Evidence.id != item.id).order_by(Evidence.sequence)
    )
    flags = anomalies.analyze(
        result=result, facts=facts, filename=item.original_filename, ftype=ftype,
        acquired_at=as_utc(item.acquired_at), client_mtime=as_utc(item.client_last_modified),
        duplicate_of=duplicate.label if duplicate else None,
    )

    result["key_facts"] = facts.as_dict()
    item.metadata_json = json.dumps(result, ensure_ascii=False, default=str)
    item.flags_json = json.dumps(flags, ensure_ascii=False)
    item.metadata_extracted_at = utcnow()
    item.device = facts.device
    # timezone-aware values are stored in UTC; naive ones exactly as embedded
    cap = facts.captured_at
    item.captured_at = cap.astimezone(UTC) if cap and facts.captured_tz_known else cap
    item.captured_at_raw = facts.captured_raw
    item.captured_tz_known = facts.captured_tz_known
    item.gps_lat, item.gps_lon, item.gps_alt = facts.gps_lat, facts.gps_lon, facts.gps_alt

    custody.log_event("METADATA_EXTRACTED", user=user, evidence=item, details={
        "tools": {k: v for k, v in result["tools"].items() if v},
        "flags": {sev: sum(1 for f in flags if f["severity"] == sev) for sev in ("high", "warning", "info")},
        "errors": result["errors"],
    })


def verify_integrity(item: Evidence, user, digests: Digests | None = None) -> str:
    """Re-hash the stored original and compare with the intake hash.

    Pass digests when the caller has just read the whole file anyway (an
    export hashes while copying), to avoid reading it a second time.
    """
    path = evidence_path(item)
    details = {"expected_sha256": item.sha256}
    if digests is None and not path.exists():
        item.integrity_status = INTEGRITY_MISSING
        action = "INTEGRITY_FAILED"
        details["result"] = "file missing from vault"
    else:
        digests = digests or hash_file(path, current_app.config["HASH_CHUNK_SIZE"])
        details["actual_sha256"] = digests.sha256
        if digests.sha256 == item.sha256 and digests.md5 == item.md5 and digests.size == item.size_bytes:
            item.integrity_status = INTEGRITY_INTACT
            action = "INTEGRITY_VERIFIED"
            details["result"] = "match"
        else:
            item.integrity_status = INTEGRITY_MISMATCH
            action = "INTEGRITY_FAILED"
            details["result"] = "HASH MISMATCH: content changed since intake"
            details["actual_size"] = digests.size
    item.last_verified_at = utcnow()
    custody.log_event(action, user=user, evidence=item, details=details)
    return item.integrity_status
