import hashlib
import io
import os

from pypdf import PdfReader

from rotanev.extensions import db
from rotanev.models import Evidence, Report
from rotanev.services import custody

from .conftest import create_case, login
from .test_intake_custody import JPEG_BYTES, upload


def _generate(client, case_id):
    resp = client.post(f"/cases/{case_id}/reports", follow_redirects=True)
    assert resp.status_code == 200
    return resp


def _report_file(app, report):
    return app.config["REPORTS_DIR"] / report.stored_path


def test_generate_report_records_hash(app, as_alice):
    case_id = create_case(as_alice, "CR-REP", "Warehouse break-in")
    evidence_id = upload(as_alice, case_id, JPEG_BYTES, filename="कैमरा_01.jpg",
                         **{"X-Source": "CCTV%20export%0Afrom%20DVR"}).get_json()["id"]
    as_alice.post(f"/evidence/{evidence_id}/notes", data={"body": "Suspect visible\nat 02:14"})
    resp = _generate(as_alice, case_id)
    assert b"RPT-CR-REP-01 generated" in resp.data

    with app.app_context():
        report = db.session.scalar(db.select(Report))
        path = _report_file(app, report)
        data = path.read_bytes()
        assert data.startswith(b"%PDF")
        assert hashlib.sha256(data).hexdigest() == report.sha256
        assert report.evidence_count == 1 and report.integrity_failures == 0 and report.chain_valid

        events = custody.chain_events(case_id)
        last = events[-1]
        assert last.action == "REPORT_GENERATED"
        assert last.details_dict["report_sha256"] == report.sha256
        # the pinned chain head is the event right before REPORT_GENERATED
        assert report.chain_head == events[-2].entry_hash
        # the evidence was re-verified as part of generation
        assert events[-2].action == "INTEGRITY_VERIFIED"

        text = "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(data)).pages)
        for expected in ("Digital Evidence Examination Report", "CR-REP", "Warehouse break-in",
                         "कैमरा_01.jpg", db.session.get(Evidence, evidence_id).sha256[:32],
                         "Suspect visible", "Chain of custody", "EVIDENCE_ACQUIRED",
                         "Methodology"):
            assert expected in text, expected


def test_report_shows_integrity_failure(app, as_alice):
    case_id = create_case(as_alice)
    evidence_id = upload(as_alice, case_id, JPEG_BYTES).get_json()["id"]
    with app.app_context():
        path = app.config["VAULT_DIR"] / db.session.get(Evidence, evidence_id).stored_path
    os.chmod(path, 0o644)
    path.write_bytes(JPEG_BYTES + b"tampered")

    resp = _generate(as_alice, case_id)
    assert b"1 integrity failure" in resp.data
    with app.app_context():
        report = db.session.scalar(db.select(Report))
        assert report.integrity_failures == 1
        text = "".join(p.extract_text() for p in PdfReader(_report_file(app, report)).pages)
        assert "HASH MISMATCH" in text and "FAILED integrity verification" in text


def test_report_flags_broken_custody_chain(app, as_alice):
    case_id = create_case(as_alice)
    as_alice.post(f"/cases/{case_id}/edit", data={"title": "x", "description": "y"})
    with app.app_context():
        ev = custody.chain_events(case_id)[0]
        ev.actor = "Someone Else"
        db.session.commit()
    resp = _generate(as_alice, case_id)
    assert b"custody chain BROKEN" in resp.data


def test_verify_report_authentic_and_altered(app, as_alice):
    case_id = create_case(as_alice)
    upload(as_alice, case_id, JPEG_BYTES)
    _generate(as_alice, case_id)
    with app.app_context():
        data = _report_file(app, db.session.scalar(db.select(Report))).read_bytes()

    ok = as_alice.post("/reports/verify", data={"report": (io.BytesIO(data), "copy.pdf")},
                       content_type="multipart/form-data")
    assert b"Authentic, unaltered report" in ok.data and b"RPT-CR-1-01" in ok.data

    altered = data.replace(b"Digital Evidence", b"Digital Evidencf", 1) if b"Digital Evidence" in data else data + b"\n"
    bad = as_alice.post("/reports/verify", data={"report": (io.BytesIO(altered), "copy.pdf")},
                        content_type="multipart/form-data")
    assert b"No matching report" in bad.data

    with app.app_context():
        assert custody.chain_events(case_id)[-1].action == "REPORT_VERIFIED"


def test_verify_hides_details_from_unassigned_user(app, as_alice):
    case_id = create_case(as_alice, "CR-SECRET")
    _generate(as_alice, case_id)
    with app.app_context():
        data = _report_file(app, db.session.scalar(db.select(Report))).read_bytes()
    bob = login(app.test_client(), "bob")
    resp = bob.post("/reports/verify", data={"report": (io.BytesIO(data), "r.pdf")}, content_type="multipart/form-data")
    assert b"Authentic" in resp.data and b"CR-SECRET" not in resp.data


def test_report_download_logged_and_access_controlled(app, as_alice):
    case_id = create_case(as_alice)
    _generate(as_alice, case_id)
    with app.app_context():
        report_id = db.session.scalar(db.select(Report.id))
    resp = as_alice.get(f"/reports/{report_id}/download")
    assert resp.status_code == 200 and resp.data.startswith(b"%PDF")
    with app.app_context():
        assert custody.chain_events(case_id)[-1].action == "REPORT_DOWNLOADED"
    bob = login(app.test_client(), "bob")
    assert bob.get(f"/reports/{report_id}/download").status_code == 403
    assert bob.post(f"/cases/{case_id}/reports").status_code == 403


def test_report_on_closed_case_and_empty_case(as_alice):
    case_id = create_case(as_alice)
    as_alice.post(f"/cases/{case_id}/status", data={"status": "closed"})
    resp = _generate(as_alice, case_id)
    assert b"RPT-CR-1-01 generated" in resp.data
    assert as_alice.get(f"/cases/{case_id}/reports").status_code == 200
