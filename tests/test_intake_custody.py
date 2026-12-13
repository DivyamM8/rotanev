import hashlib
import json
import stat

from rotanev.extensions import db
from rotanev.models import CustodyEvent, Evidence
from rotanev.services import custody

from .conftest import create_case

JPEG_BYTES = b"\xff\xd8\xff\xe0" + b"\x00\x10JFIF\x00" + b"fake jpeg body" * 50


def upload(client, case_id, data, filename="photo.jpg", **headers):
    hdrs = {"X-Filename": filename, "Content-Type": "application/octet-stream"}
    hdrs.update(headers)
    return client.post(f"/cases/{case_id}/evidence", data=data, headers=hdrs)


def test_upload_hashes_and_stores_read_only(app, as_alice):
    case_id = create_case(as_alice)
    resp = upload(as_alice, case_id, JPEG_BYTES, **{"X-Source": "USB%20from%20witness"})
    body = resp.get_json()
    assert resp.status_code == 200 and body["ok"], body
    assert body["sha256"] == hashlib.sha256(JPEG_BYTES).hexdigest()
    assert body["label"] == "E-001"

    with app.app_context():
        item = db.session.get(Evidence, body["id"])
        assert item.md5 == hashlib.md5(JPEG_BYTES).hexdigest()
        assert item.size_bytes == len(JPEG_BYTES)
        assert item.detected_type == "JPEG image"
        assert item.source == "USB from witness"
        path = app.config["VAULT_DIR"] / item.stored_path
        assert path.read_bytes() == JPEG_BYTES
        assert not path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)


def test_transfer_verification(app, as_alice):
    case_id = create_case(as_alice)
    good = hashlib.sha256(JPEG_BYTES).hexdigest()
    assert upload(as_alice, case_id, JPEG_BYTES, **{"X-Client-SHA256": good}).get_json()["warnings"] == []
    bad = upload(as_alice, case_id, JPEG_BYTES, filename="b.jpg", **{"X-Client-SHA256": "0" * 64}).get_json()
    assert any("corrupted in transfer" in w for w in bad["warnings"])


def test_duplicate_content_is_warned(as_alice):
    case_id = create_case(as_alice)
    upload(as_alice, case_id, JPEG_BYTES, filename="a.jpg")
    second = upload(as_alice, case_id, JPEG_BYTES, filename="copy.jpg").get_json()
    assert second["label"] == "E-002"
    assert any("E-001" in w for w in second["warnings"])


def test_empty_file_rejected_and_logged(app, as_alice):
    case_id = create_case(as_alice)
    resp = upload(as_alice, case_id, b"")
    assert resp.status_code == 400
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Evidence.id))) == 0
        actions = [e.action for e in custody.chain_events(case_id)]
        assert actions[-1] == "INTAKE_REJECTED"


def test_closed_case_rejects_upload(as_alice):
    case_id = create_case(as_alice)
    as_alice.post(f"/cases/{case_id}/status", data={"status": "closed"})
    assert upload(as_alice, case_id, JPEG_BYTES).status_code == 403


def test_other_investigator_cannot_upload_or_download(app, as_alice):
    case_id = create_case(as_alice)
    evidence_id = upload(as_alice, case_id, JPEG_BYTES).get_json()["id"]
    from .conftest import login

    bob = login(app.test_client(), "bob")
    assert upload(bob, case_id, JPEG_BYTES).status_code == 403
    assert bob.get(f"/evidence/{evidence_id}/download").status_code == 403


def test_download_is_logged(app, as_alice):
    case_id = create_case(as_alice)
    evidence_id = upload(as_alice, case_id, JPEG_BYTES).get_json()["id"]
    resp = as_alice.get(f"/evidence/{evidence_id}/download")
    assert resp.data == JPEG_BYTES
    with app.app_context():
        assert custody.chain_events(case_id)[-1].action == "EVIDENCE_EXPORTED"


def test_case_log_chain_valid_then_tamper_detected(app, as_alice):
    case_id = create_case(as_alice)
    evidence_id = upload(as_alice, case_id, JPEG_BYTES).get_json()["id"]
    as_alice.post(f"/evidence/{evidence_id}/notes", data={"body": "Faces visible at 00:12"})
    as_alice.post(f"/evidence/{evidence_id}/tags", data={"tags": "CCTV, key item, cctv"})

    with app.app_context():
        report = custody.verify_chain(case_id)
        # opened, acquired, metadata extracted, note, tags
        assert report.valid and report.event_count == 5
        assert db.session.get(Evidence, evidence_id).tags == "cctv,key item"

        # Someone edits the database directly to hide who exported evidence
        event = custody.chain_events(case_id)[1]  # EVIDENCE_ACQUIRED
        details = json.loads(event.details)
        details["sha256"] = "f" * 64
        event.details = json.dumps(details)
        db.session.commit()

        report = custody.verify_chain(case_id)
        assert not report.valid and report.broken_at == event.id
        assert "modified" in report.reason


def test_deleted_event_detected(app, as_alice):
    case_id = create_case(as_alice)
    as_alice.post(f"/cases/{case_id}/edit", data={"title": "Renamed", "description": "x"})
    as_alice.post(f"/cases/{case_id}/edit", data={"title": "Renamed again", "description": "x"})
    with app.app_context():
        middle = custody.chain_events(case_id)[1]
        db.session.delete(middle)
        db.session.commit()
        report = custody.verify_chain(case_id)
        assert not report.valid and "broken" in report.reason


def test_system_chain_records_logins(app, as_alice):
    app.test_client().post("/login", data={"username": "alice", "password": "wrong"})
    with app.app_context():
        actions = [e.action for e in custody.chain_events(None)]
        assert actions == ["LOGIN", "LOGIN_FAILED"]
        assert custody.verify_chain(None).valid


def test_pages_render(app, as_alice):
    case_id = create_case(as_alice)
    evidence_id = upload(as_alice, case_id, JPEG_BYTES).get_json()["id"]
    for url in (f"/cases/{case_id}", f"/evidence/{evidence_id}", f"/cases/{case_id}/custody", "/"):
        assert as_alice.get(url).status_code == 200, url
    assert as_alice.get(f"/evidence/{evidence_id}/view").headers["Content-Type"] == "image/jpeg"


def test_custody_details_are_readable(as_alice):
    case_id = create_case(as_alice)
    upload(as_alice, case_id, JPEG_BYTES, **{"X-Client-SHA256": hashlib.sha256(JPEG_BYTES).hexdigest()})
    page = as_alice.get(f"/cases/{case_id}/custody").data.decode()
    assert ">yes</span>" in page  # transfer_verified
    assert "{&#39;" not in page and "[]" not in page and ">True<" not in page
