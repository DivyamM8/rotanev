import hashlib
import io
import json
import os
import subprocess
import sys
import zipfile

from rotanev import offline_verify
from rotanev.extensions import db
from rotanev.models import INTEGRITY_INTACT, INTEGRITY_MISMATCH, Evidence
from rotanev.services import custody

from .conftest import create_case, login
from .test_intake_custody import JPEG_BYTES, upload

UNICODE_NAME = "कैमरा_01.jpg"


def _case_with_evidence(client):
    case_id = create_case(client, "CR-EXP", "Export test")
    first = upload(client, case_id, JPEG_BYTES, filename=UNICODE_NAME).get_json()["id"]
    upload(client, case_id, b"plain text evidence\n", filename="notes.txt")
    client.post(f"/evidence/{first}/notes", data={"body": "Seen at 02:14"})
    client.post(f"/cases/{case_id}/reports")
    return case_id, first


def _export(client, case_id):
    resp = client.post(f"/cases/{case_id}/export")
    assert resp.status_code == 200, resp.status_code
    assert resp.mimetype == "application/zip"
    assert "CR-EXP_export_" in resp.headers["Content-Disposition"]
    return resp.data


def _extract(data, tmp_path):
    out = tmp_path / "package"
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        zf.extractall(out)
    return out


def _verify(folder):
    return subprocess.run([sys.executable, "-I", "verify.py", "export.sig.json", "--key", "signing-key.pem"],
                          cwd=folder, capture_output=True, text=True, timeout=60)


def test_export_package_contents_and_offline_verification(app, as_alice, tmp_path):
    case_id, first = _case_with_evidence(as_alice)
    data = _export(as_alice, case_id)
    folder = _extract(data, tmp_path)

    names = {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}
    assert {"README.txt", "manifest.json", "custody.json", "SHA256SUMS", "export.sig.json", "verify.py",
            "signing-key.pem", f"evidence/E-001_{UNICODE_NAME}", "evidence/E-002_notes.txt",
            "reports/RPT-CR-EXP-01.pdf", "reports/RPT-CR-EXP-01.pdf.sig.json"} <= names
    assert (folder / f"evidence/E-001_{UNICODE_NAME}").read_bytes() == JPEG_BYTES

    manifest = json.loads((folder / "manifest.json").read_text())
    assert manifest["case"]["case_number"] == "CR-EXP"
    assert [e["integrity_at_export"] for e in manifest["evidence"]] == [INTEGRITY_INTACT] * 2
    assert manifest["evidence"][0]["notes"][0]["body"] == "Seen at 02:14"
    assert manifest["reports"][0]["intact"] and manifest["reports"][0]["signed"]

    # every file except the checksum list and its signature is in SHA256SUMS
    listed = {line.split("  ", 1)[1] for line in (folder / "SHA256SUMS").read_text().splitlines()}
    assert listed == names - {"SHA256SUMS", "export.sig.json"}

    result = _verify(folder)
    assert result.returncode == 0, result.stdout
    assert "custody chain: all" in result.stdout and result.stdout.rstrip().endswith("VERIFIED")

    with app.app_context():
        events = custody.chain_events(case_id)
        assert events[-1].action == "CASE_EXPORTED"
        details = events[-1].details_dict
        assert details["package_sha256"] == hashlib.sha256(data).hexdigest()
        assert details["integrity_failures"] == 0
        # the originals were re-verified as part of the export, and those checks are in the package
        assert [e.action for e in events[-3:-1]] == ["INTEGRITY_VERIFIED"] * 2
        exported = json.loads((folder / "custody.json").read_text())["events"]
        assert exported[-1]["entry_hash"] == events[-2].entry_hash
        assert not any(app.config["UPLOAD_TMP_DIR"].iterdir())  # temporary copy removed


def test_changed_file_in_package_is_detected(app, as_alice, tmp_path):
    case_id, _ = _case_with_evidence(as_alice)
    folder = _extract(_export(as_alice, case_id), tmp_path)
    (folder / "evidence/E-002_notes.txt").write_text("plain text evidence, edited\n")
    result = _verify(folder)
    assert result.returncode == 1 and "E-002_notes.txt: CONTENT CHANGED" in result.stdout


def test_rewritten_sums_break_the_signature(app, as_alice, tmp_path):
    case_id, _ = _case_with_evidence(as_alice)
    folder = _extract(_export(as_alice, case_id), tmp_path)
    target = folder / "evidence/E-002_notes.txt"
    target.write_text("swapped\n")
    sums = folder / "SHA256SUMS"
    new_hash = hashlib.sha256(target.read_bytes()).hexdigest()
    sums.write_text("\n".join(
        f"{new_hash}  {name}" if name == "evidence/E-002_notes.txt" else line
        for line in sums.read_text().splitlines() for name in [line.split("  ", 1)[1]]) + "\n")
    result = _verify(folder)
    assert result.returncode == 1 and "SHA256SUMS: CONTENT CHANGED" in result.stdout


def test_offline_custody_check_catches_consistent_rewrite(app, as_alice, tmp_path):
    case_id, _ = _case_with_evidence(as_alice)
    folder = _extract(_export(as_alice, case_id), tmp_path)
    custody_file = folder / "custody.json"
    head = json.loads(custody_file.read_text())["events"][-1]["entry_hash"]
    assert offline_verify.check_custody(custody_file, head)[0] == []

    doc = json.loads(custody_file.read_text())
    doc["events"][0]["actor"] = "Mallory (mallory)"
    prev = doc["genesis_hash"]
    for event in doc["events"]:
        event["prev_hash"] = prev
        payload = {f: event[f] for f in offline_verify.EVENT_FIELDS}
        event["entry_hash"] = prev = hashlib.sha256(offline_verify.canonical(payload)).hexdigest()
    custody_file.write_text(json.dumps(doc))
    problems, _ = offline_verify.check_custody(custody_file, head)
    assert problems == ["custody log does not end at the signed chain head"]

    doc["events"][1]["action"] = "SOMETHING_ELSE"  # an inconsistent edit
    custody_file.write_text(json.dumps(doc))
    assert "content does not match" in offline_verify.check_custody(custody_file, None)[0][0]


def test_export_records_integrity_failure(app, as_alice, tmp_path):
    case_id, first = _case_with_evidence(as_alice)
    with app.app_context():
        path = app.config["VAULT_DIR"] / db.session.get(Evidence, first).stored_path
    os.chmod(path, 0o644)
    path.write_bytes(JPEG_BYTES + b"tampered")

    folder = _extract(_export(as_alice, case_id), tmp_path)
    manifest = json.loads((folder / "manifest.json").read_text())
    assert manifest["evidence"][0]["integrity_at_export"] == INTEGRITY_MISMATCH
    signed = json.loads((folder / "export.sig.json").read_text())["signed"]
    assert signed["integrity_failures"] == 1
    # the package is still internally consistent: it faithfully carries what the vault holds
    assert _verify(folder).returncode == 0
    with app.app_context():
        assert db.session.get(Evidence, first).integrity_status == INTEGRITY_MISMATCH
        assert any(e.action == "INTEGRITY_FAILED" for e in custody.chain_events(case_id))


def test_export_requires_case_access(app, client):
    login(client, "alice")
    case_id = create_case(client, "CR-PRIV")
    client.post("/logout")
    login(client, "bob")
    assert client.post(f"/cases/{case_id}/export").status_code == 403
    client.post("/logout")
    login(client, "admin")
    assert client.post(f"/cases/{case_id}/export").status_code == 200


def test_export_cli(app, as_alice, tmp_path):
    case_id, _ = _case_with_evidence(as_alice)
    runner = app.test_cli_runner()
    result = runner.invoke(args=["export-case", "CR-EXP", str(tmp_path / "out")])
    assert result.exit_code == 0, result.output
    (package,) = (tmp_path / "out").iterdir()
    assert package.suffix == ".zip" and zipfile.is_zipfile(package)
    with app.app_context():
        assert custody.chain_events(case_id)[-1].details_dict["package_sha256"] == \
            hashlib.sha256(package.read_bytes()).hexdigest()
    assert runner.invoke(args=["export-case", "NOPE", str(tmp_path)]).exit_code != 0


def test_member_names_cannot_escape_the_folder():
    from rotanev.export import member_name

    assert member_name(UNICODE_NAME) == UNICODE_NAME
    assert member_name("../../etc/passwd") == "_.._etc_passwd"
    assert member_name("..\\x:y\n.txt") == "_x_y_.txt"
    assert member_name("...") == "evidence.bin"
    assert "/" not in member_name("a/" * 200) and len(member_name("a" * 500)) == 150
