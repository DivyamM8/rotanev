import json
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rotanev import keys, offline_verify
from rotanev.extensions import db
from rotanev.models import CustodyEvent, Report
from rotanev.services import checkpoint, custody, signing

from .conftest import create_case, login, make_app
from .test_intake_custody import JPEG_BYTES, upload

VERIFIER = Path(offline_verify.__file__)


# --- signature primitives ---------------------------------------------------

def test_sign_and_verify_roundtrip():
    key = Ed25519PrivateKey.generate()
    doc = signing.sign(key, {"b": 1, "a": "ü", "files": {"x": "00"}})
    assert signing.verify(doc, key.public_key()) == (True, "valid signature")
    # survives a JSON round trip (key order and whitespace do not matter)
    assert signing.verify(json.loads(signing.dumps(doc)), key.public_key())[0]


def test_altered_payload_or_other_key_is_rejected():
    key = Ed25519PrivateKey.generate()
    doc = signing.sign(key, {"files": {"a.pdf": "11"}})
    doc["signed"]["files"]["a.pdf"] = "22"
    ok, reason = signing.verify(doc, key.public_key())
    assert not ok and "altered" in reason

    other = Ed25519PrivateKey.generate()
    assert signing.verify(signing.sign(other, {}), key.public_key()) == (False, "signed with a different key")
    assert not signing.verify({"format": "x"}, key.public_key())[0]
    bad = signing.sign(key, {})
    bad["signature"] = "not base64!"
    assert "malformed" in signing.verify(bad, key.public_key())[1]


def test_key_is_private_and_persistent(tmp_path):
    app = make_app(tmp_path / "d")
    key_file = app.config["SIGNING_KEY_FILE"]
    assert key_file.stat().st_mode & 0o777 == 0o600
    first = app.extensions["signing_fingerprint"]
    again = make_app(tmp_path / "d2", SIGNING_KEY_FILE=key_file)
    assert again.extensions["signing_fingerprint"] == first


# --- signed reports ---------------------------------------------------------

def _report_with_files(app, client, tmp_path):
    case_id = create_case(client, "CR-SIG")
    upload(client, case_id, JPEG_BYTES)
    client.post(f"/cases/{case_id}/reports")
    with app.app_context():
        report = db.session.scalar(db.select(Report))
        label, report_id = report.label, report.id
        pdf = app.config["REPORTS_DIR"] / report.stored_path
    out = tmp_path / "received"
    out.mkdir()
    (out / f"{label}.pdf").write_bytes(pdf.read_bytes())
    sig = client.get(f"/reports/{report_id}/signature")
    assert sig.status_code == 200
    (out / f"{label}.pdf.sig.json").write_bytes(sig.data)
    (out / "key.pem").write_bytes(client.get("/signing-key.pem").data)
    return case_id, report_id, label, pdf, out


def _offline(*args):
    return subprocess.run([sys.executable, "-I", str(VERIFIER), *map(str, args)],
                          capture_output=True, text=True, timeout=60)


def test_report_is_signed_and_verifies_offline(app, as_alice, tmp_path):
    case_id, _, label, pdf, out = _report_with_files(app, as_alice, tmp_path)
    sig_file = pdf.with_name(pdf.stem + ".sig.json")
    assert sig_file.stat().st_mode & 0o777 == 0o444

    with app.app_context():
        event = custody.chain_events(case_id)[-1]
        assert event.action == "REPORT_GENERATED"
        assert event.details_dict["signature_key"] == app.extensions["signing_fingerprint"]
        doc = json.loads(sig_file.read_text())
        assert doc["signed"]["case_number"] == "CR-SIG"
        assert doc["signed"]["chain_head"] == db.session.scalar(db.select(Report)).chain_head

    fp = app.extensions["signing_fingerprint"]
    result = _offline(out / f"{label}.pdf.sig.json", "--key", out / "key.pem", "--fingerprint", fp[:16])
    assert result.returncode == 0, result.stdout
    assert "VERIFIED" in result.stdout and "NOT VERIFIED" not in result.stdout

    # one changed byte in the PDF is caught
    data = bytearray((out / f"{label}.pdf").read_bytes())
    data[-10] ^= 1
    (out / f"{label}.pdf").write_bytes(bytes(data))
    result = _offline(out / f"{label}.pdf.sig.json", "--key", out / "key.pem")
    assert result.returncode == 1 and "CONTENT CHANGED" in result.stdout


def test_offline_verifier_rejects_wrong_key_and_edited_signature(app, as_alice, tmp_path):
    _, _, label, _, out = _report_with_files(app, as_alice, tmp_path)
    sig = out / f"{label}.pdf.sig.json"

    result = _offline(sig, "--key", out / "key.pem", "--fingerprint", "ab" * 8)
    assert result.returncode == 1 and "expected fingerprint" in result.stdout

    other = Ed25519PrivateKey.generate().public_key()
    (out / "other.pem").write_text(signing.public_pem(other))
    assert _offline(sig, "--key", out / "other.pem").returncode == 1

    doc = json.loads(sig.read_text())
    doc["signed"]["integrity_failures"] = 0 if doc["signed"]["integrity_failures"] else 3
    sig.write_text(json.dumps(doc))
    result = _offline(sig, "--key", out / "key.pem")
    assert result.returncode == 1 and "altered" in result.stdout


def test_verify_page_reports_signature_status(app, as_alice, tmp_path):
    _, _, label, pdf, out = _report_with_files(app, as_alice, tmp_path)
    page = as_alice.post("/reports/verify", data={"report": (open(out / f"{label}.pdf", "rb"), "r.pdf")}).data
    assert "valid, made with this instance&#39;s current key".encode() in page

    # a report from before signing existed (no signature file) still verifies by hash
    sig_file = pdf.with_name(pdf.stem + ".sig.json")
    sig_file.chmod(0o644)
    sig_file.unlink()
    page = as_alice.post("/reports/verify", data={"report": (open(out / f"{label}.pdf", "rb"), "r.pdf")}).data
    assert b"Authentic, unaltered report" in page and b"not signed" in page


def test_signature_download_requires_case_access(app, client, tmp_path):
    login(client, "alice")
    _, report_id, *_ = _report_with_files(app, client, tmp_path)
    client.post("/logout")
    login(client, "bob")
    assert client.get(f"/reports/{report_id}/signature").status_code == 403


def test_signing_key_page(app, as_alice):
    fp = app.extensions["signing_fingerprint"]
    page = as_alice.get("/signing-key").data.decode()
    assert fp in page and "BEGIN PUBLIC KEY" in page
    assert fp[:16] in as_alice.get("/").data.decode()  # footer
    pem = as_alice.get("/signing-key.pem")
    assert pem.headers["Content-Disposition"].startswith("attachment")
    assert b"PRIVATE" not in pem.data


# --- custody checkpoints ----------------------------------------------------

def _download_checkpoint(client, case_id, tmp_path):
    resp = client.post(f"/cases/{case_id}/custody/checkpoint")
    assert resp.status_code == 200 and "attachment" in resp.headers["Content-Disposition"]
    path = tmp_path / "checkpoint.sig.json"
    path.write_bytes(resp.data)
    return path, json.loads(resp.data)


def _verify_cli(app, path):
    return app.test_cli_runner().invoke(args=["verify-checkpoint", str(path)])


def test_checkpoint_matches_live_log(app, as_alice, tmp_path):
    case_id = create_case(as_alice, "CR-CP")
    upload(as_alice, case_id, JPEG_BYTES)
    path, doc = _download_checkpoint(as_alice, case_id, tmp_path)
    with app.app_context():
        events = custody.chain_events(case_id)
        assert events[-1].action == "CHECKPOINT_EXPORTED"
        assert doc["signed"]["head_event_id"] == events[-2].id
        assert doc["signed"]["event_count"] == len(events) - 1
        assert keys.verify(doc)[0]

    as_alice.post(f"/cases/{case_id}/reports")  # later activity does not invalidate it
    result = _verify_cli(app, path)
    assert result.exit_code == 0, result.output
    assert "CHECKPOINT MATCHES" in result.output


def test_checkpoint_detects_consistent_rewrite(app, as_alice, tmp_path):
    """An attacker edits an old event and recomputes every later hash: the
    chain verifies again, but no longer matches the signed checkpoint."""
    case_id = create_case(as_alice, "CR-RW")
    upload(as_alice, case_id, JPEG_BYTES)
    path, _ = _download_checkpoint(as_alice, case_id, tmp_path)

    with app.app_context():
        events = custody.chain_events(case_id)
        events[0].actor = "Mallory (mallory)"
        prev = custody.GENESIS_HASH
        for event in events:
            event.prev_hash = prev
            event.entry_hash = custody.compute_event_hash(event)
            prev = event.entry_hash
        db.session.commit()
        assert custody.verify_chain(case_id).valid  # the rewrite is internally consistent

    result = _verify_cli(app, path)
    assert result.exit_code == 1
    assert "rewritten" in result.output and "LOG DOES NOT MATCH" in result.output


def test_checkpoint_detects_removed_events(app, as_alice, tmp_path):
    case_id = create_case(as_alice, "CR-DEL")
    upload(as_alice, case_id, JPEG_BYTES)
    path, doc = _download_checkpoint(as_alice, case_id, tmp_path)
    with app.app_context():
        for event in custody.chain_events(case_id):
            if event.id >= doc["signed"]["head_event_id"]:
                db.session.delete(event)
        db.session.commit()
    result = _verify_cli(app, path)
    assert result.exit_code == 1 and "no longer exists" in result.output


def test_forged_checkpoint_is_rejected(app, as_alice, tmp_path):
    case_id = create_case(as_alice, "CR-FG")
    path, doc = _download_checkpoint(as_alice, case_id, tmp_path)
    doc["signed"]["event_count"] = 99
    path.write_text(json.dumps(doc))
    result = _verify_cli(app, path)
    assert result.exit_code == 1 and "altered" in result.output


def test_system_checkpoint_is_admin_only(app, client, tmp_path):
    login(client, "alice")
    assert client.post("/admin/audit/checkpoint").status_code == 403
    client.post("/logout")
    login(client, "admin")
    resp = client.post("/admin/audit/checkpoint")
    assert resp.status_code == 200
    doc = json.loads(resp.data)
    assert doc["signed"]["scope"] == "system" and doc["signed"]["case_number"] is None
    path = tmp_path / "sys.sig.json"
    path.write_bytes(resp.data)
    assert _verify_cli(app, path).exit_code == 0


def test_checkpoint_cli_writes_every_chain(app, as_alice, tmp_path):
    create_case(as_alice, "CR-A")
    create_case(as_alice, "CR-B")
    out = tmp_path / "cps"
    result = app.test_cli_runner().invoke(args=["checkpoint", str(out)])
    assert result.exit_code == 0, result.output
    files = sorted(p.name for p in out.iterdir())
    assert len(files) == 3 and any("system" in f for f in files) and any("CR-A" in f for f in files)
    for f in out.iterdir():
        assert _verify_cli(app, f).exit_code == 0
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(CustodyEvent)
                                 .where(CustodyEvent.action == "CHECKPOINT_EXPORTED")) == 3


def test_offline_verifier_checks_checkpoint_signature(app, as_alice, tmp_path):
    case_id = create_case(as_alice, "CR-OFF")
    path, _ = _download_checkpoint(as_alice, case_id, tmp_path)
    (tmp_path / "key.pem").write_bytes(as_alice.get("/signing-key.pem").data)
    result = _offline(path, "--key", tmp_path / "key.pem")
    assert result.returncode == 0 and "custody-checkpoint" in result.stdout


# --- key rotation -----------------------------------------------------------

def _rotate(app, *args):
    result = app.test_cli_runner().invoke(args=["rotate-signing-key", *args])
    assert result.exit_code == 0, result.output
    return result


def test_rotation_keeps_old_signatures_valid(app, as_alice, tmp_path):
    _, report_id, label, pdf, out = _report_with_files(app, as_alice, tmp_path)
    old_fp = app.extensions["signing_fingerprint"]
    old_pem = (out / "key.pem").read_text()

    _rotate(app, "--reason", "yearly rotation")
    new_fp = app.extensions["signing_fingerprint"]
    assert new_fp != old_fp
    assert app.config["SIGNING_KEY_FILE"].stat().st_mode & 0o777 == 0o600

    # the old report still verifies, and says it was signed by the previous key
    page = as_alice.post("/reports/verify", data={"report": (open(out / f"{label}.pdf", "rb"), "r.pdf")}).data
    assert "valid, made with this instance&#39;s previous key".encode() in page
    # new signatures use the new key
    with app.app_context():
        assert keys.sign({"x": 1})["key_fingerprint"] == new_fp
        events = custody.chain_events(None)
        assert events[-1].action == "SIGNING_KEY_ROTATED"
        assert events[-1].details_dict == {"old_key": old_fp, "new_key": new_fp, "compromised": False,
                                           "reason": "yearly rotation"}
    # the page lists the old key, and its public key can still be downloaded
    page = as_alice.get("/signing-key").data.decode()
    assert new_fp in page and old_fp in page and "retired" in page
    assert as_alice.get(f"/signing-keys/{old_fp}.pem").data.decode() == old_pem
    assert as_alice.get(f"/signing-keys/{'0' * 64}.pem").status_code == 404
    # offline: the old signature checks out against the old public key
    assert _offline(out / f"{label}.pdf.sig.json", "--key", out / "key.pem").returncode == 0


def test_compromised_key_signatures_are_rejected(app, as_alice, tmp_path):
    _, _, label, _, out = _report_with_files(app, as_alice, tmp_path)
    runner = app.test_cli_runner()
    assert runner.invoke(args=["rotate-signing-key", "--compromised"]).exit_code != 0  # reason required
    _rotate(app, "--compromised", "--reason", "laptop stolen")
    page = as_alice.post("/reports/verify", data={"report": (open(out / f"{label}.pdf", "rb"), "r.pdf")}).data
    assert b"Signature problem" in page and b"revoked as compromised" in page
    assert b"revoked" in as_alice.get("/signing-key").data


def test_revoking_a_retired_key(app, as_alice, tmp_path):
    case_id = create_case(as_alice, "CR-REV")
    path, _ = _download_checkpoint(as_alice, case_id, tmp_path)
    old_fp = app.extensions["signing_fingerprint"]
    _rotate(app)
    assert _verify_cli(app, path).exit_code == 0  # still trusted after a normal rotation

    runner = app.test_cli_runner()
    assert runner.invoke(args=["revoke-signing-key", app.extensions["signing_fingerprint"],
                               "--reason", "x"]).exit_code != 0  # not the current key
    assert runner.invoke(args=["revoke-signing-key", "ab" * 32, "--reason", "x"]).exit_code != 0
    result = runner.invoke(args=["revoke-signing-key", old_fp.upper(), "--reason", "found in a backup leak"])
    assert result.exit_code == 0, result.output
    result = _verify_cli(app, path)
    assert result.exit_code == 1 and "revoked" in result.output
    with app.app_context():
        assert custody.chain_events(None)[-1].action == "SIGNING_KEY_REVOKED"


def test_running_app_picks_up_a_rotation_done_elsewhere(app, tmp_path):
    """The CLI runs in another process; the web app must start using the new key."""
    other = make_app(tmp_path / "other", SIGNING_KEY_FILE=app.config["SIGNING_KEY_FILE"])
    with other.app_context():
        keys.rotate()
        new_fp = keys.fingerprint()
    with app.app_context():
        assert keys.fingerprint() == new_fp
        assert keys.sign({})["key_fingerprint"] == new_fp


def test_export_includes_previous_keys(app, as_alice, tmp_path):
    import io
    import zipfile

    case_id = create_case(as_alice, "CR-PK")
    as_alice.post(f"/cases/{case_id}/reports")
    old_fp = app.extensions["signing_fingerprint"]
    _rotate(app)
    data = as_alice.post(f"/cases/{case_id}/export").data
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        assert f"previous-keys/{old_fp[:16]}.pem" in zf.namelist()
        manifest = json.loads(zf.read("manifest.json"))
    assert manifest["previous_signing_keys"][0]["fingerprint"] == old_fp
    assert manifest["signing_key_fingerprint"] == app.extensions["signing_fingerprint"]
