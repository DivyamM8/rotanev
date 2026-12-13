import os
import shutil
import subprocess

import pytest

from rotanev.extensions import db
from rotanev.models import Evidence
from rotanev.services import custody

from .conftest import create_case
from .test_intake_custody import JPEG_BYTES, upload


def _evidence(app, evidence_id):
    return db.session.get(Evidence, evidence_id)


def test_verify_intact(app, as_alice):
    case_id = create_case(as_alice)
    evidence_id = upload(as_alice, case_id, JPEG_BYTES).get_json()["id"]
    as_alice.post(f"/evidence/{evidence_id}/verify")
    with app.app_context():
        item = _evidence(app, evidence_id)
        assert item.integrity_status == "intact" and item.last_verified_at
        assert custody.chain_events(case_id)[-1].action == "INTEGRITY_VERIFIED"


def test_tampered_file_detected(app, as_alice):
    case_id = create_case(as_alice)
    evidence_id = upload(as_alice, case_id, JPEG_BYTES).get_json()["id"]
    with app.app_context():
        path = app.config["VAULT_DIR"] / _evidence(app, evidence_id).stored_path
    # an attacker with filesystem access defeats the read-only bit and edits one byte
    os.chmod(path, 0o644)
    data = bytearray(path.read_bytes())
    data[-1] ^= 0xFF
    path.write_bytes(bytes(data))

    resp = as_alice.post(f"/cases/{case_id}/verify", follow_redirects=True)
    assert b"INTEGRITY FAILURE" in resp.data
    with app.app_context():
        assert _evidence(app, evidence_id).integrity_status == "mismatch"
        last = custody.chain_events(case_id)[-1]
        assert last.action == "INTEGRITY_FAILED" and last.details_dict["actual_sha256"] != last.details_dict["expected_sha256"]


def test_missing_file_detected(app, as_alice):
    case_id = create_case(as_alice)
    evidence_id = upload(as_alice, case_id, JPEG_BYTES).get_json()["id"]
    with app.app_context():
        (app.config["VAULT_DIR"] / _evidence(app, evidence_id).stored_path).unlink()
    as_alice.post(f"/evidence/{evidence_id}/verify")
    with app.app_context():
        assert _evidence(app, evidence_id).integrity_status == "missing"


def test_verify_allowed_on_closed_case(app, as_alice):
    case_id = create_case(as_alice)
    evidence_id = upload(as_alice, case_id, JPEG_BYTES).get_json()["id"]
    as_alice.post(f"/cases/{case_id}/status", data={"status": "closed"})
    assert as_alice.post(f"/evidence/{evidence_id}/verify").status_code == 302
    assert as_alice.post(f"/evidence/{evidence_id}/reanalyze").status_code == 403


def test_cli_verify_all_exit_code(app, as_alice):
    case_id = create_case(as_alice)
    evidence_id = upload(as_alice, case_id, JPEG_BYTES).get_json()["id"]
    runner = app.test_cli_runner()
    ok = runner.invoke(args=["verify-all"])
    assert ok.exit_code == 0 and "1 items checked, 0 failed" in ok.output
    with app.app_context():
        (app.config["VAULT_DIR"] / _evidence(app, evidence_id).stored_path).unlink()
    bad = runner.invoke(args=["verify-all"])
    assert bad.exit_code == 1 and "FAIL" in bad.output


def test_detail_page_renders_with_metadata(as_alice):
    case_id = create_case(as_alice)
    evidence_id = upload(as_alice, case_id, JPEG_BYTES).get_json()["id"]
    page = as_alice.get(f"/evidence/{evidence_id}")
    assert page.status_code == 200 and b"Anomaly flags" in page.data


# ------------------------------------------------- real media through ffprobe

needs_ffmpeg = pytest.mark.skipif(not (shutil.which("ffmpeg") and shutil.which("ffprobe")),
                                  reason="ffmpeg/ffprobe not installed")


@needs_ffmpeg
def test_real_video_analysed(app, as_alice, tmp_path):
    clip = tmp_path / "cctv.mp4"
    subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc=size=320x240:rate=10:duration=1",
                    "-f", "lavfi", "-i", "sine=frequency=440:duration=1", "-shortest",
                    "-metadata", "creation_time=2026-02-10T08:15:00Z",
                    "-metadata", "location=+19.0760+072.8777/", "-c:v", "mpeg4", "-c:a", "aac", str(clip)],
                   check=True)
    case_id = create_case(as_alice)
    body = upload(as_alice, case_id, clip.read_bytes(), filename="cctv.mp4").get_json()
    with app.app_context():
        item = _evidence(app, body["id"])
        assert item.category == "video"
        facts = item.meta["key_facts"]
        assert facts["duration_seconds"] == pytest.approx(1.0, abs=0.2)
        assert any(c.startswith("video: mpeg4 320x240") for c in facts["codecs"])
        assert item.captured_tz_known and item.captured_at_raw.startswith("2026-02-10T08:15:00")
        assert item.gps_lat == pytest.approx(19.076, abs=1e-4)
        assert item.gps_lon == pytest.approx(72.8777, abs=1e-4)
        # ffmpeg writes "Lavf…" as the encoder: must be recognised as re-encoded
        assert "REENCODED" in {f["code"] for f in item.flags}


@needs_ffmpeg
def test_real_audio_analysed(app, as_alice, tmp_path):
    clip = tmp_path / "call.wav"
    subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "sine=frequency=300:duration=2", str(clip)], check=True)
    case_id = create_case(as_alice)
    body = upload(as_alice, case_id, clip.read_bytes(), filename="call.wav").get_json()
    with app.app_context():
        item = _evidence(app, body["id"])
        assert item.detected_type == "WAV audio"
        assert item.meta["key_facts"]["duration_seconds"] == pytest.approx(2.0, abs=0.1)


needs_exiftool = pytest.mark.skipif(not (shutil.which("exiftool") and shutil.which("ffmpeg")),
                                    reason="exiftool/ffmpeg not installed")


@needs_exiftool
def test_real_exiftool_photo_end_to_end(app, as_alice, tmp_path):
    photo = tmp_path / "IMG_2001.jpg"
    subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc=size=640x480", "-frames:v", "1", str(photo)], check=True)
    subprocess.run(["exiftool", "-q", "-overwrite_original", "-Make=Apple", "-Model=iPhone 15 Pro",
                    "-Software=Adobe Photoshop 25.3 (Windows)", "-DateTimeOriginal=2026:02:14 18:30:05",
                    "-OffsetTimeOriginal=+05:30", "-ModifyDate=2026:02:20 09:12:44",
                    "-GPSLatitude=33.8568", "-GPSLatitudeRef=S", "-GPSLongitude=151.2153", "-GPSLongitudeRef=E",
                    str(photo)], check=True)
    case_id = create_case(as_alice)
    body = upload(as_alice, case_id, photo.read_bytes(), filename="IMG_2001.jpg").get_json()
    assert body["flags"]["warning"] >= 2
    with app.app_context():
        item = _evidence(app, body["id"])
        assert item.device == "Apple iPhone 15 Pro"
        assert (item.gps_lat, item.gps_lon) == (-33.8568, 151.2153)
        assert item.captured_tz_known and item.captured_at_raw == "2026:02:14 18:30:05"
        assert {"EDITING_SOFTWARE", "MODIFIED_AFTER_CREATION"} <= {f["code"] for f in item.flags}
        assert not any(k.startswith("System:") for k in item.meta["exiftool"])
    page = as_alice.get(f"/evidence/{body['id']}").data
    assert b"Processed with Adobe Photoshop" in page and b"IFD0" in page
