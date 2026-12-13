from datetime import UTC, datetime

from rotanev.extensions import db
from rotanev.models import Evidence
from rotanev.services import timeline

from .conftest import create_case
from .test_intake_custody import JPEG_BYTES, upload


def _set(app, evidence_id, **fields):
    with app.app_context():
        item = db.session.get(Evidence, evidence_id)
        for k, v in fields.items():
            setattr(item, k, v)
        db.session.commit()


def test_map_shows_only_geotagged(app, as_alice):
    case_id = create_case(as_alice)
    a = upload(as_alice, case_id, JPEG_BYTES, filename="a.jpg").get_json()["id"]
    upload(as_alice, case_id, JPEG_BYTES + b"x", filename="b.jpg")
    _set(app, a, gps_lat=-33.8568, gps_lon=151.2153, captured_at_raw="2026:02:14 18:30:05")

    page = as_alice.get(f"/cases/{case_id}/map").data.decode()
    assert '"lat": -33.8568' in page and '"lon": 151.2153' in page
    assert "No GPS" in page and "b.jpg" in page


def test_map_empty_state(as_alice):
    case_id = create_case(as_alice)
    assert b"No evidence in this case carries GPS" in as_alice.get(f"/cases/{case_id}/map").data


def test_map_filename_is_escaped(app, as_alice):
    case_id = create_case(as_alice)
    a = upload(as_alice, case_id, JPEG_BYTES, filename="</script><b>x.jpg").get_json()["id"]
    _set(app, a, gps_lat=1.0, gps_lon=2.0)
    page = as_alice.get(f"/cases/{case_id}/map").data.decode()
    assert "</script><b>" not in page


def test_timeline_orders_and_marks_timezones(app, as_alice):
    case_id = create_case(as_alice)
    a = upload(as_alice, case_id, JPEG_BYTES, filename="a.jpg").get_json()["id"]
    b = upload(as_alice, case_id, JPEG_BYTES + b"x", filename="b.jpg").get_json()["id"]
    # a: naive camera time; b: timezone-aware, earlier in absolute terms
    with app.app_context():
        for evidence_id, raw, known, when in ((a, "2026:02:14 18:30:05", False, datetime(2026, 2, 14, 18, 30, 5)),
                                              (b, "2026:02:14 18:30:05", True, datetime(2026, 2, 14, 13, 0, 5))):
            item = db.session.get(Evidence, evidence_id)
            meta = item.meta
            meta["key_facts"].update(captured_raw=raw, captured_tz_known=known, captured_source="ExifIFD:DateTimeOriginal")
            import json
            item.metadata_json = json.dumps(meta)
            item.captured_at, item.captured_tz_known, item.captured_at_raw = when, known, raw
        db.session.commit()

        case = db.session.get(Evidence, a).case
        entries = timeline.build(case)
        captured = [e for e in entries if e.kind == "captured"]
        assert [e.evidence_label for e in captured] == ["E-002", "E-001"]
        assert captured[0].display == "2026-02-14 13:00:05 UTC" and captured[0].tz_known
        assert captured[1].display == "2026:02:14 18:30:05" and not captured[1].tz_known
        assert sum(e.kind == "acquired" for e in entries) == 2

    page = as_alice.get(f"/cases/{case_id}/timeline").data
    assert b"local \xc2\xb7 tz unknown" in page


def test_timeline_custody_toggle(as_alice):
    case_id = create_case(as_alice)
    upload(as_alice, case_id, JPEG_BYTES)
    assert b"Case opened" not in as_alice.get(f"/cases/{case_id}/timeline").data
    assert b"Case opened" in as_alice.get(f"/cases/{case_id}/timeline?custody=1").data


def test_timeline_access_control(app, as_alice):
    case_id = create_case(as_alice)
    from .conftest import login
    bob = login(app.test_client(), "bob")
    assert bob.get(f"/cases/{case_id}/timeline").status_code == 403
    assert bob.get(f"/cases/{case_id}/map").status_code == 403
