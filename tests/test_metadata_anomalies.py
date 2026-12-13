"""Metadata interpretation and anomaly rules.

ExifTool output is represented by dictionaries shaped exactly like
``exiftool -json -G1 -a -s`` (and ``-n`` for the GPS call), so the rules are
tested deterministically without requiring ExifTool on the test machine.
"""
from datetime import UTC, datetime, timedelta, timezone

import pytest

from rotanev.services import anomalies, filetype, metadata

JPEG = filetype._SIGNATURES[0][2]
INTAKE = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)

CAMERA_ORIGINAL = {
    "IFD0:Make": "Apple",
    "IFD0:Model": "iPhone 15 Pro",
    "IFD0:Software": "17.4.1",
    "IFD0:ModifyDate": "2026:02:14 18:30:05",
    "ExifIFD:DateTimeOriginal": "2026:02:14 18:30:05",
    "ExifIFD:OffsetTimeOriginal": "+05:30",
    "ExifIFD:CreateDate": "2026:02:14 18:30:05",
    "File:FileType": "JPEG",
    "Composite:ImageSize": "4032x3024",
}
GPS_NUMERIC = {"GPSLatitude": 28.6139, "GPSLongitude": 77.209, "GPSAltitude": 216.4}


def run(exif, *, numeric=None, ffprobe=None, filename="IMG_1001.JPG", ftype=JPEG, client_mtime=None,
        duplicate_of=None, errors=()):
    result = {"exiftool": exif, "exiftool_numeric": numeric or {}, "ffprobe": ffprobe, "errors": list(errors),
              "tools": {"exiftool": "13.66"}}
    facts = metadata.summarize(result)
    flags = anomalies.analyze(result=result, facts=facts, filename=filename, ftype=ftype, acquired_at=INTAKE,
                              client_mtime=client_mtime, duplicate_of=duplicate_of)
    return facts, {f["code"] for f in flags}, flags


# ---------------------------------------------------------------- dates

@pytest.mark.parametrize("raw, expected, tz_known", [
    ("2026:02:14 18:30:05", datetime(2026, 2, 14, 18, 30, 5), False),
    ("2026:02:14 18:30:05.123", datetime(2026, 2, 14, 18, 30, 5, 123000), False),
    ("2026:02:14 18:30:05+05:30", datetime(2026, 2, 14, 18, 30, 5, tzinfo=timezone(timedelta(hours=5, minutes=30))), True),
    ("2026:02:14 18:30:05Z", datetime(2026, 2, 14, 18, 30, 5, tzinfo=UTC), True),
    ("2026-02-14T13:00:05.000000Z", datetime(2026, 2, 14, 13, 0, 5, tzinfo=UTC), True),  # ffprobe style
    ("0000:00:00 00:00:00", None, False),
    ("not a date", None, False),
    (None, None, False),
])
def test_parse_date(raw, expected, tz_known):
    assert metadata.parse_date(raw) == (expected, tz_known)


# ---------------------------------------------------------------- key facts

def test_key_facts_from_camera_original():
    facts, codes, _ = run(CAMERA_ORIGINAL, numeric=GPS_NUMERIC)
    assert facts.device == "Apple iPhone 15 Pro"
    assert facts.captured_tz_known  # OffsetTimeOriginal applied
    assert facts.captured_at.utcoffset() == timedelta(hours=5, minutes=30)
    assert (facts.gps_lat, facts.gps_lon, facts.gps_alt) == (28.6139, 77.209, 216.4)
    assert facts.dimensions == "4032x3024"
    assert codes == set(), "an untouched camera original must raise no flags"


def test_device_model_already_contains_make():
    facts, *_ = run({"IFD0:Make": "Canon", "IFD0:Model": "Canon EOS R6"})
    assert facts.device == "Canon EOS R6"


def test_quicktime_gps_coordinates_fallback():
    facts, *_ = run({"QuickTime:CreateDate": "2026:01:01 10:00:00"}, numeric={"GPSCoordinates": "51.5007 -0.1246 12.5"})
    assert (facts.gps_lat, facts.gps_lon, facts.gps_alt) == (51.5007, -0.1246, 12.5)


def test_ffprobe_iso6709_gps_without_exiftool():
    probe = {"format": {"tags": {"com.apple.quicktime.location.ISO6709": "+40.6892-074.0445+010.000/",
                                 "creation_time": "2026-01-02T03:04:05.000000Z"}}, "streams": []}
    facts, *_ = run(None, ffprobe=probe, ftype=filetype._FTYP_BRANDS["qt  "], filename="clip.mov")
    assert (facts.gps_lat, facts.gps_lon) == (40.6892, -74.0445)
    assert facts.captured_tz_known and facts.captured_source == "ffprobe:creation_time"


def test_pdf_creator_is_software_not_author():
    facts, *_ = run({"PDF:Creator": "Microsoft Word", "PDF:Producer": "macOS Quartz PDFContext",
                     "PDF:Author": "R. Sharma"}, ftype=filetype._SIGNATURES[7][2], filename="a.pdf")
    assert facts.author == "R. Sharma"
    assert "Microsoft Word" in facts.software


def test_docx_creator_is_a_person():
    facts, codes, _ = run({"XML:Creator": "Asha Verma", "XML:LastModifiedBy": "Vikram Rao",
                           "XML:RevisionNumber": 14, "XML:Application": "Microsoft Office Word"},
                          ftype=filetype._OOXML["word/"], filename="contract.docx")
    assert facts.author == "Asha Verma"
    assert "Microsoft Office Word" in facts.software
    assert {"DIFFERENT_EDITOR", "REVISIONS"} <= codes


# ---------------------------------------------------------------- rules

def test_extension_mismatch_flag():
    _, codes, flags = run(CAMERA_ORIGINAL, filename="bank_statement.pdf")
    assert "EXT_MISMATCH" in codes
    assert flags[0]["severity"] == "high", "high-severity flags sort first"


def test_photoshop_and_modified_after_capture():
    exif = dict(CAMERA_ORIGINAL, **{"IFD0:Software": "Adobe Photoshop 25.3 (Windows)",
                                    "IFD0:ModifyDate": "2026:02:20 09:12:44"})
    _, codes, flags = run(exif)
    assert {"EDITING_SOFTWARE", "MODIFIED_AFTER_CREATION"} <= codes
    gap = next(f for f in flags if f["code"] == "MODIFIED_AFTER_CREATION")["detail"]
    assert "5d 14h 42m" in gap


def test_created_after_modified_is_high():
    exif = dict(CAMERA_ORIGINAL, **{"IFD0:ModifyDate": "2026:02:10 08:00:00"})
    _, codes, _ = run(exif)
    assert "DATE_ORDER_IMPOSSIBLE" in codes


def test_naive_vs_aware_dates_not_compared():
    exif = {"ExifIFD:DateTimeOriginal": "2026:02:14 18:30:05", "XMP-xmp:ModifyDate": "2026:02:14 13:00:05Z"}
    _, codes, _ = run(exif)
    assert not {"MODIFIED_AFTER_CREATION", "DATE_ORDER_IMPOSSIBLE"} & codes


def test_future_date():
    _, codes, _ = run(dict(CAMERA_ORIGINAL, **{"ExifIFD:DateTimeOriginal": "2027:06:01 10:00:00",
                                               "IFD0:ModifyDate": "2027:06:01 10:00:00",
                                               "ExifIFD:CreateDate": "2027:06:01 10:00:00"}))
    assert "FUTURE_DATE" in codes


def test_naive_date_within_timezone_slack_is_not_future():
    # 20:00 camera-local on intake day could be legitimately "ahead" of 12:00 UTC (UTC+8..+14)
    _, codes, _ = run({"ExifIFD:DateTimeOriginal": "2026:03:01 20:00:00"})
    assert "FUTURE_DATE" not in codes


def test_metadata_stripped():
    _, codes, _ = run({"File:FileType": "JPEG", "Composite:ImageSize": "1600x1200"})
    assert "METADATA_STRIPPED" in codes


def test_stripped_not_flagged_without_exiftool():
    _, codes, _ = run(None, errors=["ExifTool is not installed: embedded metadata was not extracted."])
    assert "METADATA_STRIPPED" not in codes and "ANALYSIS_LIMITED" in codes


def test_ffmpeg_reencode_and_zeroed_quicktime_date():
    exif = {"QuickTime:CreateDate": "0000:00:00 00:00:00", "QuickTime:Encoder": "Lavf61.7.100"}
    _, codes, _ = run(exif, ftype=filetype._MP4, filename="video.mp4")
    assert {"REENCODED", "CREATION_DATE_ZEROED"} <= codes


def test_mtime_before_capture():
    _, codes, _ = run(CAMERA_ORIGINAL, client_mtime=datetime(2026, 1, 1, tzinfo=UTC))
    assert "MTIME_BEFORE_CAPTURE" in codes


def test_null_island_and_duplicate():
    _, codes, _ = run(CAMERA_ORIGINAL, numeric={"GPSLatitude": 0, "GPSLongitude": 0}, duplicate_of="E-001")
    assert {"GPS_NULL_ISLAND", "DUPLICATE"} <= codes


def test_edit_history():
    exif = dict(CAMERA_ORIGINAL, **{"XMP-xmpMM:HistoryAction": ["created", "saved", "converted"],
                                    "XMP-xmpMM:HistorySoftwareAgent": ["Adobe Photoshop 25.3", "Adobe Photoshop 25.3"]})
    _, codes, _ = run(exif)
    assert {"EDIT_HISTORY", "EDITING_SOFTWARE"} <= codes


def test_grouped_display():
    groups = metadata.grouped(CAMERA_ORIGINAL)
    assert groups["IFD0"]["Make"] == "Apple" and "ExifIFD" in groups


def test_document_modified_after_creation_is_only_info():
    exif = {"PDF:CreateDate": "2026:01:05 10:00:00+05:30", "PDF:ModifyDate": "2026:01:10 12:00:00+05:30"}
    _, _, flags = run(exif, ftype=filetype._SIGNATURES[7][2], filename="invoice.pdf")
    flag = next(f for f in flags if f["code"] == "MODIFIED_AFTER_CREATION")
    assert flag["severity"] == "info"


def test_pdf_tool_flagged():
    _, codes, _ = run({"PDF:Producer": "iLovePDF", "PDF:Creator": "Microsoft Word"},
                      ftype=filetype._SIGNATURES[7][2], filename="invoice.pdf")
    assert "EDITING_SOFTWARE" in codes
