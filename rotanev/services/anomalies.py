"""Automatic red-flag checks on evidence metadata.

A flag is a *lead for the investigator*, not a verdict: every flag explains
what was observed and why it may matter, and many have innocent explanations
(e.g. a photo exported from a phone gallery app). Severities:

* high    – inconsistent with an unaltered original; examine before relying on it
* warning – common sign of editing, re-encoding or metadata removal
* info    – context worth recording
"""
import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .filetype import FileType, extension_matches
from .metadata import KeyFacts, find, find_all, parse_date

HIGH, WARNING, INFO = "high", "warning", "info"
SEVERITY_ORDER = {HIGH: 0, WARNING: 1, INFO: 2}

# Allowed gap between "taken" and "last modified" stamps written by the
# capturing device itself (cameras can take a moment to write the file).
SAME_MOMENT = timedelta(seconds=60)

# Known editing / conversion software (lower-case substrings) → display name
EDITORS = {
    "photoshop": "Adobe Photoshop", "lightroom": "Adobe Lightroom", "gimp": "GIMP",
    "affinity": "Affinity", "pixelmator": "Pixelmator", "snapseed": "Snapseed",
    "picsart": "PicsArt", "canva": "Canva", "facetune": "Facetune", "paint.net": "Paint.NET",
    "photopea": "Photopea", "luminar": "Luminar", "capture one": "Capture One",
    "premiere": "Adobe Premiere", "after effects": "Adobe After Effects", "final cut": "Final Cut Pro",
    "davinci": "DaVinci Resolve", "imovie": "iMovie", "capcut": "CapCut", "kinemaster": "KineMaster",
    "handbrake": "HandBrake", "shotcut": "Shotcut", "openshot": "OpenShot", "filmora": "Filmora",
    "audacity": "Audacity", "audition": "Adobe Audition", "garageband": "GarageBand",
    "acrobat pro": "Adobe Acrobat (editing)", "pdfelement": "PDFelement", "ilovepdf": "iLovePDF",
    "smallpdf": "Smallpdf", "sejda": "Sejda PDF editor", "foxit phantompdf": "Foxit PhantomPDF",
    "nitro pro": "Nitro Pro", "pdf-xchange": "PDF-XChange Editor",
}
# FFmpeg's muxer/encoder signatures: present when media was re-encoded or remuxed
FFMPEG_SIGNS = re.compile(r"\b(?:lavf|lavc)\d|\bffmpeg\b", re.I)

STRIPPABLE_IMAGE_MIMES = {"image/jpeg", "image/heic", "image/heif", "image/tiff", "image/webp"}


@dataclass
class Flag:
    code: str
    severity: str
    title: str
    detail: str

    def as_dict(self) -> dict:
        return asdict(self)


def _fmt_gap(delta: timedelta) -> str:
    secs = int(abs(delta.total_seconds()))
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    parts = [f"{days}d"] * bool(days) + [f"{hours}h"] * bool(hours) + [f"{mins}m"] * bool(mins)
    return " ".join(parts) or f"{secs}s"


def _comparable(a: datetime, a_tz: bool, b: datetime, b_tz: bool):
    """Two embedded times can only be compared if both or neither carry a
    timezone (both-naive means same device clock, the normal EXIF case)."""
    if a_tz and b_tz:
        return a, b
    if not a_tz and not b_tz:
        return a.replace(tzinfo=None), b.replace(tzinfo=None)
    return None


def check_extension(filename: str, ftype: FileType) -> list[Flag]:
    if extension_matches(filename, ftype) is False:
        ext = Path(filename).suffix or "(none)"
        return [Flag("EXT_MISMATCH", HIGH, "File extension does not match content",
                     f"Named '{ext}' but the bytes identify it as {ftype.label}. "
                     "Renaming is a common way to disguise or hide files.")]
    return []


def check_software(facts: KeyFacts) -> list[Flag]:
    flags, named = [], set()
    for sw in facts.software:
        low = sw.lower()
        for needle, name in EDITORS.items():
            if needle in low and name not in named:
                named.add(name)
                flags.append(Flag("EDITING_SOFTWARE", WARNING, f"Processed with {name}",
                                  f"Metadata records the software '{sw}'. The file was saved by an editing or "
                                  "conversion application, so it may not be the original as captured or first produced."))
        if FFMPEG_SIGNS.search(sw) and "FFmpeg" not in named:
            named.add("FFmpeg")
            flags.append(Flag("REENCODED", WARNING, "Re-encoded or remuxed with FFmpeg",
                              f"Encoder tag '{sw}' is written by FFmpeg-based tools (converters, messaging apps, "
                              "editors), not by cameras or phones recording originally."))
    return flags


def check_edit_history(exif: dict) -> list[Flag]:
    actions = find(exif, "HistoryAction")
    if not actions:
        return []
    actions = actions if isinstance(actions, list) else [actions]
    agents = find(exif, "HistorySoftwareAgent") or []
    agents = agents if isinstance(agents, list) else [agents]
    detail = f"Embedded XMP edit history lists {len(actions)} action(s): {', '.join(map(str, actions[:8]))}"
    if agents:
        detail += f"; software: {', '.join(sorted(set(map(str, agents))))}"
    return [Flag("EDIT_HISTORY", WARNING, "Embedded edit history present", detail + ".")]


def _dates(exif: dict, tag: str):
    out = []
    for key, raw in find_all(exif, tag).items():
        dt, tz = parse_date(raw)
        if dt:
            out.append((key, raw, dt, tz))
    return out


def check_dates(exif: dict, facts: KeyFacts, acquired_at: datetime,
                client_mtime: datetime | None, category: str = "image") -> list[Flag]:
    flags = []
    created = _dates(exif, "DateTimeOriginal") or _dates(exif, "CreateDate") or _dates(exif, "CreationDate")
    modified = _dates(exif, "ModifyDate")

    if created and modified:
        c_key, c_raw, c_dt, c_tz = created[0]
        for m_key, m_raw, m_dt, m_tz in modified:
            pair = _comparable(c_dt, c_tz, m_dt, m_tz)
            if not pair:
                continue
            c, m = pair
            if m - c > SAME_MOMENT:
                if category == "document":
                    # documents are expected to be edited; record it as context
                    flags.append(Flag("MODIFIED_AFTER_CREATION", INFO, "Last saved after creation",
                                      f"{m_key} ({m_raw}) is {_fmt_gap(m - c)} after {c_key} ({c_raw}). "
                                      "Normal for documents, but it bounds when the content may have changed."))
                else:
                    flags.append(Flag("MODIFIED_AFTER_CREATION", WARNING, "Modified after it was created",
                                      f"{m_key} ({m_raw}) is {_fmt_gap(m - c)} after {c_key} ({c_raw}). "
                                      "Cameras and phones write both at capture; a later modify date means the file was re-saved."))
                break
            if c - m > SAME_MOMENT:
                flags.append(Flag("DATE_ORDER_IMPOSSIBLE", HIGH, "Created after it was last modified",
                                  f"{c_key} ({c_raw}) is {_fmt_gap(c - m)} after {m_key} ({m_raw}). "
                                  "This order is impossible for an untouched file and suggests dates were altered."))
                break

    # Dates in the future relative to intake. Naive (no-timezone) values get a
    # 14h allowance because their real offset from UTC is unknown.
    seen = set()
    for key, raw in (exif or {}).items():
        if not isinstance(raw, str) or key.split(":")[0] in ("File",):
            continue
        dt, tz = parse_date(raw)
        if not dt or raw in seen:
            continue
        seen.add(raw)
        limit = acquired_at if tz else acquired_at.replace(tzinfo=None) + timedelta(hours=14)
        if (dt if tz else dt.replace(tzinfo=None)) > limit:
            flags.append(Flag("FUTURE_DATE", HIGH, "Date is later than the time of intake",
                              f"{key} = {raw}, which is after the evidence was acquired ({acquired_at:%Y-%m-%d %H:%M} UTC). "
                              "Either the device clock was wrong or the value was edited."))
            break

    if facts.captured_at and client_mtime:
        cap = facts.captured_at if facts.captured_tz_known else facts.captured_at.replace(tzinfo=UTC)
        slack = timedelta(minutes=1) if facts.captured_tz_known else timedelta(hours=14)
        if client_mtime + slack < cap:
            flags.append(Flag("MTIME_BEFORE_CAPTURE", WARNING, "File system date earlier than capture date",
                              f"The file's last-modified time on the submitting computer ({client_mtime:%Y-%m-%d %H:%M} UTC) "
                              f"is before its embedded capture time ({facts.captured_raw}). One of the two clocks or values is wrong."))

    qt_zero = [k for k, v in (exif or {}).items()
               if k.startswith("QuickTime:") and k.endswith("CreateDate") and v == "0000:00:00 00:00:00"]
    if qt_zero:
        flags.append(Flag("CREATION_DATE_ZEROED", WARNING, "Video creation date is blank",
                          f"{', '.join(qt_zero)} is 0000:00:00. Phones and cameras always set it; blank dates are "
                          "typical of re-encoding, screen recording or messaging-app processing."))
    return flags


def check_stripped(exif: dict | None, mime: str, facts: KeyFacts) -> list[Flag]:
    if exif is None or mime not in STRIPPABLE_IMAGE_MIMES:
        return []
    has_camera = bool(find(exif, "Make") or find(exif, "Model"))
    has_capture = bool(find(exif, "DateTimeOriginal"))
    if not has_camera and not has_capture:
        return [Flag("METADATA_STRIPPED", WARNING, "Camera metadata missing",
                     "No camera make/model or original capture date. Social media and messaging apps "
                     "(WhatsApp, Facebook, Instagram…) strip this on upload, as do screenshots and deliberate scrubbing. "
                     "This is probably not the first-generation original.")]
    return []


def check_gps(facts: KeyFacts) -> list[Flag]:
    if facts.gps_lat is not None and abs(facts.gps_lat) < 1e-6 and abs(facts.gps_lon) < 1e-6:
        return [Flag("GPS_NULL_ISLAND", WARNING, "GPS position is 0°, 0°",
                     "Coordinates of exactly zero usually mean the device had no fix or the value was zeroed.")]
    return []


def check_document(exif: dict | None, facts: KeyFacts) -> list[Flag]:
    flags = []
    if facts.author and facts.last_modified_by and str(facts.author).strip().lower() != str(facts.last_modified_by).strip().lower():
        flags.append(Flag("DIFFERENT_EDITOR", INFO, "Last edited by someone other than the author",
                          f"Author: '{facts.author}'; last modified by: '{facts.last_modified_by}'."))
    revisions = find(exif, "RevisionNumber")
    if revisions:
        flags.append(Flag("REVISIONS", INFO, "Document revision count recorded",
                          f"RevisionNumber = {revisions}"
                          + (f"; total editing time {find(exif, 'TotalEditTime')}" if find(exif, "TotalEditTime") else "") + "."))
    return flags


def analyze(*, result: dict, facts: KeyFacts, filename: str, ftype: FileType, acquired_at: datetime,
            client_mtime: datetime | None = None, duplicate_of: str | None = None) -> list[dict]:
    exif = result.get("exiftool")
    flags: list[Flag] = []
    flags += check_extension(filename, ftype)
    flags += check_software(facts)
    if exif:
        flags += check_edit_history(exif)
        flags += check_document(exif, facts)
    flags += check_dates(exif or {}, facts, acquired_at, client_mtime, ftype.category)
    flags += check_stripped(exif, ftype.mime, facts)
    flags += check_gps(facts)
    if duplicate_of:
        flags.append(Flag("DUPLICATE", INFO, f"Identical to {duplicate_of}",
                          f"Same SHA-256 as {duplicate_of} in this case: the two files are byte-for-byte copies."))
    for err in result.get("errors", []):
        flags.append(Flag("ANALYSIS_LIMITED", INFO, "Analysis incomplete", err))
    flags.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    return [f.as_dict() for f in flags]
