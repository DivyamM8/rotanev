"""Metadata extraction with ExifTool and ffprobe.

Both tools are only ever asked to *read*: Rotanev never passes ExifTool any
write option, and the vault file is read-only regardless.

The raw output of each tool is stored unchanged (so an examiner can always
see exactly what the tool reported) and a small set of key facts (device,
capture time, GPS position, software, author) is derived from it for the
case timeline, the map, anomaly checks and the report.
"""
import json
import re
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

from ..utils import utcnow

TOOL_TIMEOUT = 180  # seconds; ExifTool/ffprobe only read headers, so this is generous

# ExifTool family-1 groups that describe the vault copy, not the evidence
# (file name in the vault, permissions, access times). Excluded to avoid
# mistaking Rotanev's own storage details for evidence metadata.
EXCLUDED_GROUPS = {"System", "ExifTool"}


class MetadataError(Exception):
    pass


# --------------------------------------------------------------------------
# Tool discovery


@lru_cache(maxsize=8)
def tool_version(exe: str, kind: str) -> str | None:
    args = [exe, "-ver"] if kind == "exiftool" else [exe, "-version"]
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=15, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    first = out.strip().splitlines()[0] if out.strip() else ""
    if kind == "ffprobe":
        m = re.search(r"ffprobe version (\S+)", first)
        return m.group(1) if m else first or None
    return first or None


def tool_status(config) -> dict[str, str | None]:
    return {
        "exiftool": tool_version(config["EXIFTOOL_PATH"], "exiftool"),
        "ffprobe": tool_version(config["FFPROBE_PATH"], "ffprobe"),
    }


# --------------------------------------------------------------------------
# Running the tools


def _run_json(args: list[str]):
    try:
        proc = subprocess.run(args, capture_output=True, timeout=TOOL_TIMEOUT, check=False)
    except subprocess.TimeoutExpired as exc:
        raise MetadataError(f"{Path(args[0]).name} timed out after {TOOL_TIMEOUT}s") from exc
    except OSError as exc:
        raise MetadataError(f"could not run {args[0]}: {exc}") from exc
    try:
        return json.loads(proc.stdout.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        err = proc.stderr.decode("utf-8", errors="replace").strip()[:300]
        raise MetadataError(f"{Path(args[0]).name} produced no readable output ({err or 'no error text'})") from exc


def run_exiftool(path: Path, exe: str) -> tuple[dict, dict]:
    """Return (all tags grouped as 'Group:Tag', numeric GPS tags)."""
    common = ["-json", "-api", "largefilesupport=1", "-charset", "filename=utf8"]
    dump = _run_json([exe, *common, "-G1", "-a", "-s", str(path)])[0]
    # Composite tags are signed (S/W negative); the raw GPS: ones are not.
    numeric = _run_json([exe, *common, "-n", "-Composite:GPSLatitude", "-Composite:GPSLongitude", "-Composite:GPSAltitude",
                         "-GPSCoordinates", str(path)])[0]
    dump = {k: v for k, v in dump.items() if k != "SourceFile" and k.split(":")[0] not in EXCLUDED_GROUPS}
    numeric.pop("SourceFile", None)
    return dump, numeric


def run_ffprobe(path: Path, exe: str) -> dict:
    data = _run_json([exe, "-v", "error", "-print_format", "json", "-show_format", "-show_streams", str(path)])
    fmt = data.get("format", {})
    fmt.pop("filename", None)  # vault path, not evidence
    streams = []
    for s in data.get("streams", []):
        keep = ("index", "codec_type", "codec_name", "codec_long_name", "profile", "width", "height",
                "r_frame_rate", "pix_fmt", "sample_rate", "channels", "channel_layout", "duration",
                "bit_rate", "nb_frames", "tags")
        streams.append({k: s[k] for k in keep if k in s})
    if not fmt and not streams:
        raise MetadataError("ffprobe found no media streams")
    return {"format": fmt, "streams": streams}


def extract(path: Path, category: str, config) -> dict:
    """Run every applicable tool. Failures are recorded, never raised: a
    partial result is still useful and the gap itself is worth reporting."""
    tools = tool_status(config)
    result = {"extracted_at": utcnow().isoformat(), "tools": tools, "exiftool": None,
              "exiftool_numeric": None, "ffprobe": None, "errors": []}

    if tools["exiftool"]:
        try:
            result["exiftool"], result["exiftool_numeric"] = run_exiftool(path, config["EXIFTOOL_PATH"])
        except MetadataError as exc:
            result["errors"].append(f"ExifTool: {exc}")
    else:
        result["errors"].append("ExifTool is not installed: embedded metadata was not extracted.")

    if category in ("video", "audio"):
        if tools["ffprobe"]:
            try:
                result["ffprobe"] = run_ffprobe(path, config["FFPROBE_PATH"])
            except MetadataError as exc:
                result["errors"].append(f"ffprobe: {exc}")
        else:
            result["errors"].append("ffprobe is not installed: stream details were not extracted.")
    return result


# --------------------------------------------------------------------------
# Interpreting the output

_EXIF_DATE = re.compile(
    r"^(\d{4})[:\-](\d{2})[:\-](\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?(?:\.(\d+))?\s*(Z|[+\-]\d{2}:?\d{2})?"
)


def parse_date(raw) -> tuple[datetime | None, bool]:
    """Parse ExifTool/ffprobe date strings. Returns (datetime, timezone_known).

    Embedded dates frequently carry no timezone (EXIF stores camera-local
    time). Those are returned naive and tz_known=False; callers must not
    pretend to know the offset.
    """
    if not isinstance(raw, str):
        return None, False
    m = _EXIF_DATE.match(raw.strip())
    if not m:
        return None, False
    year, month, day, hh, mm, ss, frac, tz = m.groups()
    if year == "0000" or month == "00" or day == "00":
        return None, False  # "0000:00:00 00:00:00" means "not set"
    try:
        dt = datetime(int(year), int(month), int(day), int(hh), int(mm), int(ss or 0),
                      int((frac or "0")[:6].ljust(6, "0")))
    except ValueError:
        return None, False
    if tz is None:
        return dt, False
    if tz == "Z":
        return dt.replace(tzinfo=UTC), True
    sign = 1 if tz[0] == "+" else -1
    digits = tz[1:].replace(":", "")
    offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:4]))
    return dt.replace(tzinfo=timezone(sign * offset)), True


def find(tags: dict | None, *names: str, groups: tuple[str, ...] | None = None):
    """First non-empty value whose tag name (ignoring group) matches, trying
    names in priority order. ``groups`` optionally restricts the groups."""
    if not tags:
        return None
    for name in names:
        for key, value in tags.items():
            group, _, tag = key.rpartition(":")
            if tag == name and value not in (None, "", "0000:00:00 00:00:00"):
                if groups is None or group in groups:
                    return value
    return None


def find_all(tags: dict | None, name: str) -> dict:
    """All 'Group:Tag' entries for one tag name, e.g. every ModifyDate."""
    if not tags:
        return {}
    return {k: v for k, v in tags.items() if k.rpartition(":")[2] == name and v not in (None, "")}


_ISO6709 = re.compile(r"^([+\-]\d+(?:\.\d+)?)([+\-]\d+(?:\.\d+)?)([+\-]\d+(?:\.\d+)?)?")


def _parse_iso6709(raw: str):
    m = _ISO6709.match(raw or "")
    if not m:
        return None
    return float(m.group(1)), float(m.group(2)), float(m.group(3)) if m.group(3) else None


def _valid_coord(lat, lon) -> bool:
    return -90 <= lat <= 90 and -180 <= lon <= 180


@dataclass
class KeyFacts:
    device: str | None = None
    captured_at: datetime | None = None
    captured_raw: str | None = None
    captured_source: str | None = None
    captured_tz_known: bool = False
    gps_lat: float | None = None
    gps_lon: float | None = None
    gps_alt: float | None = None
    software: list[str] = field(default_factory=list)
    author: str | None = None
    last_modified_by: str | None = None
    dimensions: str | None = None
    duration_seconds: float | None = None
    codecs: list[str] = field(default_factory=list)
    title: str | None = None
    page_count: int | None = None

    def as_dict(self) -> dict:
        d = asdict(self)
        d["captured_at"] = self.captured_at.isoformat() if self.captured_at else None
        return d


# (tag, label) in priority order for "when was this created/captured"
CAPTURE_DATE_TAGS = (
    "DateTimeOriginal", "CreationDate", "DateCreated", "CreateDate", "MediaCreateDate", "TrackCreateDate",
)
SOFTWARE_TAGS = ("Software", "CreatorTool", "Producer", "Creator", "Application", "ProcessingSoftware",
                 "HistorySoftwareAgent", "Encoder", "EncodedBy", "AppVersion")


def _capture_date(exif: dict | None, ffprobe: dict | None):
    """Best creation time. Candidates are collected in priority order and a
    timezone-aware one wins over a naive one: e.g. for MP4 video, ffprobe's
    creation_time (UTC per the QuickTime spec) beats ExifTool's raw
    QuickTime:CreateDate, which ExifTool prints without a zone."""
    candidates = []
    for tag in CAPTURE_DATE_TAGS:
        for key, raw in find_all(exif, tag).items():
            dt, tz_known = parse_date(raw)
            if not dt:
                continue
            if not tz_known and tag == "DateTimeOriginal":
                offset = find(exif, "OffsetTimeOriginal", "TimeZone")
                if isinstance(offset, str):
                    with_tz, ok = parse_date(f"{raw[:19]}{offset}")
                    if ok:
                        dt, tz_known = with_tz, True
            candidates.append((dt, raw, key, tz_known))
    if ffprobe:
        raw = ffprobe.get("format", {}).get("tags", {}).get("creation_time")
        dt, tz_known = parse_date(raw)
        if dt:
            candidates.append((dt, raw, "ffprobe:creation_time", tz_known))
    for cand in candidates:
        if cand[3]:
            return cand
    return candidates[0] if candidates else (None, None, None, False)


def summarize(result: dict) -> KeyFacts:
    exif = result.get("exiftool") or {}
    numeric = result.get("exiftool_numeric") or {}
    probe = result.get("ffprobe") or {}
    ftags = {k.lower(): v for k, v in probe.get("format", {}).get("tags", {}).items()}
    facts = KeyFacts()

    make = find(exif, "Make") or ftags.get("com.apple.quicktime.make") or ftags.get("make")
    model = find(exif, "Model") or ftags.get("com.apple.quicktime.model") or ftags.get("model")
    if make or model:
        make, model = str(make or "").strip(), str(model or "").strip()
        facts.device = model if make and model.lower().startswith(make.lower()) else f"{make} {model}".strip()

    facts.captured_at, facts.captured_raw, facts.captured_source, facts.captured_tz_known = _capture_date(exif, probe)

    lat, lon, alt = numeric.get("GPSLatitude"), numeric.get("GPSLongitude"), numeric.get("GPSAltitude")
    if not (isinstance(lat, (int, float)) and isinstance(lon, (int, float))):
        lat = lon = None
        coords = numeric.get("GPSCoordinates")  # QuickTime, "-n" gives "lat lon alt"
        if isinstance(coords, str):
            parts = coords.replace(",", " ").split()
            try:
                lat, lon = float(parts[0]), float(parts[1])
                alt = float(parts[2]) if len(parts) > 2 else None
            except (IndexError, ValueError):
                lat = lon = None
    if lat is None:
        iso = ftags.get("com.apple.quicktime.location.iso6709") or ftags.get("location")
        if parsed := _parse_iso6709(iso):
            lat, lon, alt = parsed
    if lat is not None and lon is not None and _valid_coord(lat, lon):
        facts.gps_lat, facts.gps_lon = round(float(lat), 7), round(float(lon), 7)
        facts.gps_alt = round(float(alt), 2) if isinstance(alt, (int, float)) else None

    seen = []
    for tag in SOFTWARE_TAGS:
        for key, value in find_all(exif, tag).items():
            if tag == "Creator" and not key.startswith("PDF:"):
                continue  # outside PDF, "Creator" is a person, not software
            for v in value if isinstance(value, list) else [value]:
                if isinstance(v, str) and v.strip() and v.strip() not in seen:
                    seen.append(v.strip())
    for key in ("encoder", "software", "com.apple.quicktime.software"):
        if isinstance(ftags.get(key), str) and ftags[key] not in seen:
            seen.append(ftags[key])
    facts.software = seen

    person_creators = [v for k, v in find_all(exif, "Creator").items() if not k.startswith("PDF:")]
    facts.author = (find(exif, "Author", "Artist", "By-line")
                    or (person_creators[0] if person_creators else None) or ftags.get("artist"))
    if isinstance(facts.author, list):
        facts.author = ", ".join(map(str, facts.author))
    facts.last_modified_by = find(exif, "LastModifiedBy")
    facts.title = find(exif, "Title") or ftags.get("title")
    pages = find(exif, "PageCount", "Pages")
    facts.page_count = int(pages) if isinstance(pages, (int, float)) or (isinstance(pages, str) and pages.isdigit()) else None

    size = find(exif, "ImageSize")
    if size:
        facts.dimensions = str(size).replace(" ", "x") if "x" not in str(size) else str(size)
    for s in probe.get("streams", []):
        label = s.get("codec_name", "?")
        if s.get("codec_type") == "video" and s.get("width"):
            label += f" {s['width']}x{s['height']}"
            facts.dimensions = facts.dimensions or f"{s['width']}x{s['height']}"
        elif s.get("codec_type") == "audio" and s.get("sample_rate"):
            label += f" {int(s['sample_rate']) // 1000} kHz"
        facts.codecs.append(f"{s.get('codec_type', 'stream')}: {label}")
    try:
        facts.duration_seconds = round(float(probe.get("format", {}).get("duration")), 3)
    except (TypeError, ValueError):
        dur = numeric.get("Duration") or find(exif, "Duration")
        facts.duration_seconds = dur if isinstance(dur, (int, float)) else None
    return facts


def grouped(exif: dict | None) -> dict[str, dict]:
    """ExifTool tags arranged by group for display."""
    out: dict[str, dict] = {}
    for key, value in (exif or {}).items():
        group, _, tag = key.rpartition(":")
        out.setdefault(group or "Other", {})[tag] = value
    return dict(sorted(out.items()))
