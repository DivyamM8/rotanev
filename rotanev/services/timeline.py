"""Case timeline: one chronology built from every timestamp Rotanev knows.

Sources, per evidence item:
* embedded creation/capture time      (from the file's own metadata)
* embedded modification times         (each distinct ModifyDate found)
* file last-modified time             (reported by the submitting computer)
* acquisition into Rotanev            (server clock, UTC)
plus, optionally, every custody event.

Embedded times without a timezone cannot be placed exactly on a UTC line.
They are positioned as if they were UTC and clearly marked, which is the
honest choice; the investigator can correct for the device's local zone.
"""
from dataclasses import dataclass
from datetime import UTC, datetime

from .metadata import find_all, parse_date

KIND_LABELS = {
    "captured": "Created / captured",
    "modified": "Modified (embedded)",
    "file_mtime": "File last modified (submitter's computer)",
    "acquired": "Acquired into evidence",
    "custody": "Custody activity",
}


@dataclass
class Entry:
    sort_key: datetime  # always timezone-aware for ordering
    display: str
    tz_known: bool
    kind: str
    title: str
    detail: str = ""
    evidence_id: int | None = None
    evidence_label: str | None = None
    category: str | None = None

    @property
    def kind_label(self) -> str:
        return KIND_LABELS[self.kind]

    @property
    def day(self) -> str:
        return self.sort_key.strftime("%Y-%m-%d")


def _aware(dt: datetime) -> datetime:
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _utc_display(dt: datetime) -> str:
    return _aware(dt).strftime("%Y-%m-%d %H:%M:%S UTC")


def evidence_entries(item) -> list[Entry]:
    common = {"evidence_id": item.id, "evidence_label": item.label, "category": item.category}
    entries = []
    meta = item.meta
    facts = meta.get("key_facts", {})

    if facts.get("captured_raw"):
        if item.captured_tz_known and item.captured_at:
            dt, tz = item.captured_at, True  # stored in UTC with the offset applied
        else:
            dt, tz = parse_date(facts["captured_raw"])
        if dt:
            entries.append(Entry(_aware(dt), _utc_display(dt) if tz else facts["captured_raw"], tz, "captured",
                                 f"{item.label} created / captured",
                                 f"{item.original_filename} · {facts.get('captured_source', '')}"
                                 + (f" · {facts['device']}" if facts.get("device") else ""), **common))

    seen = set()
    for key, raw in find_all(meta.get("exiftool"), "ModifyDate").items():
        dt, tz = parse_date(raw)
        if not dt or raw in seen:
            continue
        seen.add(raw)
        entries.append(Entry(_aware(dt), _utc_display(dt) if tz else raw, tz, "modified",
                             f"{item.label} modified", f"{item.original_filename} · {key}", **common))

    if item.client_last_modified:
        entries.append(Entry(_aware(item.client_last_modified), _utc_display(item.client_last_modified), True,
                             "file_mtime", f"{item.label} file last modified", item.original_filename, **common))

    entries.append(Entry(_aware(item.acquired_at), _utc_display(item.acquired_at), True, "acquired",
                         f"{item.label} acquired", f"{item.original_filename} · by {item.acquired_by.full_name}"
                         + (f" · source: {item.source}" if item.source else ""), **common))
    return entries


def custody_entries(events) -> list[Entry]:
    out = []
    for ev in events:
        if ev.action == "EVIDENCE_ACQUIRED":
            continue  # already represented by the "acquired" entry
        out.append(Entry(_aware(ev.timestamp), _utc_display(ev.timestamp), True, "custody",
                         ev.action.replace("_", " ").capitalize(), ev.actor,
                         ev.evidence.id if ev.evidence else None, ev.evidence.label if ev.evidence else None,
                         ev.evidence.category if ev.evidence else None))
    return out


def build(case, events=None) -> list[Entry]:
    entries = [e for item in case.evidence for e in evidence_entries(item)]
    if events is not None:
        entries += custody_entries(events)
    order = list(KIND_LABELS)
    entries.sort(key=lambda e: (e.sort_key, order.index(e.kind)))
    return entries
