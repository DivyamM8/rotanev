from datetime import UTC, datetime


def utcnow() -> datetime:
    """Timezone-aware current UTC time. All timestamps in Rotanev are UTC."""
    return datetime.now(UTC)


def as_utc(dt: datetime | None) -> datetime | None:
    """SQLite drops tzinfo on read; values stored by Rotanev are always UTC."""
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def fmt_dt(dt: datetime | None) -> str:
    dt = as_utc(dt)
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC") if dt else "—"


def human_size(num: int | None) -> str:
    if num is None:
        return "—"
    size = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024
    return f"{num} B"


def fmt_detail(value) -> str:
    """Readable text for a custody-event detail value (stored as JSON)."""
    if value is None or value == "":
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ", ".join(fmt_detail(v) for v in value) if value else "none"
    if isinstance(value, dict):
        if value.keys() == {"from", "to"}:
            return f"{fmt_detail(value['from'])} → {fmt_detail(value['to'])}"
        if not value:
            return "none"
        return ", ".join(f"{k}: {fmt_detail(v)}" for k, v in value.items())
    return str(value)
