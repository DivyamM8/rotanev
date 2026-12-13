import hmac
import json
import secrets
from datetime import datetime

from flask_login import UserMixin
from sqlalchemy import Column, ForeignKey, Index, String, Table, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from werkzeug.security import check_password_hash, generate_password_hash

from .extensions import db
from .utils import as_utc, utcnow

ROLE_ADMIN = "admin"
ROLE_INVESTIGATOR = "investigator"
ROLES = (ROLE_ADMIN, ROLE_INVESTIGATOR)

CASE_OPEN = "open"
CASE_CLOSED = "closed"


case_assignments = Table(
    "case_assignments",
    db.metadata,
    Column("case_id", ForeignKey("cases.id"), primary_key=True),
    Column("user_id", ForeignKey("users.id"), primary_key=True),
)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    full_name: Mapped[str] = mapped_column(String(128))
    password_hash: Mapped[str] = mapped_column(String(256))
    role: Mapped[str] = mapped_column(String(16), default=ROLE_INVESTIGATOR)
    active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    # Brute-force protection (see auth.login)
    failed_logins: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[datetime | None]
    # Part of the login session; replacing it signs the user out everywhere.
    session_token: Mapped[str] = mapped_column(String(64), default=lambda: secrets.token_hex(16))

    cases: Mapped[list["Case"]] = relationship(
        secondary=case_assignments, back_populates="investigators"
    )

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    def rotate_session_token(self) -> None:
        """Invalidate every existing login session of this user."""
        self.session_token = secrets.token_hex(16)

    def get_id(self) -> str:  # what Flask-Login stores in the session cookie
        return f"{self.id}:{self.session_token}"

    def session_token_matches(self, token: str) -> bool:
        return hmac.compare_digest(self.session_token or "", token)

    def is_locked(self, now: datetime) -> bool:
        return self.locked_until is not None and as_utc(self.locked_until) > now

    @property
    def is_active(self) -> bool:  # used by Flask-Login to block disabled users
        return self.active

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

    def __repr__(self) -> str:
        return f"<User {self.username}>"


class Case(db.Model):
    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_number: Mapped[str] = mapped_column(String(64), unique=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16), default=CASE_OPEN)
    created_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    created_by: Mapped[User] = relationship(foreign_keys=[created_by_id])
    investigators: Mapped[list[User]] = relationship(
        secondary=case_assignments, back_populates="cases"
    )

    @property
    def is_open(self) -> bool:
        return self.status == CASE_OPEN

    def can_access(self, user: User) -> bool:
        return user.is_admin or user in self.investigators

    evidence: Mapped[list["Evidence"]] = relationship(
        back_populates="case", order_by="Evidence.sequence"
    )

    def __repr__(self) -> str:
        return f"<Case {self.case_number}>"


# Integrity states of an evidence item
INTEGRITY_INTACT = "intact"  # hash matched at intake / last verification
INTEGRITY_MISMATCH = "mismatch"  # file content changed since intake
INTEGRITY_MISSING = "missing"  # file no longer present in the vault


class Evidence(db.Model):
    __tablename__ = "evidence"
    __table_args__ = (UniqueConstraint("case_id", "sequence"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    sequence: Mapped[int]  # 1, 2, 3 ... within the case → "E-001"

    original_filename: Mapped[str] = mapped_column(String(512))
    stored_path: Mapped[str] = mapped_column(String(1024))  # relative to the vault
    size_bytes: Mapped[int]
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    md5: Mapped[str] = mapped_column(String(32))

    detected_type: Mapped[str] = mapped_column(String(128))
    mime_type: Mapped[str] = mapped_column(String(128))
    category: Mapped[str] = mapped_column(String(16))  # image/video/audio/document/other

    source: Mapped[str] = mapped_column(Text, default="")  # where/how it was obtained
    tags: Mapped[str] = mapped_column(String(512), default="")  # comma-separated
    client_last_modified: Mapped[datetime | None]  # file mtime reported by the browser
    client_sha256: Mapped[str | None] = mapped_column(String(64))  # hash computed in-browser

    acquired_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    acquired_at: Mapped[datetime] = mapped_column(default=utcnow)

    integrity_status: Mapped[str] = mapped_column(String(16), default=INTEGRITY_INTACT)
    last_verified_at: Mapped[datetime | None]

    # Metadata extraction results (see services/metadata.py)
    metadata_json: Mapped[str | None] = mapped_column(Text)  # full tool output
    flags_json: Mapped[str] = mapped_column(Text, default="[]")  # anomaly flags
    metadata_extracted_at: Mapped[datetime | None]
    # Key facts lifted out of the metadata for maps, timelines and reports
    device: Mapped[str | None] = mapped_column(String(200))
    captured_at: Mapped[datetime | None]  # best embedded creation time
    captured_at_raw: Mapped[str | None] = mapped_column(String(64))  # exactly as embedded
    captured_tz_known: Mapped[bool] = mapped_column(default=False)
    gps_lat: Mapped[float | None]
    gps_lon: Mapped[float | None]
    gps_alt: Mapped[float | None]

    case: Mapped[Case] = relationship(back_populates="evidence")
    acquired_by: Mapped[User] = relationship()
    notes: Mapped[list["EvidenceNote"]] = relationship(
        back_populates="evidence", order_by="EvidenceNote.created_at"
    )

    @property
    def label(self) -> str:
        return f"E-{self.sequence:03d}"

    @property
    def tag_list(self) -> list[str]:
        return [t for t in self.tags.split(",") if t]

    @property
    def meta(self) -> dict:
        return json.loads(self.metadata_json) if self.metadata_json else {}

    @property
    def flags(self) -> list[dict]:
        return json.loads(self.flags_json or "[]")

    def flag_count(self, severity: str) -> int:
        return sum(1 for f in self.flags if f["severity"] == severity)

    @property
    def has_gps(self) -> bool:
        return self.gps_lat is not None and self.gps_lon is not None

    @property
    def transfer_verified(self) -> bool | None:
        """Did the hash computed in the browser match the server-side hash?"""
        if not self.client_sha256:
            return None
        return self.client_sha256 == self.sha256


class EvidenceNote(db.Model):
    """Investigator findings. Append-only: notes are never edited or deleted,
    which mirrors the contemporaneous-notes practice of forensic examiners."""

    __tablename__ = "evidence_notes"

    id: Mapped[int] = mapped_column(primary_key=True)
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence.id"), index=True)
    author_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    evidence: Mapped[Evidence] = relationship(back_populates="notes")
    author: Mapped[User] = relationship()


class CustodyEvent(db.Model):
    """One link in a hash-chained custody log (see services/custody.py)."""

    __tablename__ = "custody_events"
    # the sign-in throttle counts recent LOGIN_FAILED events per address
    __table_args__ = (Index("ix_custody_events_action_ip_time", "action", "ip_address", "timestamp"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int | None] = mapped_column(ForeignKey("cases.id"), index=True)
    evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence.id"), index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    actor: Mapped[str] = mapped_column(String(200))  # name frozen at the time of the event
    action: Mapped[str] = mapped_column(String(64))
    details: Mapped[str] = mapped_column(Text, default="{}")  # canonical JSON
    ip_address: Mapped[str | None] = mapped_column(String(64))
    timestamp: Mapped[datetime] = mapped_column(default=utcnow)
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64))

    evidence: Mapped[Evidence | None] = relationship()

    @property
    def details_dict(self) -> dict:
        return json.loads(self.details or "{}")


class Report(db.Model):
    """A generated findings report. Its SHA-256 is recorded here and in the
    custody log, so any later copy can be checked for alteration."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    sequence: Mapped[int]
    generated_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    generated_at: Mapped[datetime] = mapped_column(default=utcnow)
    stored_path: Mapped[str] = mapped_column(String(1024))  # relative to REPORTS_DIR
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size_bytes: Mapped[int]
    evidence_count: Mapped[int]
    integrity_failures: Mapped[int]
    chain_valid: Mapped[bool]
    chain_head: Mapped[str] = mapped_column(String(64))  # last custody hash covered by the report

    case: Mapped[Case] = relationship()
    generated_by: Mapped[User] = relationship()

    @property
    def label(self) -> str:
        return f"RPT-{self.case.case_number}-{self.sequence:02d}"
