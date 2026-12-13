"""Tamper-evident chain-of-custody log.

Every action on a case is recorded as an event. Each event stores the SHA-256
of its own content *plus the hash of the previous event in the same chain*.
Changing, deleting or reordering any past event breaks every hash after it,
so tampering with the log (even directly in the database) is detectable by
re-walking the chain.

Each case has its own chain; system events (logins, user changes) form a
separate chain with case_id = NULL.
"""
import json
from dataclasses import dataclass

from flask import has_request_context, request
from sqlalchemy import select

from ..extensions import db
from ..models import CustodyEvent
from ..utils import as_utc, utcnow
from .hashing import sha256_bytes

GENESIS_HASH = "0" * 64


def _canonical_ts(ts) -> str:
    return as_utc(ts).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_event_hash(event: CustodyEvent) -> str:
    payload = {
        "case_id": event.case_id,
        "evidence_id": event.evidence_id,
        "user_id": event.user_id,
        "actor": event.actor,
        "action": event.action,
        "details": event.details,
        "ip_address": event.ip_address,
        "timestamp": _canonical_ts(event.timestamp),
        "prev_hash": event.prev_hash,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_bytes(encoded.encode("utf-8"))


def _chain_stmt(case_id: int | None):
    cond = CustodyEvent.case_id.is_(None) if case_id is None else CustodyEvent.case_id == case_id
    return select(CustodyEvent).where(cond).order_by(CustodyEvent.id)


def log_event(action: str, *, user=None, case=None, evidence=None, details: dict | None = None,
              actor: str | None = None) -> CustodyEvent:
    """Append an event to the case's chain. Caller commits the session, so the
    event is stored atomically with the change it describes."""
    case_id = case.id if case is not None else (evidence.case_id if evidence is not None else None)
    last = db.session.scalar(_chain_stmt(case_id).order_by(None).order_by(CustodyEvent.id.desc()).limit(1))

    event = CustodyEvent(
        case_id=case_id,
        evidence_id=evidence.id if evidence is not None else None,
        user_id=user.id if user is not None else None,
        actor=actor or (f"{user.full_name} ({user.username})" if user is not None else "system"),
        action=action,
        details=json.dumps(details or {}, sort_keys=True, ensure_ascii=False),
        ip_address=request.remote_addr if has_request_context() else None,
        timestamp=utcnow(),
        prev_hash=last.entry_hash if last else GENESIS_HASH,
    )
    event.entry_hash = compute_event_hash(event)
    db.session.add(event)
    db.session.flush()
    return event


@dataclass
class ChainReport:
    valid: bool
    event_count: int
    broken_at: int | None = None  # id of the first event that fails
    reason: str | None = None


def verify_chain(case_id: int | None) -> ChainReport:
    events = db.session.scalars(_chain_stmt(case_id)).all()
    expected_prev = GENESIS_HASH
    for event in events:
        if event.prev_hash != expected_prev:
            return ChainReport(False, len(events), event.id, "link to previous event is broken (an event was removed, inserted or reordered)")
        if compute_event_hash(event) != event.entry_hash:
            return ChainReport(False, len(events), event.id, "event content does not match its recorded hash (the event was modified)")
        expected_prev = event.entry_hash
    return ChainReport(True, len(events))


def chain_events(case_id: int | None):
    return db.session.scalars(_chain_stmt(case_id)).all()
