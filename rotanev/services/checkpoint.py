"""Signed custody checkpoints.

The hash chain detects an edit to one event, but someone with write access to
the database could rewrite an event *and recompute every hash after it*: the
chain would then verify again. A checkpoint defends against that. It records
the chain's head (last event id and its hash) and the event count, signed with
the instance key, and is kept outside Rotanev (by the investigator, in the
case file, with a prosecutor). Later, the live chain must still contain that
exact event with that exact hash: a consistent rewrite of anything before it
changes the head hash and is caught.
"""
from dataclasses import dataclass

from .. import __version__
from ..models import Case
from ..utils import utcnow
from . import custody
from .vault import safe_filename

TYPE = "custody-checkpoint"


def build(case: Case | None, issued_by: str) -> dict:
    """The payload to sign for the current state of a case chain (or the system chain if case is None)."""
    case_id = case.id if case is not None else None
    events = custody.chain_events(case_id)
    chain = custody.verify_chain(case_id)
    head = events[-1] if events else None
    return {
        "type": TYPE,
        "scope": "case" if case is not None else "system",
        "case_id": case_id,
        "case_number": case.case_number if case is not None else None,
        "event_count": len(events),
        "head_event_id": head.id if head else None,
        "head_hash": head.entry_hash if head else custody.GENESIS_HASH,
        "chain_valid": chain.valid,
        "issued_at": utcnow().isoformat(timespec="seconds"),
        "issued_by": issued_by,
        "rotanev_version": __version__,
    }


def issue(case: Case | None, *, user=None) -> dict:
    """Sign a checkpoint of the chain as it stands, and log that it was taken.

    The CHECKPOINT_EXPORTED event is appended *after* the head it records, so
    it is the first event the checkpoint does not cover. Caller commits.
    """
    from .. import keys

    issued_by = f"{user.full_name} ({user.username})" if user is not None else "system"
    document = keys.sign(build(case, issued_by))
    signed = document["signed"]
    custody.log_event("CHECKPOINT_EXPORTED", user=user, case=case, details={
        "head_event_id": signed["head_event_id"], "head_hash": signed["head_hash"],
        "event_count": signed["event_count"], "signature_key": document["key_fingerprint"],
    })
    return document


def filename(document: dict) -> str:
    signed = document["signed"]
    scope = signed["case_number"] or "system"
    stamp = signed["issued_at"].replace(":", "").replace("-", "")[:15]
    return safe_filename(f"checkpoint-{scope}-{stamp}.sig.json")


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


def compare(signed: dict) -> list[Check]:
    """Compare a checkpoint's facts with the live chain. The signature itself
    is checked separately (keys.verify)."""
    if signed.get("type") != TYPE:
        return [Check("type", False, "not a custody checkpoint")]
    case_id = signed.get("case_id")
    events = custody.chain_events(case_id)
    checks = []

    head_id, head_hash = signed.get("head_event_id"), signed.get("head_hash")
    if head_id is None:
        checks.append(Check("head", True, "checkpoint was taken of an empty chain"))
        covered = []
    else:
        head = next((e for e in events if e.id == head_id), None)
        if head is None:
            checks.append(Check("head", False, f"event #{head_id} no longer exists in this chain"))
        elif head.entry_hash != head_hash:
            checks.append(Check("head", False, f"event #{head_id} now has a different hash: "
                                               "the log before it was rewritten"))
        else:
            checks.append(Check("head", True, f"event #{head_id} still has the checkpointed hash"))
        covered = [e for e in events if e.id <= head_id]

    count = signed.get("event_count")
    checks.append(Check("count", len(covered) == count,
                        f"{len(covered)} events up to the head (checkpoint recorded {count})"))

    chain = custody.verify_chain(case_id)
    checks.append(Check("chain", chain.valid, "live chain verifies" if chain.valid
                        else f"live chain is broken at event #{chain.broken_at}: {chain.reason}"))
    checks.append(Check("since", True, f"{len(events) - len(covered)} events recorded after the checkpoint"))
    return checks
