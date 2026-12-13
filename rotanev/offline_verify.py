#!/usr/bin/env python3
"""Verify a Rotanev signature without Rotanev.

Checks a signature document (*.sig.json) against a public key and, if the
signed content lists files, that those files are unchanged. If one of them is
a SHA256SUMS manifest (as in a case export package), every file it lists is
checked too, and the custody chain in custody.json is re-walked event by
event.

Usage:
    python verify.py SIGNATURE.json --key signing-key.pem [--dir DIR] [--fingerprint HEX]

Exit status: 0 everything verified, 1 a check failed, 2 bad usage or input.
Needs only Python 3.10+ and the "cryptography" package. This file must stay
self-contained: it is copied into export packages as verify.py.
"""
import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

FORMAT = "rotanev-signature/1"


def canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def check_signature(document: dict, key_pem: bytes) -> tuple[bool, str, str]:
    """(valid, reason, fingerprint of the given key)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key = serialization.load_pem_public_key(key_pem)
    if not isinstance(key, Ed25519PublicKey):
        return False, "the key is not an Ed25519 public key", ""
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    fp = hashlib.sha256(raw).hexdigest()
    try:
        if document.get("format") != FORMAT:
            return False, "not a Rotanev signature document", fp
        if document.get("key_fingerprint") != fp:
            return False, "signed with a different key", fp
        key.verify(base64.b64decode(document["signature"], validate=True), canonical(document["signed"]))
    except InvalidSignature:
        return False, "signature does not match the signed content (it was altered)", fp
    except (KeyError, TypeError, ValueError) as exc:
        return False, f"malformed signature document ({exc.__class__.__name__})", fp
    return True, "valid signature", fp


def check_sums(sums_file: Path, base: Path) -> list[str]:
    """Problems found while checking a SHA256SUMS manifest (empty = all good)."""
    problems = []
    for line in sums_file.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        target = (base / name).resolve()
        if not target.is_relative_to(base.resolve()):
            problems.append(f"{name}: path leaves the package")
        elif not target.is_file():
            problems.append(f"{name}: missing")
        elif sha256_file(target) != digest:
            problems.append(f"{name}: CONTENT CHANGED")
    return problems


EVENT_FIELDS = ("case_id", "evidence_id", "user_id", "actor", "action", "details", "ip_address",
                "timestamp", "prev_hash")


def check_custody(custody_file: Path, expected_head: str | None) -> tuple[list[str], int]:
    """Recompute every event hash in an exported custody.json.
    Returns (problems, event count)."""
    document = json.loads(custody_file.read_text(encoding="utf-8"))
    events = document.get("events", [])
    expected_prev = document.get("genesis_hash", "0" * 64)
    for event in events:
        if event.get("prev_hash") != expected_prev:
            return [f"custody event #{event.get('id')}: link to the previous event is broken"], len(events)
        payload = {field: event.get(field) for field in EVENT_FIELDS}
        if hashlib.sha256(canonical(payload)).hexdigest() != event.get("entry_hash"):
            return [f"custody event #{event.get('id')}: content does not match its hash"], len(events)
        expected_prev = event["entry_hash"]
    if expected_head is not None and expected_prev != expected_head:
        return ["custody log does not end at the signed chain head"], len(events)
    return [], len(events)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Rotanev signature offline.")
    parser.add_argument("signature", type=Path, help="the .sig.json file")
    parser.add_argument("--key", type=Path, required=True, help="the instance's public key (PEM)")
    parser.add_argument("--dir", type=Path, help="folder holding the signed files (default: next to the signature)")
    parser.add_argument("--fingerprint", help="require this key fingerprint, or its first 16+ hex digits")
    args = parser.parse_args(argv)

    try:
        document = json.loads(args.signature.read_text(encoding="utf-8"))
        key_pem = args.key.read_bytes()
    except (OSError, ValueError) as exc:
        print(f"ERROR  cannot read input: {exc}")
        return 2
    base = args.dir or args.signature.parent

    ok, reason, fp = check_signature(document, key_pem)
    print(f"Key fingerprint  {fp}")
    expected = (args.fingerprint or "").replace(" ", "").replace("…", "").lower()
    if args.fingerprint and (len(expected) < 16 or not fp.startswith(expected)):
        print("FAIL   the key does not have the expected fingerprint (give at least 16 hex digits)")
        return 1
    print(f"{'OK  ' if ok else 'FAIL'}   signature: {reason}")
    if not ok:
        return 1

    signed = document["signed"]
    for field in ("type", "report", "case_number", "generated_at", "exported_at", "issued_at",
                  "event_count", "head_event_id", "head_hash", "chain_valid"):
        if field in signed:
            print(f"       {field}: {signed[field]}")

    failed = False
    for name, digest in signed.get("files", {}).items():
        path = (base / name).resolve()
        if not path.is_relative_to(base.resolve()):
            print(f"FAIL   {name}: path leaves the folder")
            failed = True
        elif not path.is_file():
            print(f"FAIL   {name}: missing")
            failed = True
        elif sha256_file(path) != digest:
            print(f"FAIL   {name}: CONTENT CHANGED since it was signed")
            failed = True
        else:
            print(f"OK     {name}: matches the signed SHA-256")
            if name == "SHA256SUMS":
                problems = check_sums(path, base)
                for p in problems:
                    print(f"FAIL   {p}")
                failed |= bool(problems)
                if not problems:
                    count = sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
                    print(f"OK     all {count} files listed in SHA256SUMS match")
    custody_file = base / "custody.json"
    if signed.get("type") == "case-export" and custody_file.is_file():
        problems, count = check_custody(custody_file, signed.get("chain_head"))
        for p in problems:
            print(f"FAIL   {p}")
        if not problems:
            print(f"OK     custody chain: all {count} events re-hashed, ends at the signed head")
        failed |= bool(problems)
    print("VERIFIED" if not failed else "NOT VERIFIED")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
