"""Forensic export package: everything about a case in one signed ZIP.

Layout of the package:

    README.txt          what is inside and how to check it
    manifest.json       case, evidence (intake hashes, integrity now), reports
    custody.json        the case's custody chain, with every field needed to
                        recompute each event hash
    evidence/E-001_...  the originals, byte for byte
    reports/...         generated report PDFs and their signatures
    verify.py           the offline verifier
    signing-key.pem     this instance's public key (confirm its fingerprint
                        through another channel)
    SHA256SUMS          SHA-256 of every file above
    export.sig.json     signature over SHA256SUMS and the export's key facts

Every original is re-verified while it is copied in (one read per file), and
the export is logged as CASE_EXPORTED with the ZIP's own SHA-256.
"""
import json
import os
import tempfile
import unicodedata
import zipfile
from dataclasses import dataclass
from pathlib import Path

from flask import current_app

from . import __version__, keys
from .extensions import db
from .models import INTEGRITY_INTACT, Case, Report
from .processing import evidence_path, verify_integrity
from .services import custody, signing, vault
from .services.hashing import MultiHasher, hash_file, sha256_bytes
from .utils import as_utc, utcnow

STORE_LARGE = 2**31  # entries this size or larger need ZIP64 headers up front

README = """Rotanev forensic export: case {case_number}
Exported {exported_at} UTC by {exported_by}
Signing key fingerprint: {fingerprint}

Contents
  manifest.json     case details, every evidence item with its intake hashes
                    and its integrity status at export time, the reports
  custody.json      the full chain of custody for the case
  evidence/         the original files, exactly as stored
  reports/          generated reports (PDF) and their signatures (.sig.json)
  previous-keys/    (if present) public keys this instance used before, for
                    reports signed before a key rotation; revoked keys are
                    listed in manifest.json and not included
  SHA256SUMS        SHA-256 of every file in this package
  export.sig.json   Ed25519 signature over SHA256SUMS and the facts above

To check this package (needs Python 3 and the 'cryptography' package):

  python verify.py export.sig.json --key signing-key.pem --fingerprint {fp16}

It checks the signature, every file in SHA256SUMS, and re-walks the custody
chain in custody.json. Confirm the fingerprint with the sender through a
channel other than the one that delivered this package: a key that travels
with the files only proves they were not changed by accident.

On Linux and macOS, 'sha256sum -c SHA256SUMS' checks the file hashes alone.
"""


@dataclass
class Export:
    path: Path
    filename: str
    sha256: str
    size: int
    file_count: int
    integrity_failures: int
    chain_valid: bool


def member_name(name: str, max_len: int = 150) -> str:
    """A file name for inside the package. Keeps any script (unlike the vault's
    ASCII-ish safe_filename) but never a path separator, control character or
    character Windows refuses, so extraction cannot leave its folder."""
    name = unicodedata.normalize("NFC", name)
    name = "".join("_" if ch in '/\\:*?"<>|' or unicodedata.category(ch).startswith("C") else ch
                   for ch in name).strip(" .")
    return name[:max_len] or "evidence.bin"


def _iso(value) -> str | None:
    return as_utc(value).isoformat(timespec="seconds") if value else None


def _custody_document(case: Case, chain) -> dict:
    events = custody.chain_events(case.id)
    return {
        "case_number": case.case_number,
        "chain_valid": chain.valid,
        "broken_at": chain.broken_at,
        "reason": chain.reason,
        "genesis_hash": custody.GENESIS_HASH,
        "hash_rule": "entry_hash = SHA-256 of canonical JSON (sorted keys, no spaces, UTF-8) of the "
                     "fields case_id, evidence_id, user_id, actor, action, details, ip_address, "
                     "timestamp, prev_hash; details is stored as the exact string below",
        "events": [{
            "id": e.id, "case_id": e.case_id, "evidence_id": e.evidence_id, "user_id": e.user_id,
            "actor": e.actor, "action": e.action, "details": e.details, "ip_address": e.ip_address,
            "timestamp": custody._canonical_ts(e.timestamp), "prev_hash": e.prev_hash,
            "entry_hash": e.entry_hash,
        } for e in events],
    }


class _Writer:
    """A ZIP being written, recording the SHA-256 of every member."""

    def __init__(self, zf: zipfile.ZipFile):
        self.zf = zf
        self.sums: dict[str, str] = {}

    def add_bytes(self, name: str, data: bytes) -> None:
        self.zf.writestr(name, data, compress_type=zipfile.ZIP_DEFLATED)
        self.sums[name] = sha256_bytes(data)

    def add_json(self, name: str, document: dict) -> None:
        self.add_bytes(name, (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))

    def add_file(self, name: str, path: Path, chunk_size: int) -> MultiHasher:
        """Copy a file in (stored, not compressed: evidence is often already
        compressed and may be huge), hashing the bytes as they pass."""
        hasher = MultiHasher()
        size = path.stat().st_size
        info = zipfile.ZipInfo(name, date_time=utcnow().timetuple()[:6])
        info.compress_type = zipfile.ZIP_STORED
        with open(path, "rb") as src, self.zf.open(info, "w", force_zip64=size >= STORE_LARGE) as dst:
            while chunk := src.read(chunk_size):
                hasher.update(chunk)
                dst.write(chunk)
        self.sums[name] = hasher.digests().sha256
        return hasher


def build(case: Case, user=None) -> Export:
    """Write the package to a temporary file and log the export. Caller
    commits, and deletes the file when done with it."""
    cfg = current_app.config
    exported_at = utcnow()
    exported_by = f"{user.full_name} ({user.username})" if user is not None else "system"
    stamp = exported_at.strftime("%Y%m%dT%H%M%SZ")
    filename = vault.safe_filename(f"{case.case_number}_export_{stamp}.zip")

    fd, tmp_name = tempfile.mkstemp(dir=cfg["UPLOAD_TMP_DIR"], prefix="export-", suffix=".zip")
    os.close(fd)
    path = Path(tmp_name)
    try:
        with zipfile.ZipFile(path, "w") as zf:
            out = _Writer(zf)

            # 1. Originals, re-verified from the very bytes that go into the package
            items = []
            for item in case.evidence:
                source = evidence_path(item)
                entry = None
                if source.exists():
                    entry = f"evidence/{item.label}_{member_name(item.original_filename)}"
                    digests = out.add_file(entry, source, cfg["HASH_CHUNK_SIZE"]).digests()
                    status = verify_integrity(item, user, digests)
                else:
                    status = verify_integrity(item, user)
                items.append({
                    "label": item.label, "original_filename": item.original_filename,
                    "package_path": entry, "size_bytes": item.size_bytes,
                    "sha256": item.sha256, "md5": item.md5,
                    "integrity_at_export": status,
                    "detected_type": item.detected_type, "mime_type": item.mime_type,
                    "category": item.category, "source": item.source, "tags": item.tag_list,
                    "acquired_at": _iso(item.acquired_at), "acquired_by": item.acquired_by.full_name,
                    "client_sha256": item.client_sha256,
                    "flags": json.loads(item.flags_json or "[]"),
                    "notes": [{"author": n.author.full_name, "created_at": _iso(n.created_at),
                               "body": n.body} for n in item.notes],
                })
            db.session.flush()
            failures = sum(1 for i in items if i["integrity_at_export"] != INTEGRITY_INTACT)

            # 2. Custody chain as it stands after those checks
            chain = custody.verify_chain(case.id)
            custody_doc = _custody_document(case, chain)
            head = custody_doc["events"][-1]["entry_hash"] if custody_doc["events"] else custody.GENESIS_HASH
            out.add_json("custody.json", custody_doc)

            # 3. Reports and their signatures
            reports = []
            for report in db.session.scalars(db.select(Report).where(Report.case_id == case.id)
                                             .order_by(Report.sequence)):
                pdf = vault.resolve(cfg["REPORTS_DIR"], report.stored_path)
                if not pdf.exists():
                    reports.append({"report": report.label, "sha256": report.sha256, "package_path": None})
                    continue
                entry = f"reports/{report.label}.pdf"
                out.add_file(entry, pdf, cfg["HASH_CHUNK_SIZE"])
                sig = pdf.with_name(pdf.stem + ".sig.json")
                if sig.exists():
                    out.add_bytes(f"{entry}.sig.json", sig.read_bytes())
                reports.append({"report": report.label, "sha256": report.sha256, "package_path": entry,
                                "intact": out.sums[entry] == report.sha256, "signed": sig.exists(),
                                "generated_at": _iso(report.generated_at),
                                "generated_by": report.generated_by.full_name})

            # 4. Manifest, verifier, key, readme
            fingerprint = keys.fingerprint()
            previous = keys.retired_keys()
            out.add_json("manifest.json", {
                "format": "rotanev-export/1", "rotanev_version": __version__,
                "exported_at": _iso(exported_at), "exported_by": exported_by,
                "signing_key_fingerprint": fingerprint,
                "previous_signing_keys": [{"fingerprint": k["fingerprint"], "retired_at": k["retired_at"],
                                           "revoked": bool(k.get("compromised")),
                                           "revoked_at": k.get("revoked_at")} for k in previous],
                "case": {"case_number": case.case_number, "title": case.title,
                         "description": case.description, "status": case.status,
                         "created_at": _iso(case.created_at),
                         "investigators": [u.full_name for u in case.investigators]},
                "chain": {"valid": chain.valid, "event_count": chain.event_count, "head": head},
                "evidence": items, "reports": reports,
            })
            out.add_bytes("verify.py", Path(__file__).with_name("offline_verify.py").read_bytes())
            out.add_bytes("signing-key.pem", keys.public_pem().encode())
            for k in previous:  # reports in the package may be signed by an earlier key
                if not k.get("compromised"):
                    out.add_bytes(f"previous-keys/{k['fingerprint'][:16]}.pem", k["public_pem"].encode())
            out.add_bytes("README.txt", README.format(
                case_number=case.case_number, exported_at=_iso(exported_at), exported_by=exported_by,
                fingerprint=fingerprint, fp16=fingerprint[:16]).encode("utf-8"))

            # 5. Checksums, then the signature over them
            sums = "".join(f"{digest}  {name}\n" for name, digest in sorted(out.sums.items())).encode()
            zf.writestr("SHA256SUMS", sums, compress_type=zipfile.ZIP_DEFLATED)
            zf.writestr("export.sig.json", signing.dumps(keys.sign({
                "type": "case-export", "case_number": case.case_number,
                "exported_at": _iso(exported_at), "exported_by": exported_by,
                "evidence_count": len(items), "integrity_failures": failures,
                "chain_valid": chain.valid, "chain_head": head, "event_count": chain.event_count,
                "rotanev_version": __version__,
                "files": {"SHA256SUMS": sha256_bytes(sums)},
            })), compress_type=zipfile.ZIP_DEFLATED)
            file_count = len(out.sums) + 2

        digests = hash_file(path)
        custody.log_event("CASE_EXPORTED", user=user, case=case, details={
            "package": filename, "package_sha256": digests.sha256, "size_bytes": digests.size,
            "files": file_count, "evidence_count": len(items), "integrity_failures": failures,
            "chain_head": head, "signature_key": fingerprint,
        })
        return Export(path, filename, digests.sha256, digests.size, file_count, failures, chain.valid)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
