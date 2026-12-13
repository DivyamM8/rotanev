"""The evidence vault: write-once storage for original evidence files.

Rules the vault enforces:
* The original bytes are written exactly once and hashed *while* they stream
  in, so the recorded hash describes precisely what was received.
* Stored files are made read-only (0444). Rotanev never opens a vault file
  for writing again; analysis always reads.
* A received upload whose length differs from what the client announced is
  rejected (truncated transfer), so partial evidence never enters a case.
"""
import os
import re
import shutil
import tempfile
import unicodedata
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from .hashing import Digests, MultiHasher

READ_ONLY = 0o444


class IntakeError(Exception):
    pass


@dataclass(frozen=True)
class StoredFile:
    relative_path: str
    absolute_path: Path
    digests: Digests


def safe_filename(name: str, max_len: int = 150) -> str:
    """A filesystem-safe version of the client's filename, for storage only.
    The untouched original name is kept in the database."""
    name = unicodedata.normalize("NFKC", os.path.basename(name.replace("\\", "/")))
    name = re.sub(r"[^\w.\- ]", "_", name).strip(" .")
    if not name:
        name = "evidence.bin"
    stem, dot, ext = name.rpartition(".")
    if dot and len(ext) <= 10:
        return f"{stem[: max_len - len(ext) - 1]}.{ext}"
    return name[:max_len]


def store_stream(stream: BinaryIO, *, vault_dir: Path, tmp_dir: Path, case_id: int,
                 filename: str, expected_size: int | None, max_bytes: int,
                 chunk_size: int = 1024 * 1024) -> StoredFile:
    hasher = MultiHasher()
    fd, tmp_name = tempfile.mkstemp(dir=tmp_dir, prefix="upload-")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := stream.read(chunk_size):
                hasher.update(chunk)
                if hasher.size > max_bytes:
                    raise IntakeError(f"File exceeds the maximum evidence size ({max_bytes} bytes).")
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())

        digests = hasher.digests()
        if expected_size is not None and digests.size != expected_size:
            raise IntakeError(
                f"Transfer incomplete: received {digests.size} of {expected_size} bytes. Evidence was not stored."
            )
        if digests.size == 0:
            raise IntakeError("File is empty (0 bytes). Evidence was not stored.")

        relative = Path(str(case_id)) / uuid.uuid4().hex / safe_filename(filename)
        target = vault_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(tmp_path, target)
        target.chmod(READ_ONLY)
        return StoredFile(relative.as_posix(), target, digests)
    finally:
        tmp_path.unlink(missing_ok=True)


def resolve(vault_dir: Path, relative_path: str) -> Path:
    """Absolute path of a stored file, refusing anything outside the vault."""
    path = (vault_dir / relative_path).resolve()
    if not path.is_relative_to(vault_dir.resolve()):
        raise IntakeError("Path escapes the vault")
    return path
