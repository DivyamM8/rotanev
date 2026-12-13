"""Cryptographic hashing of evidence.

SHA-256 is the primary integrity hash. MD5 is computed alongside it only for
compatibility: many agencies, tools and older case files still quote MD5, but
it is not collision resistant and must never be the sole proof of integrity.
"""
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

DEFAULT_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class Digests:
    sha256: str
    md5: str
    size: int


class MultiHasher:
    """Feed bytes once, get every digest. Lets us hash while streaming an
    upload to disk instead of reading the file a second time."""

    def __init__(self):
        self._sha256 = hashlib.sha256()
        self._md5 = hashlib.md5(usedforsecurity=False)
        self.size = 0

    def update(self, chunk: bytes) -> None:
        self._sha256.update(chunk)
        self._md5.update(chunk)
        self.size += len(chunk)

    def digests(self) -> Digests:
        return Digests(self._sha256.hexdigest(), self._md5.hexdigest(), self.size)


def hash_fileobj(fh: BinaryIO, chunk_size: int = DEFAULT_CHUNK) -> Digests:
    hasher = MultiHasher()
    while chunk := fh.read(chunk_size):
        hasher.update(chunk)
    return hasher.digests()


def hash_file(path: str | Path, chunk_size: int = DEFAULT_CHUNK) -> Digests:
    with open(path, "rb") as fh:
        return hash_fileobj(fh, chunk_size)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
