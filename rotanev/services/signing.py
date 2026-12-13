"""Digital signatures for reports, custody checkpoints and export packages.

Hashes prove that a file has not changed since its hash was recorded, but
whoever controls the database could record a new hash. A signature made with
this instance's private key ties a document to Rotanev itself: anyone holding
the public key can check it offline, without access to the database.

A signature is a small JSON document:

    {
      "format": "rotanev-signature/1",
      "algorithm": "Ed25519",
      "key_fingerprint": "<SHA-256 of the raw public key>",
      "signed": { ...facts, "files": {"name": "<sha256>"} },
      "signature": "<base64 Ed25519 signature of canonical(signed)>"
    }

canonical() is JSON with sorted keys, no whitespace, UTF-8. The standalone
offline_verify.py implements the same rules.
"""
import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

FORMAT = "rotanev-signature/1"
ALGORITHM = "Ed25519"


def canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def load_or_create_key(path: Path) -> Ed25519PrivateKey:
    """The instance signing key, created on first use (file mode 600)."""
    path = Path(path)
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 private key")
        return key
    return write_new_key(path)


def write_new_key(path: Path) -> Ed25519PrivateKey:
    """Generate a key and put it at path, atomically replacing any key there."""
    path = Path(path)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    tmp = path.with_name(f".{path.name}.{os.getpid()}.new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
    return key


def load_public_pem(pem: str | bytes) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem.encode() if isinstance(pem, str) else pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("not an Ed25519 public key")
    return key


def public_pem(public_key: Ed25519PublicKey) -> str:
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def fingerprint(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def sign(private_key: Ed25519PrivateKey, payload: dict) -> dict:
    return {
        "format": FORMAT,
        "algorithm": ALGORITHM,
        "key_fingerprint": fingerprint(private_key.public_key()),
        "signed": payload,
        "signature": base64.b64encode(private_key.sign(canonical(payload))).decode(),
    }


def verify(document: dict, public_key: Ed25519PublicKey) -> tuple[bool, str]:
    """(valid, reason). Checks format, key and signature; not the files."""
    try:
        if document.get("format") != FORMAT or document.get("algorithm") != ALGORITHM:
            return False, "not a Rotanev signature document"
        if document.get("key_fingerprint") != fingerprint(public_key):
            return False, "signed with a different key"
        public_key.verify(base64.b64decode(document["signature"], validate=True), canonical(document["signed"]))
    except InvalidSignature:
        return False, "signature does not match the signed content (it was altered)"
    except (KeyError, TypeError, ValueError) as exc:
        return False, f"malformed signature document ({exc.__class__.__name__})"
    return True, "valid signature"


def dumps(document: dict) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
