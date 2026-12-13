"""Application configuration.

All runtime data (database, evidence vault, generated reports) lives under a
single data directory so the whole case store can be backed up or moved as one
unit. Override it with the ROTANEV_DATA_DIR environment variable.
"""
import os
import secrets
from pathlib import Path


def _load_secret_key(data_dir: Path) -> str:
    """Use ROTANEV_SECRET_KEY if set, otherwise a key persisted in the data dir.

    Persisting the generated key keeps users logged in across restarts without
    ever committing a secret to the repository.
    """
    env_key = os.environ.get("ROTANEV_SECRET_KEY")
    if env_key:
        return env_key
    key_file = data_dir / ".secret_key"
    if key_file.exists():
        return key_file.read_text().strip()
    key = secrets.token_hex(32)
    key_file.write_text(key)
    key_file.chmod(0o600)
    return key


class Config:
    def __init__(self, data_dir: str | os.PathLike | None = None):
        base = Path(data_dir or os.environ.get("ROTANEV_DATA_DIR", "instance")).resolve()
        base.mkdir(parents=True, exist_ok=True)

        self.DATA_DIR = base
        self.VAULT_DIR = base / "vault"
        self.REPORTS_DIR = base / "reports"
        self.UPLOAD_TMP_DIR = base / "tmp"
        for d in (self.VAULT_DIR, self.REPORTS_DIR, self.UPLOAD_TMP_DIR):
            d.mkdir(parents=True, exist_ok=True)

        self.SECRET_KEY = _load_secret_key(base)
        self.SQLALCHEMY_DATABASE_URI = os.environ.get(
            "ROTANEV_DATABASE_URL", f"sqlite:///{base / 'rotanev.db'}"
        )
        self.SQLALCHEMY_TRACK_MODIFICATIONS = False

        # Evidence uploads are streamed straight to disk, so this is a sanity
        # cap rather than a memory limit. Default: 50 GiB.
        self.MAX_EVIDENCE_BYTES = int(os.environ.get("ROTANEV_MAX_EVIDENCE_BYTES", 50 * 1024**3))
        self.HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB

        self.SESSION_COOKIE_HTTPONLY = True
        self.SESSION_COOKIE_SAMESITE = "Lax"
        self.WTF_CSRF_TIME_LIMIT = None  # long uploads must not expire the token

        # External tools; override when they are not on PATH.
        self.EXIFTOOL_PATH = os.environ.get("ROTANEV_EXIFTOOL", "exiftool")
        self.FFPROBE_PATH = os.environ.get("ROTANEV_FFPROBE", "ffprobe")
