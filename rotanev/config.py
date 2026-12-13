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


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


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
        # Ed25519 key that signs reports, checkpoints and exports (created on
        # first start, mode 600). Back it up: if it is lost a new key is made,
        # and older signatures can only be checked with the old public key.
        self.SIGNING_KEY_FILE = Path(os.environ.get("ROTANEV_SIGNING_KEY_FILE", base / "signing_key.pem"))
        self.SQLALCHEMY_DATABASE_URI = os.environ.get(
            "ROTANEV_DATABASE_URL", f"sqlite:///{base / 'rotanev.db'}"
        )
        self.SQLALCHEMY_TRACK_MODIFICATIONS = False

        # Evidence uploads are streamed straight to disk, so this is a sanity
        # cap rather than a memory limit. Default: 50 GiB.
        self.MAX_EVIDENCE_BYTES = int(os.environ.get("ROTANEV_MAX_EVIDENCE_BYTES", 50 * 1024**3))
        self.HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB

        # Requests other than the streamed evidence upload (forms, the
        # report-verification upload) are capped. Default: 64 MiB.
        self.MAX_REQUEST_BYTES = int(os.environ.get("ROTANEV_MAX_REQUEST_BYTES", 64 * 1024**2))

        # Set ROTANEV_HTTPS=1 when served over TLS: secure cookies and HSTS.
        self.HTTPS = _flag("ROTANEV_HTTPS")
        # Number of reverse proxies in front of the app whose X-Forwarded-For
        # and X-Forwarded-Proto headers are trusted. 0 = none (direct access).
        self.TRUSTED_PROXIES = int(os.environ.get("ROTANEV_TRUSTED_PROXIES", 0))

        self.SESSION_COOKIE_NAME = "rotanev_session"
        self.SESSION_COOKIE_HTTPONLY = True
        self.SESSION_COOKIE_SAMESITE = "Lax"
        self.SESSION_COOKIE_SECURE = self.HTTPS
        self.SESSION_IDLE_MINUTES = int(os.environ.get("ROTANEV_SESSION_IDLE_MINUTES", 30))
        self.SESSION_MAX_HOURS = int(os.environ.get("ROTANEV_SESSION_MAX_HOURS", 12))
        self.PERMANENT_SESSION_LIFETIME = self.SESSION_MAX_HOURS * 3600
        self.WTF_CSRF_TIME_LIMIT = None  # long uploads must not expire the token

        # Brute-force protection: an account is locked after this many
        # consecutive failed sign-ins, and one client address may fail this
        # many times per window before it is refused for a while.
        self.LOGIN_MAX_FAILURES = int(os.environ.get("ROTANEV_LOGIN_MAX_FAILURES", 5))
        self.LOGIN_LOCKOUT_MINUTES = int(os.environ.get("ROTANEV_LOGIN_LOCKOUT_MINUTES", 15))
        self.LOGIN_THROTTLE_LIMIT = int(os.environ.get("ROTANEV_LOGIN_THROTTLE_LIMIT", 20))
        self.LOGIN_THROTTLE_WINDOW = int(os.environ.get("ROTANEV_LOGIN_THROTTLE_WINDOW", 600))

        # External tools; override when they are not on PATH.
        self.EXIFTOOL_PATH = os.environ.get("ROTANEV_EXIFTOOL", "exiftool")
        self.FFPROBE_PATH = os.environ.get("ROTANEV_FFPROBE", "ffprobe")
