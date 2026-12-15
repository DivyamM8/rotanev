<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/logo-dark.svg">
    <img src="docs/logo/logo-light.svg" alt="Rotanev" height="100">
  </picture>
</h1>

A self-hosted web app for handling digital evidence without breaking its
integrity. Files go into a write-once vault, get hashed on the way in, and every
action on a case is written to a tamper-evident chain-of-custody log. On top of
that it pulls out metadata, flags things that look edited, plots GPS positions on
a map, builds a timeline and produces a PDF findings report.

> The name comes from the star Rotanev (Beta Delphini). Read it backwards.

![Case page: evidence with hashes, integrity status and anomaly flags](docs/screenshots/case.png)

<details>
<summary>More screenshots</summary>

**Evidence item:** hashes, transfer check, anomaly flags, key facts and notes.

![Evidence detail page](docs/screenshots/evidence.png)

**Map:** geotagged evidence on OpenStreetMap.

![Case map](docs/screenshots/map.jpg)

**Timeline:** capture, modify and acquisition times on one line; device-local
times without a timezone are labelled.

![Case timeline](docs/screenshots/timeline.png)

**Custody log:** every entry hashed and chained to the one before it, with a
signed checkpoint to keep elsewhere.

![Custody log](docs/screenshots/custody.png)

**Reports:** signed PDF reports and the forensic export package.

![Reports tab](docs/screenshots/reports.png)

**Verify a report:** the hash and the signature, here made with a key that has
since been rotated.

![Verify a report](docs/screenshots/verify.png)

**Signing key:** the public key to share, and the keys it replaced.

![Signing key page](docs/screenshots/signing-key.png)

</details>

The case shown is demo data.

## Features

**Cases and users**
- Two roles: administrators see every case and manage accounts; investigators
  only see cases they are assigned to.
- Closed cases are frozen: no new evidence, notes or edits, but integrity checks
  still work.

**Evidence intake and the vault**
- Uploads are streamed straight to disk (multi-GB files are fine) and hashed
  while they arrive, so the recorded hash is exactly what was received.
- SHA-256 is the integrity hash. MD5 is kept next to it only because older
  tools and paperwork still quote it.
- Stored originals are made read-only (`0444`) and are never opened for writing
  again. Truncated uploads are rejected.

**Chain of custody**
- Every event stores its own hash plus the hash of the previous event, per case.
  Editing, deleting or reordering a past entry (even directly in the database)
  breaks the chain, and Rotanev shows where.
- Logins and user changes go into a separate system chain.
- Signed checkpoints of a chain can be downloaded and kept elsewhere: they
  catch even a rewrite that recomputes every hash.

**Analysis**
- Real file type detected from the content ("magic bytes"), so a video renamed
  to `invoice.pdf` is caught.
- Metadata from ExifTool (EXIF, XMP, PDF, Office) and ffprobe (audio/video).
  The raw tool output is stored unchanged next to the extracted key facts.
- Anomaly flags with a severity (high / warning / info), for example editing
  software in the metadata, mismatched timestamps or an extension that does not
  match the content. Each flag says why it may matter: they are leads, not verdicts.

**Map and timeline**
- GPS positions from evidence plotted on a map (Leaflet + OpenStreetMap).
- One timeline per case combining embedded capture/modify times, file
  timestamps, acquisition time and custody events. Times without a timezone are
  clearly marked instead of being guessed.

**Reports**
- PDF report with case details, every item's hashes, integrity re-checked at
  generation time, key metadata, flags, notes, the full custody log and a
  signature block. Non-Latin file names (e.g. Devanagari) render properly.
- The report's SHA-256 is recorded in the custody log, and a "Verify a report"
  page tells you if a PDF someone hands back is the one Rotanev produced.
- A forensic export package per case: one ZIP with the originals, a manifest
  of all hashes, the custody log, the reports and their signatures, a signed
  `SHA256SUMS` and the offline verifier. Originals are re-verified as they are
  packed, and the export is logged with the package's SHA-256.
- Every report is signed with the instance's Ed25519 key. Recipients can check
  it without Rotanev: `python rotanev/offline_verify.py REPORT.pdf.sig.json --key rotanev-signing-key.pem`.
  The key can be rotated (older signatures keep verifying) or revoked if it
  leaks.

**Security**
- Account lockout and per-address throttling of sign-ins, no username
  enumeration, sessions bound to the client with idle and absolute timeouts,
  sign-out everywhere on a password change.
- Strict Content-Security-Policy (per-request script nonces, no inline
  styles) and the usual hardening headers; CSRF tokens on every form.
- Hardened container (non-root, read-only root filesystem, no capabilities).
  CI runs dependency auditing, Bandit, and an authenticated OWASP ZAP baseline
  scan of the built container. Details and limitations in
  [docs/security.md](docs/security.md).

## Running with Docker

```bash
docker compose up -d --build
docker compose exec rotanev flask create-admin
```

Then open <http://127.0.0.1:8000> and log in. The compose file binds to
`127.0.0.1` only, and all data (database, vault, reports, secret key) lives in
the `rotanev-data` volume. Podman works too (`podman compose ...`), but needs
a compose provider such as `podman-compose` installed.

See [docs/deployment.md](docs/deployment.md) for backups, scheduled integrity
checks and exposing it to a network.

## Running locally

Needs Python 3.12 or newer (developed and tested on 3.14), plus `exiftool` and `ffprobe` on the PATH for metadata
extraction (the app still runs without them; extraction just records the failure).

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt

export FLASK_APP=rotanev
flask create-admin
flask run
```

Data goes to `./instance` unless `ROTANEV_DATA_DIR` is set.

On Debian/Ubuntu the tools are `libimage-exiftool-perl` and `ffmpeg`; on Fedora
`perl-Image-ExifTool` and `ffmpeg`.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `ROTANEV_DATA_DIR` | `instance` | Where the database, vault and reports live |
| `ROTANEV_SECRET_KEY` | generated, saved in the data dir | Flask session key |
| `ROTANEV_SIGNING_KEY_FILE` | `signing_key.pem` in the data dir | Ed25519 key for signatures (created if missing) |
| `ROTANEV_DATABASE_URL` | SQLite in the data dir | SQLAlchemy URL |
| `ROTANEV_MAX_EVIDENCE_BYTES` | 50 GiB | Upper limit for a single upload |
| `ROTANEV_EXIFTOOL` | `exiftool` | Path to ExifTool |
| `ROTANEV_FFPROBE` | `ffprobe` | Path to ffprobe |
| `ROTANEV_HTTPS` | off | Set to `1` behind TLS: secure cookies and HSTS |
| `ROTANEV_TRUSTED_PROXIES` | `0` | Reverse proxies whose `X-Forwarded-*` headers are trusted |
| `ROTANEV_SESSION_IDLE_MINUTES` | `30` | Sign out after this much inactivity |
| `ROTANEV_SESSION_MAX_HOURS` | `12` | Sign out after this long regardless |
| `ROTANEV_LOGIN_MAX_FAILURES` | `5` | Failed sign-ins before an account is locked |
| `ROTANEV_LOGIN_LOCKOUT_MINUTES` | `15` | How long a locked account stays locked |
| `ROTANEV_LOGIN_THROTTLE_LIMIT` | `20` | Failed sign-ins allowed per client address per window |
| `ROTANEV_LOGIN_THROTTLE_WINDOW` | `600` | That window, in seconds |
| `ROTANEV_MAX_REQUEST_BYTES` | 64 MiB | Size cap for requests other than evidence uploads |

See [docs/security.md](docs/security.md) for the threat model and what these
settings protect against.

## CLI

- `flask create-admin`: create an administrator (first run).
- `flask verify-all`: re-hash every stored file. Exits with status 1 if
  anything fails, so it can be run from cron.
- `flask checkpoint DIR`: write a signed checkpoint of every custody chain to
  `DIR` (keep them off the server).
- `flask verify-checkpoint FILE`: check a checkpoint against the live log.
  Exits with status 1 if the log no longer matches.
- `flask rotate-signing-key [--compromised] [--reason TEXT]`: replace the signing
  key. Older signatures keep verifying unless the key is marked compromised.
- `flask revoke-signing-key FINGERPRINT --reason TEXT`: stop trusting a retired key.
- `flask export-case CASE_NUMBER DIR`: write a case's signed export package to
  `DIR`. Exits with status 1 if it records integrity failures or a broken chain.

## Database migrations

The schema is versioned with Alembic (Flask-Migrate); the scripts live in
`rotanev/migrations`. The app upgrades the database to the latest revision when
it starts, and databases created before migrations existed are adopted as they
are. After changing a model:

```bash
flask db migrate -m "describe the change"   # then review the generated script
```

A test compares the models with the migrations, so a forgotten migration fails CI.

## Tests

```bash
pytest
```

## Project layout

```
rotanev/
  services/     forensic logic, kept out of the blueprints
                (hashing, vault, filetype, metadata, anomalies, timeline, report are
                plain Python; custody also uses the database session and request)
  *.py          blueprints: auth, admin, cases, evidence, reports
  templates/    Jinja templates
  static/       CSS/JS, vendored Bootstrap and Leaflet
tests/
```

## License

MIT, see [LICENSE](LICENSE).
