# Security

Rotanev holds evidence that may end up in court, so it has two jobs: keep
people out who should not be in, and make any change to evidence or to the
record of who handled it detectable. This page describes what it protects
against, how, and where the limits are.

## Threat model

Rotanev is built for one team on one machine, reachable from `127.0.0.1` or
through a TLS reverse proxy on a trusted network.

| Threat | Examples |
| --- | --- |
| Outsider on the network | password guessing, stolen session cookie, cross-site attacks against a signed-in investigator |
| Curious or dishonest insider | an investigator opening cases they are not assigned to, quietly editing a record |
| Hostile evidence | a file built to run script when viewed, or to confuse the analysis tools |
| Tampering at rest | someone with file system or database access changing a stored file or a custody entry |

Out of scope: an attacker who already controls the host as root, and
availability attacks beyond basic rate limiting.

## Controls

### Evidence integrity

- Files are hashed (SHA-256, plus MD5 for legacy paperwork) **while** they
  stream in, so the recorded hash is of exactly the bytes received.
- Stored originals are made read-only (`0444`) and never opened for writing
  again. The container runs as uid 1000 because root would ignore that mode.
- Truncated uploads are rejected; files up to 1 GiB are also hashed in the
  browser and compared with the server's hash.
- Integrity can be re-checked per item, per case, or for everything with
  `flask verify-all` (exit status 1 on any failure, for cron and alerting).

### Tamper-evident custody log

- Every action is a custody event whose hash covers its own content and the
  previous event's hash. Editing, deleting or reordering an entry breaks the
  chain at that point, and the custody page shows where.
- Each case has its own chain; sign-ins and user administration form a
  separate system chain, shown to admins on the Audit log page.
- Generated reports record the chain head they cover and their own SHA-256,
  and the "Verify a report" page checks a PDF someone hands back.

### Signatures

- Each instance has an Ed25519 signing key, created on first start in the data
  directory (`signing_key.pem`, mode 600). Its public key and fingerprint are
  on the Signing key page and in the footer.
- Every report gets a detached signature (`.sig.json`) over its SHA-256 and
  the facts it states (chain head, integrity failures, who and when). A
  recipient checks it offline with `rotanev/offline_verify.py` and the public
  key, without access to Rotanev or its database.
- **Signed custody checkpoints** close the gap a hash chain leaves open: a
  checkpoint records the chain head (last event id and hash) and event count,
  signed. Download one from a case's custody page or the audit log, or write
  all of them with `flask checkpoint DIR` from cron, and keep them off the
  server. `flask verify-checkpoint FILE` then fails if anything up to that
  head was rewritten, even with every hash recomputed, or removed.
- **Export packages** hand a whole case over in one ZIP. `SHA256SUMS` lists
  every file and is itself signed (`export.sig.json`); the bundled `verify.py`
  checks the signature, every file, and recomputes the whole custody chain from
  `custody.json`, which must end at the signed head. Originals are re-hashed
  while they are packed, so the package states their condition at that moment.
  Names inside the ZIP never contain path separators, so extraction stays in
  its folder.
- Signatures prove *which instance* produced a document. Anyone who steals the
  private key can sign too, so it belongs in the same protected volume as the
  evidence, and in backups.
- **Key rotation and revocation.** `flask rotate-signing-key` replaces the
  key; the old public key moves to `retired_signing_keys.json`, and documents
  it signed keep verifying (marked as signed by a previous key). If a key
  leaked, rotate with `--compromised`, or revoke an older key with
  `flask revoke-signing-key`: Rotanev then rejects every signature made with
  it. Both are logged in the system chain, the Signing key page lists every
  retired key, and export packages carry the non-revoked previous keys.

### Access control

- Two roles. Admins see everything and manage users; investigators only see
  cases they are assigned to (`403` otherwise).
- Closed cases are frozen: no uploads, notes or edits; only an admin reopens.
- Users are disabled, never deleted, so the log always names a real person.

### Authentication

- Passwords are stored with Werkzeug's salted scrypt hashing.
- New passwords need at least 10 characters, must not contain the username
  and must not be one of a list of common choices.
- **Account lockout:** after 5 consecutive failed sign-ins an account is
  locked for 15 minutes. Admins see the lock on the Users page and can unlock.
- **Throttling:** a client address that fails 20 sign-ins within 10 minutes
  is refused (`429`) until its failures age out of that window, which slows
  down password spraying across many usernames. The count is taken from the
  `LOGIN_FAILED` events in the system custody chain, so it survives restarts
  and matches what the audit log shows.
- **No username enumeration:** every failed sign-in shows the same message,
  and unknown usernames still go through a password hash so response times
  match.
- Failed sign-ins (with the reason) and lockouts are written to the system
  chain.

### Sessions

- The session starts fresh at sign-in, nothing from before is kept.
- Sessions end after 30 minutes idle or 12 hours in total.
- Each user has a session token that is part of the session cookie. Changing
  or resetting a password, or disabling the user, replaces it and so signs out
  every other session of that user.
- A session is bound to the address and browser (User-Agent) it signed in
  from. A session cookie replayed from another address or browser is ended
  and the user must sign in again. (Users whose address changes mid-session,
  e.g. on mobile networks, are signed out too; that is deliberate.)
- Cookies are `HttpOnly` and `SameSite=Lax`, and `Secure` when
  `ROTANEV_HTTPS=1`.
- Every form and the upload endpoint require a CSRF token.

### Browser protections

Every response carries:

| Header | Value / purpose |
| --- | --- |
| `Content-Security-Policy` | scripts only from Rotanev itself or with the per-request nonce; styles only from Rotanev's stylesheets (no inline styles); no plugins, no framing, forms only to Rotanev, images also from the OpenStreetMap tile server |
| `X-Frame-Options` | `DENY` (clickjacking) |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `same-origin`: case URLs are never sent to the tile server |
| `Permissions-Policy` | camera, microphone, geolocation, payment and USB off |
| `Cross-Origin-Opener-Policy` / `-Resource-Policy` | `same-origin` |
| `Cross-Origin-Embedder-Policy` | `credentialless`: cross-origin resources load without cookies (map tiles still work) |
| `Cache-Control` | `no-store` on everything but static assets |
| `Strict-Transport-Security` | when `ROTANEV_HTTPS=1` |

### Handling hostile evidence

- Only a fixed list of media types can be viewed in the browser, and those
  responses get their own policy (`default-src 'none'`) plus `nosniff`.
  Anything else is only offered as a download. HTML and SVG are identified as
  text, so at most their source is shown as plain text; they are never
  rendered.
- The original file name is kept in the database; the name on disk is
  sanitised, and every vault path is checked to stay inside the vault.
- ExifTool and ffprobe are run without a shell, with argument lists, a
  timeout, and options that only read.
- File types are identified from content, not from the extension.

### Request limits

- Evidence uploads are streamed to disk and capped at 50 GiB.
- Every other request is capped at 64 MiB.

### Deployment

- Bound to `127.0.0.1` by default.
- The container (via compose) runs with a read-only root filesystem, no Linux
  capabilities and `no-new-privileges`; only `/data` and a small `/tmp` are
  writable.
- One gunicorn worker keeps database and custody-chain writes sequential.

### Supply chain

- Dependencies are pinned. CI runs `pip-audit` on every push and weekly, and
  fails on any published vulnerability.
- Dependabot proposes updates for Python packages, GitHub Actions and the base
  image, and security alerts are enabled.
- Bootstrap and Leaflet are vendored, so no page loads code from a CDN.

### Security testing in CI

- **Bandit** (static analysis) fails the build on any medium or high severity
  finding. The low-severity findings were reviewed and accepted:
  - `subprocess` use in `services/metadata.py` (B404, B603): ExifTool and
    ffprobe run without a shell, from configured executables, and the only
    argument derived from evidence is its absolute vault path, which cannot be
    read as an option.
  - `xml.sax.saxutils.escape` in `services/report.py` (B406): it escapes text
    for the PDF; nothing parses XML.
  - `try/except/continue` in `services/report.py` (B112): an unreadable
    fallback font is skipped on purpose.
- **OWASP ZAP baseline scan** of the built container, signed in as a throwaway
  investigator so pages behind the login are covered. It is passive (no attack
  payloads) and does not submit POST forms. Accepted alerts and the reason for
  each are in `.github/zap/rules.tsv`; any other warning fails the build. The
  HTML report is kept as a build artifact.
- The test suite covers the controls themselves: lockout, throttling, session
  binding and timeouts, CSRF, open redirects, headers, access control, the
  hash chain, checkpoints and signatures.

## Running it in production

Behind a TLS reverse proxy (nginx, Caddy):

```yaml
    environment:
      ROTANEV_HTTPS: "1"            # Secure cookies + HSTS
      ROTANEV_TRUSTED_PROXIES: "1"  # use the proxy's X-Forwarded-For for throttling and the log
```

Without `ROTANEV_TRUSTED_PROXIES` every request appears to come from the
proxy, so the per-address throttle would apply to all users at once. Never set
it when clients can reach the app directly: they could then forge their
address.

All settings are listed in the README.

## Known limitations

- **No multi-factor authentication.**
- **No encryption at rest.** Anyone who can read the data volume can read the
  evidence; use disk encryption on the host.
- **The custody log is tamper-evident, not tamper-proof.** Someone with write
  access to the database could rewrite the whole chain consistently. Signed
  checkpoints and reports kept outside Rotanev detect that, but only for
  events up to the newest checkpoint you hold.
- **The signing key sits on the same server.** An attacker with root there can
  sign forged documents, and there is no HSM. Revoking a key only changes what
  *this* Rotanev reports: recipients who verify offline must be told that the
  old fingerprint is no longer trusted. The old private key file is replaced,
  not securely erased.
- **No malware scanning.** Evidence may be hostile by nature; it is stored and
  served as-is, and only viewed inline for safe media types.
- **Root on the host bypasses everything**, including the read-only vault.

## Reporting a vulnerability

Please report it privately to the maintainer (GitHub: DivyamM8) rather than
in a public issue. If the repository is public, GitHub's private
vulnerability reporting on the Security tab works too.
