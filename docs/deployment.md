# Deployment notes

## What the container does

- Runs as an unprivileged user (uid 1000). This matters: root ignores file
  permissions, which would make the vault's read-only protection meaningless.
- Serves with gunicorn, **one worker with 8 threads**. Keep it at one worker:
  SQLite writes and the custody hash chain have to stay strictly sequential.
  Threads keep a long upload from blocking everyone else.
- Everything stateful is under `/data`, mounted as the `rotanev-data` volume.
- Has a healthcheck that requests `/login` every 30 seconds.
- Is hardened by the compose file: read-only root filesystem (only `/data`
  and a small `/tmp` tmpfs are writable), all Linux capabilities dropped and
  `no-new-privileges` set. If you run the image without compose, pass the same
  options (`--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges`).

## First run

```bash
docker compose up -d --build
docker compose exec rotanev flask create-admin
```

More users are added from the Users page by an administrator.

## Backups

The whole case store is the data volume: database, vault, reports and the
secret key. Back it up as one unit, with the app stopped so the database is
consistent:

```bash
docker compose stop
docker run --rm -v rotanev_rotanev-data:/data -v "$PWD":/backup debian:stable-slim \
  tar czf /backup/rotanev-$(date +%F).tar.gz -C /data .
docker compose start
```

(The volume name is prefixed with the compose project name, usually the folder
name. Check with `docker volume ls`.)

Restoring is the reverse: extract the archive into an empty volume before
starting the app. Run `flask verify-all` afterwards to confirm every file
still matches its intake hash.

## Scheduled integrity checks

`flask verify-all` re-hashes every original and logs the result to each case's
custody chain. It exits with status 1 if anything fails. A nightly cron entry on
the host:

```cron
30 2 * * * cd /opt/rotanev && docker compose exec -T rotanev flask verify-all >> /var/log/rotanev-verify.log 2>&1
```

Hook your alerting into the exit status.

Signed custody checkpoints are worth taking on a schedule too. Write them to
the container's `/tmp`, copy them out, and ship them somewhere the Rotanev host
cannot modify (another machine, write-once storage):

```cron
45 2 * * * cd /opt/rotanev && docker compose exec -T rotanev flask checkpoint /tmp/checkpoints && docker compose cp rotanev:/tmp/checkpoints/. /srv/rotanev-checkpoints/
```

`flask verify-checkpoint FILE` later tells you whether the log still matches.

## Signing key

The Ed25519 key that signs reports and checkpoints is created on first start
at `/data/signing_key.pem` (mode 600). It is part of the data volume, so the
backup above includes it. If it is lost, a new key is created and new
documents get a new fingerprint; older signatures can still be checked with
the old public key, so keep a copy of that (Signing key page, "Download
public key").

To replace the key on purpose (for example yearly, or when someone with access
leaves), run:

```bash
docker compose exec rotanev flask rotate-signing-key --reason "yearly rotation"
```

The running app picks up the new key without a restart. If the key may have
leaked, add `--compromised`; to distrust an older key later, use
`flask revoke-signing-key FINGERPRINT --reason "..."`. Then send the new public
key to everyone who verifies your reports.

## Secret key

If `ROTANEV_SECRET_KEY` is not set, a random key is generated on first start and
stored in `/data/.secret_key` (mode 600), so sessions survive restarts. To
manage it yourself, add it to the compose file:

```yaml
    environment:
      ROTANEV_SECRET_KEY: ${ROTANEV_SECRET_KEY}
```

and keep the value in a `.env` file next to `docker-compose.yml` (it is
gitignored).

## Exposing it beyond localhost

By default the port is bound to `127.0.0.1`, so evidence is not reachable from
the network. If other machines need access:

- Put a reverse proxy with TLS (nginx, Caddy) in front. Do not serve it over
  plain HTTP on a network.
- Raise the proxy's request size limit and timeouts, or large uploads will be
  cut off (`client_max_body_size` and `proxy_read_timeout` in nginx).
- Keep the container port bound to localhost and let only the proxy reach it.

## Map tiles

Leaflet itself is bundled, but the map tiles are loaded by the browser from
`tile.openstreetmap.org`. On an offline workstation the map shows the markers
without a background. Coordinates are never sent anywhere by the server.
