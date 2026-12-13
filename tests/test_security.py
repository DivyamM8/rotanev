import re
import time
from datetime import timedelta

import pytest

from rotanev import create_app
from rotanev.extensions import db
from rotanev.models import User
from rotanev.security import password_problem
from rotanev.services import custody

from .conftest import PASSWORD, create_case, login, make_app
from .test_intake_custody import JPEG_BYTES, upload

NEW_PASSWORD = "another-long-passphrase"


def _fail(client, username, password="wrong-password"):
    return client.post("/login", data={"username": username, "password": password})


def _user(app, username):
    with app.app_context():
        return db.session.scalar(db.select(User).filter_by(username=username))


# ------------------------------------------------------------ headers

def test_security_headers_and_nonce(as_alice):
    case_id = create_case(as_alice)
    resp = as_alice.get(f"/cases/{case_id}")
    csp = resp.headers["Content-Security-Policy"]
    nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
    assert f'nonce="{nonce}"'.encode() in resp.data, "inline scripts must carry the response's nonce"
    assert "script-src 'self' 'nonce-" in csp and "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]
    assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
    assert "style-src 'self';" in csp + ";" and b'style="' not in resp.data  # no inline styles at all
    assert resp.headers["Cross-Origin-Embedder-Policy"] == "credentialless"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Referrer-Policy"] == "same-origin"
    assert resp.headers["Cache-Control"] == "no-store"
    assert "Strict-Transport-Security" not in resp.headers  # only when served over HTTPS


def test_nonce_changes_per_request(client):
    first = client.get("/login").headers["Content-Security-Policy"]
    assert first != client.get("/login").headers["Content-Security-Policy"]


def test_evidence_viewer_keeps_stricter_policy(as_alice):
    case_id = create_case(as_alice)
    evidence_id = upload(as_alice, case_id, JPEG_BYTES).get_json()["id"]
    csp = as_alice.get(f"/evidence/{evidence_id}/view").headers["Content-Security-Policy"]
    assert csp.startswith("default-src 'none'")


def test_https_mode_sets_hsts_and_secure_cookie(tmp_path, monkeypatch):
    monkeypatch.setenv("ROTANEV_HTTPS", "1")
    app = make_app(tmp_path / "d")
    client = app.test_client()
    resp = client.post("/login", data={"username": "alice", "password": PASSWORD},
                       base_url="https://localhost")
    assert "Secure" in resp.headers["Set-Cookie"]
    assert resp.headers["Strict-Transport-Security"].startswith("max-age=")


# ------------------------------------------------------------ brute force

def test_account_locks_after_repeated_failures(app, client):
    for _ in range(app.config["LOGIN_MAX_FAILURES"]):
        _fail(client, "bob")
    # correct password is now refused, with the usual message
    resp = client.post("/login", data={"username": "bob", "password": PASSWORD})
    assert resp.status_code == 200 and b"Invalid username or password" in resp.data
    with app.app_context():
        actions = [e.action for e in custody.chain_events(None)]
        assert "ACCOUNT_LOCKED" in actions
        assert custody.chain_events(None)[-1].details_dict["reason"] == "account locked"

    admin = login(app.test_client(), "admin")
    admin.post(f"/admin/users/{_user(app, 'bob').id}/unlock")
    assert client.post("/login", data={"username": "bob", "password": PASSWORD}).status_code == 302


def test_success_resets_failure_count(app, client):
    for _ in range(app.config["LOGIN_MAX_FAILURES"] - 1):
        _fail(client, "bob")
    login(app.test_client(), "bob")
    assert _user(app, "bob").failed_logins == 0


def test_failure_message_does_not_reveal_usernames(app, client):
    unknown = _fail(client, "nobody").data
    wrong = _fail(client, "alice").data
    # CSRF tokens embed a timestamp, so they differ between any two responses
    strip = lambda html: re.sub(rb'name="csrf[-_]token" (content|value)="[^"]+"', b"", html)
    assert strip(unknown) == strip(wrong)


def test_address_is_throttled(tmp_path):
    app = make_app(tmp_path / "d", LOGIN_THROTTLE_LIMIT=3)
    client = app.test_client()
    for name in ("x1", "x2", "x3"):  # spraying different usernames
        _fail(client, name)
    resp = client.post("/login", data={"username": "alice", "password": PASSWORD})
    assert resp.status_code == 429


def test_throttle_survives_a_restart(tmp_path):
    app = make_app(tmp_path / "d", LOGIN_THROTTLE_LIMIT=3)
    for name in ("x1", "x2", "x3"):
        _fail(app.test_client(), name)
    restarted = create_app(data_dir=tmp_path / "d", TESTING=True, WTF_CSRF_ENABLED=False,
                           LOGIN_THROTTLE_LIMIT=3)
    resp = restarted.test_client().post("/login", data={"username": "alice", "password": PASSWORD})
    assert resp.status_code == 429


def test_throttle_is_per_address_and_window(tmp_path):
    app = make_app(tmp_path / "d", LOGIN_THROTTLE_LIMIT=2)
    client = app.test_client()
    for name in ("x1", "x2"):
        _fail(client, name)
    assert client.post("/login", data={"username": "alice", "password": PASSWORD}).status_code == 429
    other = client.post("/login", data={"username": "alice", "password": PASSWORD},
                        environ_overrides={"REMOTE_ADDR": "198.51.100.7"})
    assert other.status_code == 302  # a different address is not affected
    with app.app_context():  # once the failures are older than the window, the address may try again
        for event in custody.chain_events(None):
            if event.action == "LOGIN_FAILED":
                event.timestamp = event.timestamp - timedelta(seconds=app.config["LOGIN_THROTTLE_WINDOW"] + 1)
        db.session.commit()
    assert client.post("/login", data={"username": "bob", "password": PASSWORD}).status_code == 302


# ------------------------------------------------------------ sessions

def test_password_change_signs_out_other_sessions(app):
    laptop = login(app.test_client(), "alice")
    phone = login(app.test_client(), "alice")
    resp = laptop.post("/account/password", data={
        "current_password": PASSWORD, "new_password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD})
    assert resp.status_code == 302
    assert laptop.get("/").status_code == 200, "the session that changed the password stays"
    assert "/login" in phone.get("/").headers["Location"]


def test_admin_reset_and_disable_end_sessions(app):
    alice = login(app.test_client(), "alice")
    bob = login(app.test_client(), "bob")
    admin = login(app.test_client(), "admin")
    admin.post(f"/admin/users/{_user(app, 'alice').id}/reset-password", data={"password": NEW_PASSWORD})
    admin.post(f"/admin/users/{_user(app, 'bob').id}/toggle")
    assert alice.get("/").status_code == 302
    assert bob.get("/").status_code == 302


def test_idle_session_expires(app, as_alice):
    with as_alice.session_transaction() as sess:
        sess["last_seen"] = int(time.time()) - (app.config["SESSION_IDLE_MINUTES"] * 60 + 5)
    resp = as_alice.get("/")
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]
    assert as_alice.get("/").status_code == 302, "the session is gone, not just refused once"


def test_session_has_absolute_limit(app, as_alice):
    with as_alice.session_transaction() as sess:
        sess["signed_in_at"] = int(time.time()) - (app.config["SESSION_MAX_HOURS"] * 3600 + 5)
    assert as_alice.get("/").status_code == 302


def test_session_without_token_is_rejected(app, client):
    with client.session_transaction() as sess:
        sess["_user_id"] = str(_user(app, "alice").id)  # old format: bare id
        sess["_fresh"] = True
    assert client.get("/").status_code == 302


def test_login_starts_a_fresh_session(client):
    with client.session_transaction() as sess:
        sess["planted"] = "value set before sign-in"
    login(client, "alice")
    with client.session_transaction() as sess:
        assert "planted" not in sess


# ------------------------------------------------------------ misc

@pytest.mark.parametrize("target", ["/\\evil.example", "//evil.example", "https://evil.example/",
                                    "/\r\nSet-Cookie:x", "javascript:alert(1)"])
def test_open_redirect_variants_blocked(client, target):
    resp = client.post("/login", query_string={"next": target}, data={"username": "alice", "password": PASSWORD})
    assert resp.headers["Location"] == "/"


def test_request_size_cap_spares_evidence_uploads(tmp_path):
    app = make_app(tmp_path / "d", MAX_REQUEST_BYTES=1024)
    client = login(app.test_client(), "alice")
    case_id = create_case(client)
    assert client.post(f"/cases/{case_id}/edit", data={"title": "x" * 4096}).status_code == 413
    big = JPEG_BYTES * 10  # larger than the cap, but streamed evidence
    assert len(big) > 1024 and upload(client, case_id, big).get_json()["ok"]


@pytest.mark.parametrize("password, ok", [
    ("short", False),
    ("alice-secret-words", False),  # contains the username
    ("password123", False),
    ("aaaaaaaaaaaa", False),
    ("x" * 300, False),
    ("correct horse battery", True),
])
def test_password_rules(password, ok):
    assert (password_problem(password, "alice") is None) is ok


def test_session_is_bound_to_the_client(app, client):
    login(client, "alice")
    assert client.get("/").status_code == 200
    # the same cookie replayed by a different browser
    resp = client.get("/", headers={"User-Agent": "something-else/1.0"})
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]
    # and the session is gone for the original browser too
    assert client.get("/").status_code == 302


def test_session_from_another_address_is_dropped(app, client):
    login(client, "alice")
    resp = client.get("/", environ_overrides={"REMOTE_ADDR": "203.0.113.9"})
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_state_changing_requests_need_a_csrf_token(tmp_path):
    app = make_app(tmp_path / "d", WTF_CSRF_ENABLED=True)
    client = app.test_client()
    page = client.get("/login").data.decode()
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    assert client.post("/login", data={"username": "alice", "password": PASSWORD}).status_code == 400
    resp = client.post("/login", data={"username": "alice", "password": PASSWORD, "csrf_token": token})
    assert resp.status_code == 302
    for url in ("/cases/new", "/logout", "/cases/1/export", "/cases/1/custody/checkpoint"):
        assert client.post(url, data={}).status_code == 400, url
