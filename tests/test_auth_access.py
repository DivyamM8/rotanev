from rotanev.extensions import db
from rotanev.models import User

from .conftest import PASSWORD, create_case, login


def test_login_required(client):
    resp = client.get("/")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_bad_password_rejected(client):
    resp = client.post("/login", data={"username": "alice", "password": "nope"})
    assert resp.status_code == 200
    assert b"Invalid username or password" in resp.data


def test_disabled_user_cannot_login(app, client):
    with app.app_context():
        user = db.session.scalar(db.select(User).filter_by(username="bob"))
        user.active = False
        db.session.commit()
    resp = client.post("/login", data={"username": "bob", "password": PASSWORD})
    assert resp.status_code == 200
    assert b"disabled" in resp.data


def test_open_redirect_blocked(client):
    resp = client.post("/login?next=https://evil.example/", data={"username": "alice", "password": PASSWORD})
    assert resp.headers["Location"] == "/"


def test_investigator_cannot_open_admin(as_alice):
    assert as_alice.get("/admin/users").status_code == 403


def test_investigator_sees_only_assigned_cases(app):
    alice = login(app.test_client(), "alice")
    case_id = create_case(alice, "CR-ALICE")

    bob = login(app.test_client(), "bob")
    assert bob.get(f"/cases/{case_id}").status_code == 403
    assert b"CR-ALICE" not in bob.get("/").data

    admin = login(app.test_client(), "admin")
    assert admin.get(f"/cases/{case_id}").status_code == 200


def test_admin_assignment_grants_access(app):
    alice = login(app.test_client(), "alice")
    case_id = create_case(alice, "CR-SHARE")
    with app.app_context():
        alice_id = db.session.scalar(db.select(User.id).filter_by(username="alice"))
        bob_id = db.session.scalar(db.select(User.id).filter_by(username="bob"))

    admin = login(app.test_client(), "admin")
    admin.post(f"/cases/{case_id}/assign", data={"investigators": [alice_id, bob_id]})

    bob = login(app.test_client(), "bob")
    assert bob.get(f"/cases/{case_id}").status_code == 200


def test_closed_case_is_frozen(as_alice):
    case_id = create_case(as_alice)
    as_alice.post(f"/cases/{case_id}/status", data={"status": "closed"})
    assert as_alice.post(f"/cases/{case_id}/edit", data={"title": "x"}).status_code == 403
    # only an admin may reopen
    assert as_alice.post(f"/cases/{case_id}/status", data={"status": "open"}).status_code == 403
