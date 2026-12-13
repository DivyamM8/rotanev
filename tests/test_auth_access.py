from rotanev.extensions import db
from rotanev.models import User

from .conftest import PASSWORD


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
