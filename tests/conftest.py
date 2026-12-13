import re

import pytest

from rotanev import create_app
from rotanev.extensions import db
from rotanev.models import ROLE_ADMIN, ROLE_INVESTIGATOR, User

PASSWORD = "correct-horse-battery"


@pytest.fixture
def app(tmp_path):
    app = create_app(data_dir=tmp_path / "data", TESTING=True, WTF_CSRF_ENABLED=False)
    with app.app_context():
        for username, role in (("admin", ROLE_ADMIN), ("alice", ROLE_INVESTIGATOR), ("bob", ROLE_INVESTIGATOR)):
            user = User(username=username, full_name=username.title(), role=role)
            user.set_password(PASSWORD)
            db.session.add(user)
        db.session.commit()
    yield app


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, username):
    resp = client.post("/login", data={"username": username, "password": PASSWORD})
    assert resp.status_code == 302, f"login failed for {username}"
    return client


@pytest.fixture
def as_admin(client):
    return login(client, "admin")


@pytest.fixture
def as_alice(client):
    return login(client, "alice")


def create_case(client, number="CR-1", title="Test case"):
    resp = client.post("/cases/new", data={"case_number": number, "title": title, "description": ""})
    assert resp.status_code == 302
    return int(re.search(r"/cases/(\d+)", resp.headers["Location"]).group(1))
