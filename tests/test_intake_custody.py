from rotanev.extensions import db
from rotanev.services import custody

from .conftest import create_case


def test_deleted_event_detected(app, as_alice):
    case_id = create_case(as_alice)
    as_alice.post(f"/cases/{case_id}/edit", data={"title": "Renamed", "description": "x"})
    as_alice.post(f"/cases/{case_id}/edit", data={"title": "Renamed again", "description": "x"})
    with app.app_context():
        middle = custody.chain_events(case_id)[1]
        db.session.delete(middle)
        db.session.commit()
        report = custody.verify_chain(case_id)
        assert not report.valid and "broken" in report.reason


def test_system_chain_records_logins(app, as_alice):
    app.test_client().post("/login", data={"username": "alice", "password": "wrong"})
    with app.app_context():
        actions = [e.action for e in custody.chain_events(None)]
        assert actions == ["LOGIN", "LOGIN_FAILED"]
        assert custody.verify_chain(None).valid
