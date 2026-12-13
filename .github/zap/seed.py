"""Seed a throwaway account and case for the CI security scan.

Runs inside the CI container (docker exec -i rotanev python - < seed.py).
Never use this against a real instance.
"""
import os

from rotanev import create_app
from rotanev.extensions import db
from rotanev.models import ROLE_INVESTIGATOR, Case, User
from rotanev.services import custody

app = create_app()
with app.app_context():
    user = User(username="scanner", full_name="Scan Account", role=ROLE_INVESTIGATOR)
    user.set_password(os.environ["SCAN_PASSWORD"])
    db.session.add(user)
    db.session.flush()
    case = Case(case_number="SCAN-1", title="Security scan case", description="", created_by=user)
    case.investigators.append(user)
    db.session.add(case)
    db.session.flush()
    custody.log_event("CASE_OPENED", user=user, case=case, details={"case_number": "SCAN-1"})
    db.session.commit()
    print("seeded case", case.id)
