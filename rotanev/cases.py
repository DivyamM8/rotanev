from flask import Blueprint, render_template
from flask_login import login_required

bp = Blueprint("cases", __name__)


@bp.route("/")
@login_required
def dashboard():
    return render_template("cases/dashboard.html")
