"""Rotanev — digital evidence integrity suite.

Named after the star Rotanev (Beta Delphini), whose name hid a signature in a
star catalogue: read it backwards and you get "Venator".
"""
from flask import Flask, render_template

from .config import Config
from .extensions import csrf, db, login_manager
from .utils import fmt_detail, fmt_dt, human_size

__version__ = "0.1.0"


def create_app(data_dir: str | None = None, **overrides) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config(data_dir))
    app.config.update(overrides)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    from . import models  # noqa: F401  (register tables)
    from .auth import bp as auth_bp
    from .admin import bp as admin_bp
    from .cases import bp as cases_bp
    from .evidence import bp as evidence_bp
    from .reports import bp as reports_bp
    from .cli import register_cli

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(cases_bp)
    app.register_blueprint(evidence_bp)
    app.register_blueprint(reports_bp)
    register_cli(app)

    app.jinja_env.filters["dt"] = fmt_dt
    app.jinja_env.filters["size"] = human_size
    app.jinja_env.filters["detail"] = fmt_detail

    @app.context_processor
    def inject_globals():
        return {"app_version": __version__}

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("errors/404.html"), 404

    with app.app_context():
        db.create_all()

    return app


@login_manager.user_loader
def load_user(user_id: str):
    from .models import User

    return db.session.get(User, int(user_id))
