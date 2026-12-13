"""Rotanev — digital evidence integrity suite.

Named after the star Rotanev (Beta Delphini), whose name hid a signature in a
star catalogue: read it backwards and you get "Venator".
"""
from flask import Flask

from .config import Config
from .extensions import csrf, db, login_manager
from .utils import fmt_dt, human_size

__version__ = "0.1.0"


def create_app(data_dir: str | None = None, **overrides) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config(data_dir))
    app.config.update(overrides)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    app.jinja_env.filters["dt"] = fmt_dt
    app.jinja_env.filters["size"] = human_size

    @app.context_processor
    def inject_globals():
        return {"app_version": __version__}

    with app.app_context():
        db.create_all()

    return app
