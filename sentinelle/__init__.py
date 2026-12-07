from flask import Flask

from .config import Config
from . import db as db_module


def create_app(config_class=Config):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_class)

    db_module.init_app(app)

    from .routes import api, construction, dashboard, mail_routes, reseau_routes
    app.register_blueprint(dashboard.bp)
    app.register_blueprint(mail_routes.bp)
    app.register_blueprint(reseau_routes.bp)
    app.register_blueprint(api.bp)
    app.register_blueprint(construction.bp)

    return app