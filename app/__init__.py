from flask import Flask
from .config import Config


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config["MAX_CONTENT_LENGTH"] = 500 * 1024 * 1024  # flow files from a busy day run to hundreds of MB

    from .routes import api_bp
    app.register_blueprint(api_bp, url_prefix='/api')

    # Flow triage page and API (models in models/flows.joblib; see app/flows/train.py)
    from .flows.routes import flows_bp
    app.register_blueprint(flows_bp)

    @app.errorhandler(413)
    def too_big(_):
        return {"error": "That file is over 500 MB. Split it, or analyse one day at a time."}, 413

    return app
