from __future__ import annotations

from pathlib import Path
import sys

from flask import Flask

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from app.routes import register_routes


def create_app(test_config: dict | None = None) -> Flask:
    root = Path(__file__).resolve().parent
    app = Flask(
        __name__,
        template_folder=str(root / "templates"),
        static_folder=str(root / "static"),
    )
    app.config.update(
        MAX_CONTENT_LENGTH=4096,
        MAX_URL_LENGTH=2048,
        MODEL_NAME="hist_gradient_boosting",
        MODEL_PATH=str(root.parent / "models" / "candidate_hist_gradient_boosting.joblib"),
        MODEL_THRESHOLD=0.999975104880164,
    )
    if test_config:
        app.config.update(test_config)
    register_routes(app)

    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'none'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    return app
