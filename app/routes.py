from __future__ import annotations

from flask import Flask, render_template, request

from app.services.assessment import assess_url
from app.services.predictor import PredictionUnavailable


def register_routes(app: Flask) -> None:
    @app.get("/health")
    def health():
        return {"status": "ok"}, 200

    @app.post("/")
    def analyze():
        content_type = request.mimetype
        if content_type != "application/x-www-form-urlencoded":
            return render_template(
                "index.html",
                error="Please submit the form using URL-encoded form data.",
            ), 400

        raw_url = request.form.get("url", "")
        try:
            result = assess_url(
                raw_url,
                model_path=app.config["MODEL_PATH"],
                threshold=app.config["MODEL_THRESHOLD"],
                max_url_length=app.config["MAX_URL_LENGTH"],
            )
        except ValueError as exc:
            return render_template("index.html", error=str(exc), submitted_url=raw_url), 400
        except PredictionUnavailable as exc:
            return render_template(
                "result.html",
                result=exc.as_result(raw_url),
            ), 200

        return render_template("result.html", result=result), 200

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.errorhandler(413)
    def request_too_large(_error):
        return render_template("index.html", error="The submitted form is too large."), 413
