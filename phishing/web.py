"""Web page and HTML report."""
from __future__ import annotations

import base64
from pathlib import Path

import yaml
from flask import Flask, abort, render_template, request, url_for

from . import export
from .analysis import Analysis, analyse
from .checks import defang
from .domains import SETTINGS

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
MAX_SIZE = 25_000_000


def _download(text: str, kind: str) -> str:
    return f"data:{kind};base64,{base64.b64encode(text.encode()).decode()}"


def samples() -> list[dict]:
    index = SAMPLES / "index.yml"
    return yaml.safe_load(index.read_text(encoding="utf-8")) if index.exists() else []


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_SIZE
    app.jinja_env.filters.update(defang=defang, download=_download)
    app.jinja_env.globals["limits"] = (SETTINGS["suspicious"], SETTINGS["phishing"])

    @app.after_request
    def protect(answer):
        answer.headers.update({
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
        return answer

    def home(error: str, code: int):
        return render_template("index.html", samples=samples(), error=error), code

    @app.get("/")
    def index():
        return render_template("index.html", samples=samples())

    @app.post("/analyse")
    def analyse_file():
        file = request.files.get("email")
        raw = file.read() if file else b""
        if not raw:
            return home("Choose an email file first.", 400)
        try:
            return page(analyse(raw), url_for("index"))
        except ValueError as error:
            return home(str(error), 400)

    @app.get("/sample/<name>")
    def sample(name):
        if name not in {s["name"] for s in samples()}:
            abort(404)
        return page(analyse((SAMPLES / f"{name}.eml").read_bytes()), url_for("index"))

    @app.errorhandler(413)
    def too_big(_):
        return home(f"This file is too big (maximum {MAX_SIZE // 1_000_000} MB).", 413)

    @app.errorhandler(404)
    def missing(_):
        return home("This page does not exist.", 404)

    return app


def page(a: Analysis, home: str = "") -> str:
    return render_template("report.html", a=a, home=home, sigma=export.to_sigma(a), csv=export.to_csv(a), json=export.to_json(a))


def report(a: Analysis) -> str:
    """The same page as a file, without the web site."""
    with create_app().app_context():
        return page(a)
