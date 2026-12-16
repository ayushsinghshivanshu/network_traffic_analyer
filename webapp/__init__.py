from flask import Flask, jsonify, render_template, request, url_for

from .api import bp as api_bp
from .auth import bp as auth_bp, init_auth
from .config import ROOT, Config
from .features import FEATURES
from .storage import Store
from .live_capture import LiveCapture
from .views import bp as views_bp


def create_app(overrides=None):
    app = Flask(__name__, template_folder=str(ROOT / "templates"), static_folder=str(ROOT / "static"))
    app.config.from_object(Config)
    app.config.update(overrides or {})
    app.extensions["store"] = Store(app.config["UPLOAD_DIR"], app.config["OUTPUT_DIR"],
                                    app.config["ALLOWED_EXTENSIONS"])
    app.extensions["live_capture"] = LiveCapture(app.extensions["store"])
    init_auth(app)
    for bp in (auth_bp, views_bp, api_bp):
        app.register_blueprint(bp)

    @app.context_processor
    def navigation():
        def href(f):
            return url_for(f.endpoint) if f.status == "ready" else url_for("views.upcoming", key=f.key)
        sections = {}
        for f in FEATURES:
            sections.setdefault(f.section, []).append(f)
        return dict(nav_sections=sections, nav_href=href,
                    auth_enabled=bool(app.config["ACCESS_KEY"]))

    @app.after_request
    def security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                                "frame-ancestors 'self'")
        if request.path.startswith("/api/"):
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    @app.errorhandler(404)
    def not_found(_):
        if request.path.startswith("/api/"):
            return jsonify(error="Not found."), 404
        return render_template("error.html", code=404, message="That page does not exist."), 404

    @app.errorhandler(413)
    def too_large(_):
        mb = app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)
        return jsonify(error=f"File is too large (limit {mb} MB)."), 413

    return app
