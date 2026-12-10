"""Optional access control. Set NTA_ACCESS_KEY to require a login for every page and API call."""
import hmac

from flask import Blueprint, current_app, jsonify, redirect, render_template, request, session, url_for

bp = Blueprint("auth", __name__)
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}


def init_auth(app):
    @app.before_request
    def gate():
        # CSRF: browsers cannot add custom headers cross-site without a CORS preflight (which we never allow).
        if request.path.startswith("/api/") and request.method in MUTATING \
                and request.headers.get("X-Requested-With") != "NTA":
            return jsonify(error="Missing request header."), 403
        key = current_app.config["ACCESS_KEY"]
        if not key or request.endpoint in ("auth.login", "static") or session.get("auth"):
            return None
        if request.path.startswith("/api/"):
            return jsonify(error="Authentication required."), 401
        return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))


@bp.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        supplied = request.form.get("key", "")
        if hmac.compare_digest(supplied.encode(), (current_app.config["ACCESS_KEY"] or "").encode()):
            session["auth"] = True
            nxt = request.args.get("next", "/")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/")
        error = "Incorrect access key."
    return render_template("login.html", error=error)


@bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
