"""HTML pages. Pages are thin: data is loaded by JavaScript from /api."""
from flask import Blueprint, abort, render_template

from .features import BY_KEY
from .storage import valid_id
from flask import current_app

bp = Blueprint("views", __name__)


@bp.get("/")
def overview():
    return render_template("overview.html", active="overview")


@bp.get("/pcap-manager")
def pcap_manager():
    return render_template("pcap_manager.html", active="pcap-manager")


@bp.get("/analysis/<aid>")
def analysis(aid):
    if not valid_id(aid) or not current_app.extensions["store"].get_analysis(aid):
        abort(404)
    return render_template("result.html", active="pcap-manager", aid=aid)


@bp.get("/about")
def about():
    return render_template("about.html", active="about")


@bp.get("/feature/<key>")
def upcoming(key):
    feature = BY_KEY.get(key)
    if feature is None or feature.status != "upcoming":
        abort(404)
    return render_template("upcoming.html", active=key, feature=feature)
