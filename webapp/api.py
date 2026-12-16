"""JSON API. Every response is JSON except file downloads."""
from flask import Blueprint, current_app, jsonify, request, send_from_directory

from .services.engine import AnalysisError, run_analysis
from .storage import DOWNLOADABLE, valid_id
from .validation import ValidationError
from .live_capture import CaptureError

bp = Blueprint("api", __name__, url_prefix="/api")


def store():
    return current_app.extensions["store"]


def error(message, status):
    return jsonify(error=message), status


@bp.get("/health")
def health():
    return jsonify(status="ok")


# ---- PCAP files ----
@bp.get("/pcaps")
def list_pcaps():
    return jsonify(pcaps=store().list_uploads())


@bp.post("/pcaps")
def upload_pcap():
    f = request.files.get("file")
    if f is None or not f.filename:
        return error("No file was provided.", 400)
    try:
        return jsonify(store().add_upload(f)), 201
    except ValidationError as exc:
        return error(str(exc), 400)


@bp.delete("/pcaps/<pid>")
def delete_pcap(pid):
    if not store().delete_upload(pid):
        return error("File not found.", 404)
    return jsonify(deleted=True)


@bp.post("/pcaps/<pid>/analyze")
def analyze_pcap(pid):
    s = store()
    meta = s.get_upload(pid)
    if not meta:
        return error("File not found.", 404)
    aid, out_dir = s.new_analysis_dir()
    try:
        result = run_analysis(s.pcap_path(pid), out_dir)
    except AnalysisError as exc:
        s.delete_analysis(aid)
        return error(str(exc), 422)
    except Exception:
        s.delete_analysis(aid)
        current_app.logger.exception("Unexpected analysis failure")
        return error("Analysis failed unexpectedly.", 500)
    return jsonify(s.save_analysis(aid, meta, result)), 201




# ---- live capture (local tcpdump wrapper) ----
@bp.get("/live-capture/interfaces")
def live_capture_interfaces():
    try:
        return jsonify(interfaces=current_app.extensions["live_capture"].interfaces())
    except CaptureError as exc:
        return error(str(exc), 503)


@bp.get("/live-capture/status")
def live_capture_status():
    return jsonify(current_app.extensions["live_capture"].status())


@bp.post("/live-capture/start")
def live_capture_start():
    try:
        return jsonify(current_app.extensions["live_capture"].start((request.get_json(silent=True) or {}).get("interface"))), 201
    except CaptureError as exc:
        return error(str(exc), 400)


@bp.post("/live-capture/stop")
def live_capture_stop():
    try:
        return jsonify(pcap=current_app.extensions["live_capture"].stop()), 201
    except CaptureError as exc:
        return error(str(exc), 400)


# ---- analyses ----
@bp.get("/analyses")
def list_analyses():
    return jsonify(analyses=store().list_analyses())


@bp.get("/analyses/<aid>")
def get_analysis(aid):
    result = store().get_analysis(aid)
    return jsonify(result) if result else error("Analysis not found.", 404)


@bp.get("/analyses/<aid>/files/<name>")
def analysis_file(aid, name):
    d = store().analysis_dir(aid)
    if not d or name not in DOWNLOADABLE or not (d / name).is_file():
        return error("File not found.", 404)
    resp = send_from_directory(d, name, as_attachment=name.endswith(".csv"))
    if name == "dashboard.html":
        # The engine's report is a standalone page with inline script; run it in a sandbox with no network.
        resp.headers["Content-Security-Policy"] = (
            "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; "
            "style-src 'unsafe-inline'; img-src data:")
    return resp


@bp.get("/overview")
def overview():
    s = store()
    analyses = s.list_analyses()
    latest = s.get_analysis(analyses[0]["id"]) if analyses else None
    return jsonify(pcap_count=len(s.list_uploads()), analysis_count=len(analyses),
                   recent=analyses[:5], latest=latest)
