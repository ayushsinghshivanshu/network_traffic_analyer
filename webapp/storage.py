"""File-based storage for uploads and analysis results.

Layout (all names are random ids, the user's filename is only kept as display metadata):
  uploads/<pid>.pcap          the capture
  uploads/<pid>.json          {id, name, size, uploaded_at}
  output/<aid>/summary.json   small record used for lists and history
  output/<aid>/result.json    full result shown in the UI
  output/<aid>/*.csv, dashboard.html   files written by the existing engine
"""
import json
import os
import re
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

from werkzeug.utils import secure_filename

from .validation import ValidationError, check_pcap_header

ID_RE = re.compile(r"^[0-9a-f]{32}$")
DOWNLOADABLE = ("findings.csv", "timeline.csv", "protocols.csv", "dashboard.html")


def valid_id(value):
    return bool(value and ID_RE.match(value))


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _write_json(path, data):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(tmp, path)


def _read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


class Store:
    def __init__(self, upload_dir, output_dir, allowed_extensions):
        self.upload_dir, self.output_dir = Path(upload_dir), Path(output_dir)
        self.allowed = {e.lower() for e in allowed_extensions}
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ---- uploads ----
    def pcap_path(self, pid):
        return self.upload_dir / f"{pid}.pcap"

    def add_upload(self, file_storage):
        name = secure_filename(file_storage.filename or "") or "capture.pcap"
        if os.path.splitext(name)[1].lower() not in self.allowed:
            raise ValidationError("Only " + ", ".join(sorted(self.allowed)) + " files are accepted.")
        pid = uuid.uuid4().hex
        target, tmp = self.pcap_path(pid), self.upload_dir / f"{pid}.part"
        try:
            file_storage.save(tmp)
            check_pcap_header(tmp)
            os.replace(tmp, target)
        finally:
            tmp.unlink(missing_ok=True)
        meta = dict(id=pid, name=name, size=target.stat().st_size, uploaded_at=_now())
        _write_json(self.upload_dir / f"{pid}.json", meta)
        return self._with_latest(meta)

    def get_upload(self, pid):
        if not valid_id(pid):
            return None
        meta = _read_json(self.upload_dir / f"{pid}.json")
        return self._with_latest(meta) if meta and self.pcap_path(pid).exists() else None

    def list_uploads(self):
        latest = self._latest_by_pcap()
        items = []
        for p in self.upload_dir.glob("*.json"):
            meta = _read_json(p)
            if meta and valid_id(meta.get("id")) and self.pcap_path(meta["id"]).exists():
                meta["latest_analysis"] = latest.get(meta["id"])
                items.append(meta)
        return sorted(items, key=lambda m: m["uploaded_at"], reverse=True)

    def delete_upload(self, pid):
        if not self.get_upload(pid):
            return False
        for a in self.list_analyses():
            if a["pcap_id"] == pid:
                self.delete_analysis(a["id"])
        self.pcap_path(pid).unlink(missing_ok=True)
        (self.upload_dir / f"{pid}.json").unlink(missing_ok=True)
        return True

    # ---- analyses ----
    def new_analysis_dir(self):
        aid = uuid.uuid4().hex
        path = self.output_dir / aid
        path.mkdir()
        return aid, path

    def analysis_dir(self, aid):
        return self.output_dir / aid if valid_id(aid) else None

    def save_analysis(self, aid, pcap_meta, result):
        summary = dict(id=aid, pcap_id=pcap_meta["id"], pcap_name=pcap_meta["name"], created_at=_now(),
                       packets=result["summary"]["packets"], bytes=result["summary"]["bytes"],
                       risk=result["risk"], findings=len(result["findings"]))
        result = dict(result, id=aid, pcap_id=pcap_meta["id"], pcap_name=pcap_meta["name"],
                      created_at=summary["created_at"])
        d = self.output_dir / aid
        _write_json(d / "result.json", result)
        _write_json(d / "summary.json", summary)
        return summary

    def get_analysis(self, aid):
        d = self.analysis_dir(aid)
        return _read_json(d / "result.json") if d and d.is_dir() else None

    def list_analyses(self):
        items = []
        for d in self.output_dir.iterdir():
            if d.is_dir() and valid_id(d.name):
                s = _read_json(d / "summary.json")
                if s:
                    items.append(s)
        return sorted(items, key=lambda s: s["created_at"], reverse=True)

    def delete_analysis(self, aid):
        d = self.analysis_dir(aid)
        if d and d.is_dir():
            shutil.rmtree(d, ignore_errors=True)

    def _latest_by_pcap(self):
        out = {}
        for s in self.list_analyses():           # newest first
            out.setdefault(s["pcap_id"], dict(id=s["id"], risk=s["risk"], findings=s["findings"],
                                              created_at=s["created_at"]))
        return out

    def _with_latest(self, meta):
        meta["latest_analysis"] = self._latest_by_pcap().get(meta["id"])
        return meta
