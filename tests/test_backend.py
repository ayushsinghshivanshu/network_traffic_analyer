import contextlib, io, struct
from pathlib import Path

import Analyser
from conftest import H, upload


def direct_stats(path, tmp_path):
    with contextlib.redirect_stdout(io.StringIO()):
        return Analyser.analyze(str(path), str(tmp_path / "direct"), png=False)


# ---------- Phase 2: upload & file management ----------
def test_upload_lists_and_deletes(client, sample_pcap):
    r = upload(client, sample_pcap)
    assert r.status_code == 201
    meta = r.get_json()
    assert meta["name"] == "sample.pcap" and meta["size"] == sample_pcap.stat().st_size
    assert "path" not in str(meta).lower()                       # no server paths leaked
    assert [p["id"] for p in client.get("/api/pcaps").get_json()["pcaps"]] == [meta["id"]]
    assert client.delete(f"/api/pcaps/{meta['id']}", headers=H).status_code == 200
    assert client.get("/api/pcaps").get_json()["pcaps"] == []


def test_rejects_wrong_extension(client, tmp_path):
    f = tmp_path / "evil.exe"; f.write_bytes(b"MZ" + b"\0" * 100)
    r = upload(client, f)
    assert r.status_code == 400 and "accepted" in r.get_json()["error"]


def test_rejects_fake_pcap(client, tmp_path):
    f = tmp_path / "fake.pcap"; f.write_bytes(b"this is not a capture at all, just text" * 5)
    assert upload(client, f).status_code == 400


def test_rejects_tiny_file(client, tmp_path):
    f = tmp_path / "tiny.pcap"; f.write_bytes(b"\xd4\xc3\xb2\xa1")
    assert upload(client, f).status_code == 400


def test_pcapng_gets_helpful_message(client, tmp_path):
    f = tmp_path / "x.pcap"; f.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\0" * 60)
    r = upload(client, f)
    assert r.status_code == 400 and "pcapng" in r.get_json()["error"]


def test_filename_is_sanitised_and_not_used_as_path(client, sample_pcap, app):
    r = upload(client, sample_pcap, name="../../etc/evil name.pcap")
    meta = r.get_json()
    assert r.status_code == 201 and "/" not in meta["name"] and ".." not in meta["name"]
    stored = [p.name for p in Path(app.config["UPLOAD_DIR"]).iterdir()]
    assert all(n.startswith(meta["id"]) for n in stored)          # random id names only


def test_missing_file_field(client):
    assert client.post("/api/pcaps", headers=H, data={}).status_code == 400


# ---------- Phase 3/4: integration with the real engine ----------
def test_analysis_matches_engine_exactly(client, sample_pcap, tmp_path):
    pid = upload(client, sample_pcap).get_json()["id"]
    r = client.post(f"/api/pcaps/{pid}/analyze", headers=H)
    assert r.status_code == 201
    res = client.get(f"/api/analyses/{r.get_json()['id']}").get_json()
    ref = direct_stats(sample_pcap, tmp_path)

    assert res["summary"]["packets"] == ref["packets"] == 3038
    assert res["summary"]["bytes"] == ref["bytes"]
    assert res["risk"] == ref["risk"]
    assert res["findings"] == ref["alerts"]
    assert {p["name"]: p["packets"] for p in res["protocols"]} == ref["apps"]
    assert {p["name"]: p["packets"] for p in res["transport"]} == ref["transport"]
    assert [(x["ip"], x["bytes"]) for x in res["top_sources"]] == [tuple(x) for x in ref["talkers"]]
    assert [(x["ip"], x["bytes"]) for x in res["top_destinations"]] == [tuple(x) for x in ref["dst_talkers"]]
    assert res["sizes"]["min"] == ref["size"]["min"]
    assert sum(res["timeline"]["packets"]) == ref["packets"]
    assert sum(res["severity_counts"].values()) == len(ref["alerts"]) == 7


def test_engine_output_files_are_downloadable(client, sample_pcap):
    pid = upload(client, sample_pcap).get_json()["id"]
    aid = client.post(f"/api/pcaps/{pid}/analyze", headers=H).get_json()["id"]
    csv = client.get(f"/api/analyses/{aid}/files/findings.csv")
    assert csv.status_code == 200 and b"severity,type,mitre" in csv.data
    dash = client.get(f"/api/analyses/{aid}/files/dashboard.html")
    assert dash.status_code == 200 and "sandbox" in dash.headers["Content-Security-Policy"]
    assert client.get(f"/api/analyses/{aid}/files/result.json").status_code == 404     # not whitelisted
    assert client.get(f"/api/analyses/{aid}/files/..%2F..%2Fapp.py").status_code == 404


def test_truncated_capture_is_handled(client, sample_pcap, tmp_path):
    f = tmp_path / "cut.pcap"; f.write_bytes(sample_pcap.read_bytes()[:5000])
    pid = upload(client, f).get_json()["id"]
    r = client.post(f"/api/pcaps/{pid}/analyze", headers=H)
    assert r.status_code in (201, 422)                            # parsed what exists, or clear error
    assert "Traceback" not in r.get_data(as_text=True)


def test_header_only_capture_gives_clear_error(client, tmp_path):
    f = tmp_path / "empty.pcap"; f.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    pid = upload(client, f).get_json()["id"]
    r = client.post(f"/api/pcaps/{pid}/analyze", headers=H)
    assert r.status_code == 422 and "no packets" in r.get_json()["error"].lower()


def test_corrupt_timestamps_do_not_exhaust_memory(client, tmp_path):
    hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt = b"\0" * 60
    rec = lambda ts: struct.pack("<IIII", ts, 0, len(pkt), len(pkt)) + pkt
    f = tmp_path / "bad.pcap"; f.write_bytes(hdr + rec(1_000_000_000) + rec(4_000_000_000))
    pid = upload(client, f).get_json()["id"]
    r = client.post(f"/api/pcaps/{pid}/analyze", headers=H)
    assert r.status_code == 422 and "corrupted" in r.get_json()["error"]


def test_failed_analysis_leaves_no_output_dir(client, app, tmp_path):
    f = tmp_path / "empty.pcap"; f.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    pid = upload(client, f).get_json()["id"]
    client.post(f"/api/pcaps/{pid}/analyze", headers=H)
    assert list(Path(app.config["OUTPUT_DIR"]).iterdir()) == []


def test_delete_removes_analyses(client, sample_pcap):
    pid = upload(client, sample_pcap).get_json()["id"]
    aid = client.post(f"/api/pcaps/{pid}/analyze", headers=H).get_json()["id"]
    client.delete(f"/api/pcaps/{pid}", headers=H)
    assert client.get(f"/api/analyses/{aid}").status_code == 404


def test_latest_analysis_appears_in_pcap_list_and_overview(client, sample_pcap):
    pid = upload(client, sample_pcap).get_json()["id"]
    aid = client.post(f"/api/pcaps/{pid}/analyze", headers=H).get_json()["id"]
    assert client.get("/api/pcaps").get_json()["pcaps"][0]["latest_analysis"]["id"] == aid
    ov = client.get("/api/overview").get_json()
    assert ov["pcap_count"] == 1 and ov["analysis_count"] == 1 and ov["latest"]["id"] == aid


# ---------- security ----------
def test_bad_ids_are_rejected(client):
    for bad in ("..", "abc", "g" * 32, "../../etc/passwd"):
        assert client.post(f"/api/pcaps/{bad}/analyze", headers=H).status_code == 404
        assert client.get(f"/api/analyses/{bad}").status_code == 404


def test_mutations_require_csrf_header(client, sample_pcap):
    with open(sample_pcap, "rb") as f:
        r = client.post("/api/pcaps", data={"file": (f, "a.pcap")}, content_type="multipart/form-data")
    assert r.status_code == 403


def test_access_key_protects_everything(tmp_path, sample_pcap):
    from webapp import create_app
    app = create_app(dict(TESTING=True, UPLOAD_DIR=tmp_path / "u", OUTPUT_DIR=tmp_path / "o", ACCESS_KEY="s3cret"))
    c = app.test_client()
    assert c.get("/api/pcaps").status_code == 401
    assert c.get("/pcap-manager").status_code == 302
    assert c.post("/login", data={"key": "wrong"}).status_code == 200
    assert c.post("/login", data={"key": "s3cret"}).status_code == 302
    assert c.get("/api/pcaps").status_code == 200


def test_upload_size_limit(tmp_path):
    from webapp import create_app
    app = create_app(dict(TESTING=True, UPLOAD_DIR=tmp_path / "u", OUTPUT_DIR=tmp_path / "o", MAX_CONTENT_LENGTH=1000))
    c = app.test_client()
    r = c.post("/api/pcaps", headers=H, data={"file": (io.BytesIO(b"x" * 5000), "a.pcap")},
               content_type="multipart/form-data")
    assert r.status_code == 413 and "too large" in r.get_json()["error"]


# ---------- live capture API contract ----------
def test_live_capture_status_and_interfaces(client, app):
    class FakeCapture:
        def interfaces(self):
            return [{"name": "en0", "description": "Wi-Fi"}]
        def status(self):
            return {"running": False, "interface": None, "elapsed_seconds": 0, "bytes_written": 0}
    app.extensions["live_capture"] = FakeCapture()
    assert client.get("/api/live-capture/interfaces").get_json()["interfaces"][0]["name"] == "en0"
    assert client.get("/api/live-capture/status").get_json()["running"] is False


def test_live_capture_start_and_stop_api(client, app):
    class FakeCapture:
        def start(self, interface):
            assert interface == "en0"
            return {"running": True, "interface": "en0", "elapsed_seconds": 0, "bytes_written": 24}
        def stop(self):
            return {"id": "a" * 32, "name": "live-capture.pcap"}
    app.extensions["live_capture"] = FakeCapture()
    started = client.post("/api/live-capture/start", headers=H, json={"interface": "en0"})
    stopped = client.post("/api/live-capture/stop", headers=H)
    assert started.status_code == 201 and started.get_json()["running"] is True
    assert stopped.status_code == 201 and stopped.get_json()["pcap"]["name"] == "live-capture.pcap"
