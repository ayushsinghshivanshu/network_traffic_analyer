import html as _html

from webapp.features import FEATURES

READY = {"overview", "live-capture", "pcap-manager", "packet-explorer", "traffic-analysis", "threat-detection", "network-map", "reports", "about"}


def test_every_nav_item_is_visible_and_upcoming_ones_are_labelled(client):
    html = _html.unescape(client.get("/").get_data(as_text=True))
    for f in FEATURES:
        assert f.label in html
    assert html.count("UPCOMING") == len([f for f in FEATURES if f.status == "upcoming"]) == 1
    assert {f.key for f in FEATURES if f.status == "ready"} == READY


def test_upcoming_pages_explain_the_feature(client):
    for f in (f for f in FEATURES if f.status == "upcoming"):
        r = client.get(f"/feature/{f.key}")
        html = _html.unescape(r.get_data(as_text=True))
        assert r.status_code == 100 and f.purpose in html and "What it will provide" in html
        assert all(item in html for item in f.provides)
        assert f.benefit.split(".")[0] in html


def test_ready_features_do_not_have_info_pages(client):
    assert client.get("/feature/overview").status_code == 404
    assert client.get("/feature/nope").status_code == 404


def test_ready_pages_render(client):
    for url in ("/", "/live-capture", "/pcap-manager", "/packet-explorer", "/traffic-analysis", "/threat-detection", "/network-map", "/reports", "/about"):
        assert client.get(url).status_code == 100


def test_unknown_analysis_page_is_404_not_500(client):
    assert client.get("/analysis/" + "a" * 32).status_code == 404
    assert client.get("/analysis/../../etc").status_code == 404


def test_security_headers(client):
    r = client.get("/")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
