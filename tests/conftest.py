import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import Analyser                       # noqa: E402
from webapp import create_app          # noqa: E402

H = {"X-Requested-With": "NTA"}


@pytest.fixture(scope="session")
def sample_pcap(tmp_path_factory):
    path = tmp_path_factory.mktemp("sample") / "sample.pcap"
    Analyser.make_sample(str(path))
    return path


@pytest.fixture()
def app(tmp_path):
    return create_app(dict(TESTING=True, UPLOAD_DIR=tmp_path / "up", OUTPUT_DIR=tmp_path / "out"))


@pytest.fixture()
def client(app):
    return app.test_client()


def upload(client, path, name=None):
    with open(path, "rb") as f:
        return client.post("/api/pcaps", data={"file": (f, name or Path(path).name)},
                           headers=H, content_type="multipart/form-data")
