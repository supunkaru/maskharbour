import pytest

from maskharbour.config import Settings
from maskharbour.engine import Shield


@pytest.fixture
def make(tmp_path):
    def _make(**kw):
        kw.setdefault("ner", "off")
        kw.setdefault("internal_domains", ["acme.example"])
        kw.setdefault("data_dir", str(tmp_path / "data"))
        return Shield(Settings(**kw))

    return _make


@pytest.fixture
def shield(make):
    return make()
