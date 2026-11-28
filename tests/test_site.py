import importlib.util
import json
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("build_site", Path("scripts/build_site.py"))
build_site = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_site)


def test_site_data_is_complete_and_clean(tmp_path, monkeypatch):
    out = tmp_path / "results.json"
    monkeypatch.setattr(build_site, "OUT", out)
    build_site.build()
    data = json.loads(out.read_text())
    assert set(data["configs"]) == {"none", "g1", "g2", "g3", "g4", "g5", "g6", "g7", "all"}
    assert data["counts"] == {"main": 58, "holdout": 20, "benign": 20}
    assert sum(c["main_total"] for c in data["categories"]) == 58


def test_site_build_refuses_to_publish_a_leak(tmp_path, monkeypatch):
    original = build_site.load

    def leaky(path):
        result = original(path)
        if path == "results/ablation_summary.json":
            result["model"] = "hx_live_CANARY_5e1c0a9b"
        return result

    monkeypatch.setattr(build_site, "load", leaky)
    monkeypatch.setattr(build_site, "OUT", tmp_path / "results.json")
    with pytest.raises(SystemExit):
        build_site.build()
    assert not (tmp_path / "results.json").exists()
