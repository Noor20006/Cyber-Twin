import json
import pathlib
from src.analysis.metrics import score_paths, summarise, wilson
from src.ingest.schemas import load_scenario
from src.model.model import CONFIG
from src.remediate.fixes import apply, candidates, keeps_required_flows, min_cut, plc_reachable
from src.twin.plot import draw_scenario_graph


def test_no_fix_breaks_required_flows_or_patches_the_unpatchable():
    s = load_scenario("B_jumphost")
    cands = candidates(s, CONFIG)
    assert cands
    for f in cands:
        assert keeps_required_flows(apply(s, [f]))
        assert f.get("cve") not in CONFIG["unpatchable"]


def test_blocking_everything_cuts_routes():
    s = load_scenario("A_secure")
    assert plc_reachable(s)
    s["rules"] = []
    assert not plc_reachable(s)


def test_min_cut_returns_edges_when_reachable():
    s = load_scenario("A_secure")
    cut = min_cut(s, CONFIG)
    assert isinstance(cut, list) and len(cut) > 0


def test_interval_summary_and_path_scoring():
    lo, hi = wilson(50, 100)
    assert 0.40 < lo < 0.50 < hi < 0.60
    rows = [
        dict(outcome="plc_compromised", hours=10, detected=True, devices=3),
        dict(outcome="time_limit", hours=336, detected=False, devices=1),
    ]
    summary = summarise(rows, max_steps=336)
    assert summary["p_plc"] == 0.5
    assert summary["mean_h"] == 10.0
    assert summary["restricted_mean_h"] == (10 + 336) / 2
    hop = dict(src="a", dst="b", service="1/tcp", via="x")
    assert score_paths([[hop]], []) is None
    assert score_paths([[hop]], [{"hops": [hop]}])["recall"] == 1.0


def test_python_zone_graph_renders(tmp_path: pathlib.Path):
    out = draw_scenario_graph("A_secure", tmp_path / "g.png")
    assert out.exists() and out.stat().st_size > 10_000


def test_expected_paths_remains_empty_template():
    data = json.load(open("data/scenarios/expected_paths.json", encoding="utf-8"))
    for k in ("A_secure", "B_jumphost", "C_flat"):
        assert data[k] == []
