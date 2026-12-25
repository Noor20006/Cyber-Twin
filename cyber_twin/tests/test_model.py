import copy, pytest
from src.ingest.schemas import load_scenario
from src.model.model import CONFIG, CyberTwin
from src.twin.graph import accounts_on, attack_paths, build_graph, moves

def cfg(**att):
    c = copy.deepcopy(CONFIG); c["attacker"].update(att); return c

def test_missing_privilege_blocks_exploit():
    s = load_scenario("C_flat"); g = build_graph(s)
    assert not any(m[3] == "CVE-2017-0144" for m in moves(s, g, "WS-01", set()))
    assert any(m[3] == "CVE-2017-0144" for m in moves(s, g, "WS-01", {"office_user"}))

def test_patching_removes_the_move():
    s = load_scenario("C_flat"); g = build_graph(s)
    fixed = {("PLC-01", "CVE-2021-22681"), ("PLC-01", "CVE-2022-1161")}
    assert any(m[0] == "PLC-01" for m in moves(s, g, "WS-01", set()))
    assert not any(m[0] == "PLC-01" for m in moves(s, g, "WS-01", set(), fixed))

def test_isolated_device_is_never_attacked():
    m = CyberTwin("C_flat", 1)
    for d in m.devices.values():
        d.isolated = d.asset.zone != "Enterprise"
    m.run()
    assert all(d.asset.zone == "Enterprise" for d in m.devices.values() if d.compromised)

def test_seed_reproducible():
    assert CyberTwin("B_jumphost", 5).run().events == CyberTwin("B_jumphost", 5).run().events

def test_model_loads_project_files_outside_working_directory(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    model = CyberTwin("A_secure", 1)
    assert model.devices

def test_zero_skill_means_nothing_succeeds():
    m = CyberTwin("C_flat", 2, cfg(skill=0)).run()
    assert not any(d.compromised for d in m.devices.values())

def test_blocked_boundary_means_no_path():
    s = load_scenario("A_secure"); s["rules"] = []
    assert attack_paths(s) == []

@pytest.mark.parametrize("strategy", ["utility", "random", "greedy"])
def test_strategies_finish(strategy):
    m = CyberTwin("B_jumphost", 3, cfg(strategy=strategy)).run()
    assert m.outcome != "running" and m.hour <= 336
