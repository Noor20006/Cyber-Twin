import json
from types import SimpleNamespace as NS
import pytest
from src.ingest.schemas import Rule, load_scenario
from src.twin.firewall import is_allowed

SCENARIOS = ["A_secure", "B_jumphost", "C_flat"]
A = NS(ip="10.0.1.5", subnet="10.0.1.0/24")
B = NS(ip="10.0.2.5", subnet="10.0.2.0/24")

def rule(order, action, port="445"):
    return Rule(rule_id=f"R{order}", order=order, source="any", destination="any", protocol="tcp", port=port, action=action)

def test_first_match_wins():
    assert is_allowed([rule(2, "allow"), rule(1, "deny")], A, B, 445) == (False, "R1")

def test_default_deny_and_blocked_port():
    assert is_allowed([], A, B, 445) == (False, "default-deny")
    assert is_allowed([rule(1, "allow")], A, B, 3389)[0] is False

def test_same_subnet_bypasses_firewall():
    assert is_allowed([rule(1, "deny")], A, A, 445)[0]

@pytest.mark.parametrize("name", SCENARIOS)
def test_scenario_is_valid_and_keeps_required_flows(name):
    s = load_scenario(name)
    assert 25 <= len(s["assets"]) <= 35
    assert sum(a.is_crown_jewel for a in s["assets"].values()) == 1
    for f in s["flows"]:
        src, dst = s["assets"][f.source], s["assets"][f.destination]
        assert is_allowed(s["rules"], src, dst, f.port)[0], f.flow_id
        assert f"{f.port}/{f.protocol}" in dst.services, f.flow_id

def test_expected_paths_left_empty():
    d = json.load(open("data/scenarios/expected_paths.json"))
    assert all(d[n] == [] for n in SCENARIOS)
