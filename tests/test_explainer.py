from src.ingest.schemas import load_scenario
from src.llm.explainer import (
    explain_path_deterministic,
    load_advisory_snippets,
    load_attack_techniques,
)
from src.twin.graph import attack_paths


def test_local_attack_and_advisory_retrieval():
    techs = load_attack_techniques()
    advs = load_advisory_snippets()
    assert "T0866" in techs and "T0886" in techs and "T0855" in techs
    assert "CVE-2021-22681" in advs
    assert "CVE-2022-1161" in advs


def test_deterministic_path_explainer_grounded():
    s = load_scenario("A_secure")
    paths = attack_paths(s)
    assert paths
    text = explain_path_deterministic(paths[0], s["cves"])
    assert "Verified attack path" in text
    assert "PLC-01" in text
