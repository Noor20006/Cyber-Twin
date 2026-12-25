from src.llm import explainer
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


def test_local_llm_wrapper_only_sends_verified_route_facts(monkeypatch):
    captured = {}

    def fake_ollama(prompt, model, endpoint):
        captured.update(prompt=prompt, model=model, endpoint=endpoint)
        return "This is a synthetic modeled route.", True

    monkeypatch.setattr(explainer, "explain_with_ollama", fake_ollama)
    hops = [{"src": "internet", "dst": "WS-01", "kind": "phish", "via": "CVE-TEST", "service": ""}]

    summary, used_local_model = explainer.explain_path_with_ollama(
        hops, cves_meta={}, techniques={}, advisories={}, model="local-test"
    )

    assert used_local_model
    assert summary == "This is a synthetic modeled route."
    assert captured["model"] == "local-test"
    assert "internet -> WS-01" in captured["prompt"]
    assert "Do not give commands" in captured["prompt"]
    assert "VERIFIED ROUTE FACTS" in captured["prompt"]
