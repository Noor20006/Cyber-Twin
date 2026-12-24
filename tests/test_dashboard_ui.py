"""Tests for the offline graph and path-walkthrough presentation helpers."""
from app.ui.shared import make_network_figure, path_walker_html, route_checks
from src.ingest.schemas import load_scenario
from src.twin.graph import attack_paths, build_graph


def test_network_figure_contains_every_scenario_device():
    site = load_scenario("A_secure")
    graph = build_graph(site)

    figure = make_network_figure(site, graph)

    assert len(figure.data) == 2
    assert set(figure.data[1].text) == set(site["assets"])
    assert len(figure.data[0].x) == graph.number_of_edges() * 3


def test_path_walker_uses_real_route_hops_and_controls():
    site = load_scenario("A_secure")
    path = attack_paths(site, build_graph(site))[0]

    html = path_walker_html(path, site)

    assert "Play route" in html
    assert "Pause" in html
    assert "Previous hop" in html
    assert "MODELED ROUTE" in html
    for hop in path:
        assert hop["dst"] in html
        assert hop["via"] in html
    assert "not a live attack" in html


def test_route_checks_explain_satisfied_move_prerequisites():
    site = load_scenario("A_secure")
    graph = build_graph(site)
    routes = attack_paths(site, graph)
    path = next(route for route in routes if any(hop["kind"] == "login" for hop in route))

    checks = route_checks(path, site, graph)

    assert all(step["all_passed"] for step in checks)
    labels = {check["check"] for step in checks for check in step["checks"]}
    assert "Firewall/service reachability" in labels
    assert "Credential is known on a reached device" in labels
    assert "Vulnerability installed on target" in labels
    assert "Industrial controller service is mapped" in labels
