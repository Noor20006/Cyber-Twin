"""Export full twin graph, attack paths, runs, experiment results, and remediations
into the standalone offline SOC console HTML.

Usage:
    python -m src.model.export app/dashboard.html
"""
import json
import pathlib
import sys

from src.ingest.schemas import load_scenario
from src.llm.explainer import load_advisory_snippets, load_attack_techniques
from src.model.model import CONFIG, CyberTwin
from src.twin.firewall import is_allowed
from src.twin.graph import attack_paths, build_graph

SCENARIOS = ["A_secure", "B_jumphost", "C_flat"]


def _interesting_blocked_links(site):
    """Collect a curated sample of cross-subnet blocked links (important ports only)
    so the UI can display dashed grey blocked traffic without turning into a hairball."""
    out = []
    seen = set()
    key_ports = {445, 3389, 44818, 502, 1234, 8080, 443}
    assets = list(site["assets"].values())
    for a in assets:
        # Pick representative sources per zone to keep map crisp
        if a.device_id not in {"WS-01", "WS-IT", "WS-OTE", "FS-01", "WEB-01", "FW-01", "JUMP-01", "EWS-01", "HMI-01"}:
            continue
        for b in assets:
            if a.subnet == b.subnet or a.device_id == b.device_id:
                continue
            for svc in b.services:
                port, proto = svc.split("/")
                if int(port) not in key_ports:
                    continue
                allowed, why = is_allowed(site["rules"], a, b, int(port), proto)
                if not allowed and (a.device_id, b.device_id) not in seen:
                    seen.add((a.device_id, b.device_id))
                    out.append({"src": a.device_id, "dst": b.device_id, "service": svc, "rule": why})
                    break
    return out[:28]


def _pick_representative_paths(paths, max_paths=30):
    """Return all short paths plus diverse longer paths, deduplicated by device sequence."""
    seen_seqs = set()
    chosen = []
    for p in paths:
        seq = tuple(h["dst"] for h in p)
        if seq in seen_seqs:
            continue
        seen_seqs.add(seq)
        chosen.append(p)
        if len(chosen) >= max_paths:
            break
    return chosen


def _path_summary(path, site, cfg):
    """Compute detection probability along a path assuming independent detection per hop."""
    detect_map = cfg["defender"]["detect"]
    stealth = cfg["attacker"]["stealth"]
    surv = 1.0
    enriched_hops = []
    g_cache = None
    for h in path:
        dst_zone = site["assets"][h["dst"]].zone
        p_det = round(detect_map[dst_zone] * (1 - stealth / 2), 4)
        surv *= (1 - p_det)
        rule = "internet"
        if h["src"] != "internet" and h["service"]:
            port, proto = h["service"].split("/")
            _, rule = is_allowed(site["rules"], site["assets"][h["src"]], site["assets"][h["dst"]], int(port), proto)
        enriched_hops.append({
            **h,
            "zone": dst_zone,
            "rule": rule,
            "p_detect": p_det,
            "cum_detect": round(1 - surv, 4),
        })
    entry = path[0]["dst"]
    uses_vpn = any(h["dst"] == "FW-01" or h["via"] == "vpn_user" for h in path)
    uses_jump = any(h["dst"] == "JUMP-01" for h in path)
    direct = len(path) <= 3 and not uses_jump
    tag = "VPN bypass" if uses_vpn else ("Jump host" if uses_jump else ("Direct" if direct else "Lateral"))
    return {
        "entry": entry,
        "length": len(path),
        "tag": tag,
        "cum_detect": round(1 - surv, 4),
        "hops": enriched_hops,
    }


def build_payload(runs_per_scenario=10):
    results_path = pathlib.Path("experiments/results/results.json")
    exp_results = json.loads(results_path.read_text(encoding="utf-8")) if results_path.exists() else {}
    techniques = load_attack_techniques()
    advisories = load_advisory_snippets()

    # Slim technique dict to only used/relevant ICS techniques
    keep_tech = {k: v for k, v in techniques.items() if k in {"T0866", "T0886", "T0855", "T0859", "T0843", "T0836"}}

    payload = {
        "config": CONFIG,
        "techniques": keep_tech,
        "advisories": advisories,
        "cves": {},
        "scenarios": {},
        "experiments": exp_results,
    }

    for name in SCENARIOS:
        site = load_scenario(name)
        g = build_graph(site)

        if not payload["cves"]:
            for cid, c in site["cves"].items():
                payload["cves"][cid] = c.model_dump()

        nodes = [a.model_dump() for a in site["assets"].values()]
        edges = []
        for u, v, data in g.edges(data=True):
            same = site["assets"][u].subnet == site["assets"][v].subnet
            edges.append({"src": u, "dst": v, "services": data["services"], "same_subnet": same})

        all_paths = attack_paths(site, g)
        picked = _pick_representative_paths(all_paths, max_paths=36)
        enriched_paths = [_path_summary(p, site, CONFIG) for p in picked]

        runs = []
        for seed in range(1, runs_per_scenario + 1):
            m = CyberTwin(site, seed, CONFIG, g).run()
            runs.append({
                "seed": seed,
                "outcome": m.outcome,
                "hours": m.hour,
                "detections": m.defender.detections,
                "compromised_count": sum(d.compromised for d in m.devices.values()),
                "events": m.events,
            })

        # Add minimal ranking/fix data from experiments if present
        exp_sc = exp_results.get(name, {})
        payload["scenarios"][name] = {
            "nodes": nodes,
            "edges": edges,
            "blocked": _interesting_blocked_links(site),
            "rules": [r.model_dump() for r in sorted(site["rules"], key=lambda r: r.order)],
            "flows": [f.model_dump() for f in site["flows"]],
            "credentials": [c.model_dump() for c in site["credentials"]],
            "total_paths": len(all_paths),
            "paths": enriched_paths,
            "runs": runs,
            "exp_summary": exp_sc.get("base"),
            "ranking": exp_sc.get("ranking"),
            "sensitivity": exp_sc.get("sensitivity", []),
            "budget": exp_sc.get("budget", []),
            "strategies": exp_sc.get("strategies", {}),
            "times": exp_sc.get("times", []),
        }
    return payload


def export_html(out_path="app/dashboard.html", template_path="app/dashboard_template.html"):
    payload = build_payload()
    tpl = pathlib.Path(template_path).read_text(encoding="utf-8")
    data_js = "window.CYBER_TWIN_DATA = " + json.dumps(payload, separators=(",", ":")) + ";"
    html = tpl.replace("/*__DATA_PLACEHOLDER__*/", data_js)
    out = pathlib.Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    print(f"exported {out} ({out.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    export_html(sys.argv[1] if len(sys.argv) > 1 else "app/dashboard.html")
