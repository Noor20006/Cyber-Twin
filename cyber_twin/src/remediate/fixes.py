"""Candidate fixes, required-flow safety check, exact reachability, and weighted min-cut."""
from itertools import combinations
import networkx as nx

from src.ingest.schemas import Rule
from src.twin.firewall import is_allowed
from src.twin.graph import accounts_on, attack_paths, build_graph, moves, phish_cves


def _clone_site(s):
    """Cheap shallow copy that isolates assets (and their CVE lists) and firewall rules."""
    return {
        "assets": {k: v.model_copy(update={"installed_cves": list(v.installed_cves)}) for k, v in s["assets"].items()},
        "rules": list(s["rules"]),
        "credentials": s["credentials"],
        "flows": s["flows"],
        "cves": s["cves"],
        "ports": s["ports"],
    }


def apply(s, fixes):
    """Return a new scenario dict with the given list of fix dicts applied."""
    out = _clone_site(s)
    for n, f in enumerate(fixes):
        if f["type"] == "patch":
            cves = out["assets"][f["device"]].installed_cves
            if f["cve"] in cves:
                cves.remove(f["cve"])
        elif f["type"] == "remove_rule":
            out["rules"] = [r for r in out["rules"] if r.rule_id != f["rule"]]
        elif f["type"] == "block":
            out["rules"].append(Rule(
                rule_id=f"FIX{n}",
                order=-100 + n,
                source=f["source"],
                destination=f["dest"],
                protocol=f["proto"],
                port=f["port"],
                action="deny",
            ))
        else:
            raise ValueError(f"Unknown fix type: {f['type']}")
    return out


def keeps_required_flows(s):
    """True only if every flow in required_flows.csv remains allowed."""
    return all(
        is_allowed(s["rules"], s["assets"][f.source], s["assets"][f.destination], f.port, f.protocol)[0]
        for f in s["flows"]
    )


def plc_reachable(s, g=None):
    """Exact reachability check (no hop limit): expand footholds from phishable PCs to fixed point."""
    g = g if g is not None else build_graph(s)
    held = {d for d in s["assets"] if phish_cves(s, d)}
    while True:
        acc = accounts_on(s, held)
        new = {m[0] for x in held for m in moves(s, g, x, acc)} - held
        if not new:
            return any(s["assets"][d].is_crown_jewel for d in held)
        held |= new


def candidates(s, cfg):
    """Enumerate safe candidate patches, rule removals, and targeted deny rules."""
    out, cost, seen = [], cfg["fix_cost"], set()
    unpatchable = set(cfg.get("unpatchable", []))
    for d, a in s["assets"].items():
        for c in a.installed_cves:
            if c not in unpatchable:
                ot = a.zone in ("OT Control", "Field")
                out.append(dict(
                    type="patch", device=d, cve=c,
                    label=f"Patch {c} on {d}",
                    cost=cost["patch_ot" if ot else "patch_it"],
                ))
    for r in s["rules"]:
        if r.action == "allow":
            out.append(dict(
                type="remove_rule", rule=r.rule_id,
                cost=cost["firewall"],
                label=f"Remove rule {r.rule_id} ({r.source} -> {r.destination}, {r.protocol}/{r.port})",
            ))
    for p in attack_paths(s):
        for h in p[1:]:
            a, b = s["assets"][h["src"]], s["assets"][h["dst"]]
            port, proto = h["service"].split("/")
            key = (a.subnet, h["dst"], port, proto)
            if a.subnet != b.subnet and key not in seen:
                seen.add(key)
                out.append(dict(
                    type="block", source=a.subnet, dest=b.ip + "/32", port=port, proto=proto,
                    cost=cost["firewall"],
                    label=f"Block {a.subnet} -> {h['dst']} ({proto}/{port})",
                ))
    return [f for f in out if keeps_required_flows(apply(s, [f]))]


def min_cut(s, cfg):
    """Weighted minimum cut suggestion across discovered attack paths (first heuristic only)."""
    g = nx.DiGraph()
    goal = next(d for d, a in s["assets"].items() if a.is_crown_jewel)
    for p in attack_paths(s):
        for h in p:
            x = "internet" if h["kind"] == "phishing" else h["src"]
            same = x != "internet" and s["assets"][x].subnet == s["assets"][h["dst"]].subnet
            cap = cfg["fix_cost"]["patch_it"] if same or x == "internet" else cfg["fix_cost"]["firewall"]
            g.add_edge(x, h["dst"], capacity=cap)
    if goal not in g or "internet" not in g:
        return []
    _, (left, right) = nx.minimum_cut(g, "internet", goal)
    return sorted(f"{a}->{b}" for a, b in g.edges if a in left and b in right)


def cut_set(s, cands, max_size=3):
    """Smallest verified fix combination (up to max_size) cutting all PLC paths safely.

    Checks k=1 over all safe candidates, then k>=2 over candidates that actually reduce
    attack_paths(s), keeping runtime under ~1s per scenario.
    """
    base_p = len(attack_paths(s))
    reducers = []
    for f in cands:
        s2 = apply(s, [f])
        if not keeps_required_flows(s2):
            continue
        p2 = len(attack_paths(s2))
        if p2 == 0 and not plc_reachable(s2):
            return [f]
        if p2 < base_p:
            reducers.append((p2, f["cost"], f))
    reducers.sort(key=lambda x: (x[0], x[1]))
    pool = [x[2] for x in reducers[:14]]

    for k in range(2, max_size + 1):
        found = []
        for combo in combinations(pool, k):
            s2 = apply(s, combo)
            if not keeps_required_flows(s2):
                continue
            if not plc_reachable(s2):
                found.append(combo)
        if found:
            return list(min(found, key=lambda c: sum(f["cost"] for f in c)))
    return None


def best_combo(s, cands, max_k=2):
    """Return the lowest-remaining-path safe combination of 2 fixes (greedy fallback)."""
    base_p = len(attack_paths(s))
    reducers = []
    for f in cands:
        s2 = apply(s, [f])
        if keeps_required_flows(s2):
            p2 = len(attack_paths(s2))
            if p2 < base_p:
                reducers.append((p2, f["cost"], f))
    reducers.sort(key=lambda x: (x[0], x[1]))
    if not reducers:
        return None
    chosen = [reducers[0][2]]
    cur_s = apply(s, chosen)
    cur_p = reducers[0][0]
    for _ in range(max_k - 1):
        best = None
        for _, _, f in reducers[1:]:
            if f in chosen:
                continue
            s2 = apply(cur_s, [f])
            if not keeps_required_flows(s2):
                continue
            p2 = len(attack_paths(s2))
            if p2 < cur_p and (best is None or (p2, f["cost"]) < (best[0], best[1])):
                best = (p2, f["cost"], f, s2)
        if best is None:
            break
        cur_p, _, f, cur_s = best
        chosen.append(f)
    return chosen if len(chosen) >= 2 else None
