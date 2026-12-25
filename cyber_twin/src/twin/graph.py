"""Digital twin: reachability graph, movement rules and deterministic attack paths."""
import networkx as nx
from src.twin.firewall import is_allowed

ZONES = ["Enterprise", "DMZ", "OT Control", "Field"]

def build_graph(s):
    """Edge X->Y holds every service of Y that X may reach: {service: rule_id}."""
    g = nx.DiGraph()
    g.add_nodes_from(s["assets"])
    for x, a in s["assets"].items():
        for y, b in s["assets"].items():
            ok = {}
            for svc in b.services:
                port, proto = svc.split("/")
                allowed, why = is_allowed(s["rules"], a, b, int(port), proto)
                if x != y and allowed:
                    ok[svc] = why
            if ok:
                g.add_edge(x, y, services=ok)
    return g

def phish_cves(s, d):
    a = s["assets"][d]
    return [c for c in a.installed_cves if s["cves"][c].user_interaction == "required"] if a.user_role else []

def accounts_on(s, devices):
    return {c.account for c in s["credentials"] if c.known_on_device in devices}

def moves(s, g, x, accounts, patched=frozenset()):
    """All valid ways from controlled device x: (target, service, kind, via).
    A stolen account counts as the 'user' privilege some CVEs need (simplification)."""
    out = []
    for y in g.successors(x):
        for svc in g[x][y]["services"]:
            for m in s["ports"]:
                if f"{m.port}/{m.protocol}" != svc or m.cve_id not in s["assets"][y].installed_cves:
                    continue
                c = s["cves"][m.cve_id]
                met = c.privileges_required == "none" or (c.privileges_required == "user" and accounts)
                if (y, m.cve_id) not in patched and c.user_interaction == "none" and met:
                    out.append((y, svc, "exploit", m.cve_id))
            for c in s["credentials"]:
                if c.can_log_into == y and c.service == svc and c.account in accounts:
                    out.append((y, svc, "login", c.account))
    return out

def technique(s, y, kind):
    """ATT&CK for ICS tags, only for OT targets. IT hops stay untagged."""
    if s["assets"][y].zone not in ("OT Control", "Field"):
        return ""
    return "T0866" if kind == "exploit" else "T0886"

def attack_paths(s, g=None, max_hops=6):
    """Every MINIMAL path from a phishable PC to the crown jewel: no device repeats and
    no hop goes to a device that an earlier step could already have reached."""
    g = g or build_graph(s)
    goal = next(d for d, a in s["assets"].items() if a.is_crown_jewel)
    paths = []

    def walk(here, held, seen_targets, hops):
        if here == goal:
            paths.append(hops)
            return
        if len(hops) > max_hops:
            return
        acc = accounts_on(s, held)
        options = moves(s, g, here, acc)
        reach = seen_targets | {o[0] for o in options}
        for y, svc, kind, via in options:
            if y not in held and y not in seen_targets:
                walk(y, held | {y}, reach, hops + [dict(src=here, dst=y, service=svc, kind=kind,
                                                        via=via, technique=technique(s, y, kind))])

    for d in s["assets"]:
        for cve in phish_cves(s, d):
            walk(d, {d}, set(), [dict(src="internet", dst=d, service="", kind="phishing",
                                      via=cve, technique="")])
    return sorted(paths, key=len)
