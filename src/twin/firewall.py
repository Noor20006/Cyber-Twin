"""Firewall logic: same subnet bypasses the firewall, first match wins, default deny."""
import ipaddress

def matches(cidr, ip):
    return cidr == "any" or ipaddress.ip_address(ip) in ipaddress.ip_network(cidr)

def is_allowed(rules, src, dst, port, protocol="tcp"):
    """src and dst are Asset objects. Returns (allowed, rule_id or reason)."""
    if src.subnet == dst.subnet:
        return True, "same-subnet"
    for r in sorted(rules, key=lambda r: r.order):
        if (matches(r.source, src.ip) and matches(r.destination, dst.ip)
                and r.protocol in ("any", protocol) and r.port in ("any", str(port))):
            return r.action == "allow", r.rule_id
    return False, "default-deny"
