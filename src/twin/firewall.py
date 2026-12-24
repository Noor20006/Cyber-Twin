"""Firewall logic: same subnet bypasses the firewall, first match wins, default deny."""
from functools import lru_cache
import ipaddress

@lru_cache(maxsize=256)
def _ip(addr):
    return ipaddress.ip_address(addr)

@lru_cache(maxsize=256)
def _net(cidr):
    return ipaddress.ip_network(cidr)

def matches(cidr, ip):
    return cidr == "any" or _ip(ip) in _net(cidr)

def is_allowed(rules, src, dst, port, protocol="tcp"):
    """src and dst are Asset objects. Returns (allowed, rule_id or reason)."""
    if src.subnet == dst.subnet:
        return True, "same-subnet"
    for r in sorted(rules, key=lambda r: r.order):
        if (matches(r.source, src.ip) and matches(r.destination, dst.ip)
                and r.protocol in ("any", protocol) and r.port in ("any", str(port))):
            return r.action == "allow", r.rule_id
    return False, "default-deny"
