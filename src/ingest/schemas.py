"""Validated row types and a loader that also checks cross-references."""
import csv, ipaddress, pathlib
from typing import Literal
from pydantic import BaseModel, Field, field_validator, model_validator

Protocol = Literal["tcp", "udp", "any"]

class Asset(BaseModel):
    device_id: str; hostname: str; ip: str
    zone: Literal["Enterprise", "DMZ", "OT Control", "Field"]
    subnet: str
    device_type: Literal["workstation", "server", "firewall", "hmi", "plc"]
    os: str; services: list[str]; installed_cves: list[str]
    is_crown_jewel: bool
    criticality: int = Field(ge=1, le=5)
    user_role: Literal["", "office", "it_admin", "ot_engineer"] = ""

    @field_validator("services", "installed_cves", mode="before")
    @classmethod
    def split(cls, v):
        return [x for x in v.split(";") if x] if isinstance(v, str) else v

    @model_validator(mode="after")
    def ip_in_subnet(self):
        if ipaddress.ip_address(self.ip) not in ipaddress.ip_network(self.subnet):
            raise ValueError(f"{self.device_id}: ip outside subnet")
        return self

class Rule(BaseModel):
    rule_id: str; order: int; source: str; destination: str
    protocol: Protocol; port: str; action: Literal["allow", "deny"]

class CVE(BaseModel):
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    description: str
    attack_vector: Literal["network", "adjacent", "local", "physical"]
    privileges_required: Literal["none", "user", "admin"]
    user_interaction: Literal["none", "required"]
    exploitability_score: float = Field(ge=0, le=3.9)
    privilege_gained: Literal["user", "admin", "device_control", "credential_read"]
    in_kev: bool; source_url: str; cvss_vector: str; score_source: str

class PortMap(BaseModel):
    cve_id: str; port: int; protocol: Protocol; justification: str

class Credential(BaseModel):
    account: str; known_on_device: str; can_log_into: str; service: str

class Flow(BaseModel):
    flow_id: str; source: str; destination: str; protocol: Protocol; port: int; reason: str

def read(path, model):
    with open(path, newline="", encoding="utf-8") as f:
        return [model(**row) for row in csv.DictReader(f)]

def load_scenario(name, root="data"):
    d, p = pathlib.Path(root) / "scenarios" / name, pathlib.Path(root) / "processed"
    s = {"assets": {a.device_id: a for a in read(d / "assets.csv", Asset)},
         "rules": read(d / "firewall_rules.csv", Rule),
         "credentials": read(d / "credentials.csv", Credential),
         "flows": read(d / "required_flows.csv", Flow),
         "cves": {c.cve_id: c for c in read(p / "cves.csv", CVE)},
         "ports": read(p / "cve_port_map.csv", PortMap)}
    for a in s["assets"].values():
        if set(a.installed_cves) - set(s["cves"]):
            raise ValueError(f"{a.device_id}: unknown CVE")
        for m in s["ports"]:
            if m.cve_id in a.installed_cves and f"{m.port}/{m.protocol}" not in a.services:
                raise ValueError(f"{a.device_id}: {m.cve_id} needs service {m.port}")
    for c in s["credentials"]:
        if c.known_on_device not in s["assets"] or c.service not in s["assets"][c.can_log_into].services:
            raise ValueError(f"bad credential {c}")
    return s
