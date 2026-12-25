"""Write the SYNTHETIC factory data. Scenarios differ ONLY in firewall rules,
so any change in risk comes from segmentation. Run: python -m src.ingest.make_scenarios"""
import csv, json, pathlib

NET = {"ent": ("Enterprise", "10.0.10"), "srv": ("Enterprise", "10.0.20"), "dmz": ("DMZ", "10.0.50"),
       "ot": ("OT Control", "10.10.10"), "field": ("Field", "10.10.20")}
W10, WS = "Windows 10 1809 (unpatched)", "Windows Server 2019 (unpatched)"
OFFICE = "CVE-2017-11882", "CVE-2023-38831"
# id, hostname, net, type, os, services, cves, user_role, crown, criticality
DEVICES = [
 *[(f"WS-{i:02}", f"office-pc-{i}", "ent", "workstation", W10, "3389/tcp" if i < 3 else "",
    OFFICE[(i - 1) % 2], "office", 0, 1) for i in range(1, 8)],
 ("WS-IT", "it-admin-pc", "ent", "workstation", W10, "3389/tcp", OFFICE[0], "it_admin", 0, 3),
 ("WS-OTE", "ot-engineer-pc", "ent", "workstation", W10, "3389/tcp", OFFICE[1], "ot_engineer", 0, 3),
 ("DC-01", "domain-controller", "srv", "server", WS, "445/tcp;3389/tcp", "", "", 0, 5),
 ("FS-01", "file-server", "srv", "server", "Windows Server 2008 R2 SP1", "445/tcp", "CVE-2017-0144", "", 0, 3),
 ("PRN-01", "print-server", "srv", "server", WS, "445/tcp", "CVE-2021-34527", "", 0, 2),
 ("ERP-01", "erp-server", "srv", "server", "Linux", "443/tcp", "", "", 0, 3),
 ("FW-01", "plant-firewall", "dmz", "firewall", "FortiOS 6.0.4", "443/tcp", "CVE-2018-13379", "", 0, 5),
 ("WEB-01", "reporting-portal", "dmz", "server", "Linux, Log4j 2.14.1", "8080/tcp", "CVE-2021-44228", "", 0, 2),
 ("HDMZ-01", "historian-mirror", "dmz", "server", WS, "443/tcp;5450/tcp", "", "", 0, 3),
 ("JUMP-01", "ot-jump-host", "dmz", "server", WS, "3389/tcp", "", "", 0, 4),
 ("PATCH-01", "patch-server", "dmz", "server", WS, "8530/tcp", "", "", 0, 2),
 ("EWS-01", "engineering-ws", "ot", "workstation", "Windows 7 SP1", "3389/tcp;445/tcp", "CVE-2019-0708", "", 0, 5),
 ("SCADA-01", "scada-server", "ot", "server", WS, "3389/tcp", "", "", 0, 5),
 ("HIST-01", "ot-historian", "ot", "server", "Windows Server 2008 R2 SP1", "445/tcp;5450/tcp", "CVE-2017-0144", "", 0, 3),
 ("HMI-01", "line1-hmi", "ot", "hmi", "Windows 7 SP1, InduSoft Web Studio 8.1", "1234/tcp;3389/tcp", "CVE-2018-8840;CVE-2019-0708", "", 0, 4),
 ("HMI-02", "line2-hmi", "ot", "hmi", "InduSoft Web Studio 8.1", "1234/tcp", "CVE-2018-8840", "", 0, 4),
 ("PLC-01", "reactor-plc", "field", "plc", "CompactLogix 5380", "44818/tcp", "CVE-2021-22681;CVE-2022-1161", "", 1, 5),
 ("PLC-02", "mixer-plc", "field", "plc", "CompactLogix 5370", "44818/tcp", "CVE-2021-22681", "", 0, 4),
 ("PLC-03", "packing-plc", "field", "plc", "ControlLogix with 1756-EN2T 5.008", "44818/tcp", "CVE-2023-3595", "", 0, 4),
 ("IO-01", "remote-io-gateway", "field", "server", "Embedded", "502/tcp", "", "", 0, 3),
]
CREDS = [("office_user", "WS-01", "WS-02", "3389/tcp"), ("it_admin", "WS-IT", "DC-01", "3389/tcp"),
 ("it_admin", "WS-IT", "JUMP-01", "3389/tcp"), ("ot_engineer", "WS-OTE", "JUMP-01", "3389/tcp"),
 ("ot_operator", "JUMP-01", "EWS-01", "3389/tcp"), ("ot_operator", "JUMP-01", "SCADA-01", "3389/tcp"),
 ("vpn_user", "FW-01", "JUMP-01", "3389/tcp"), ("hmi_maint", "EWS-01", "HMI-01", "3389/tcp")]
# source device, destination device, port, reason
REQUIRED = [("HMI-01", "PLC-01", 44818, "operator control"), ("HMI-02", "PLC-02", 44818, "operator control"),
 ("SCADA-01", "PLC-03", 44818, "supervision"), ("SCADA-01", "IO-01", 502, "I/O polling"),
 ("EWS-01", "PLC-01", 44818, "engineering changes"), ("HIST-01", "HDMZ-01", 5450, "data replication"),
 ("WS-01", "HDMZ-01", 443, "production reports"), ("WS-OTE", "JUMP-01", 3389, "remote engineering"),
 ("JUMP-01", "EWS-01", 3389, "remote engineering")]

def ips():
    count, out = {}, {}
    for d in DEVICES:
        count[d[2]] = count.get(d[2], 9) + 1
        out[d[0]] = f"{NET[d[2]][1]}.{count[d[2]]}"
    return out

def rules(scenario):
    ip = ips()
    sub = {k: v[1] + ".0/24" for k, v in NET.items()}
    host = lambda d: ip[d] + "/32"
    base = [(sub["ent"], sub["srv"], "any", "allow"), (sub["ent"], host("HDMZ-01"), 443, "allow"),
        (sub["ent"], host("WEB-01"), 8080, "allow"), (sub["ent"], host("FW-01"), 443, "allow"),
        (host("WS-OTE"), host("JUMP-01"), 3389, "allow"), (host("WS-IT"), host("JUMP-01"), 3389, "allow"),
        (host("JUMP-01"), host("EWS-01"), 3389, "allow"), (host("JUMP-01"), host("SCADA-01"), 3389, "allow"),
        (host("FW-01"), host("JUMP-01"), 3389, "allow"), (host("HIST-01"), host("HDMZ-01"), 5450, "allow"),
        (sub["ot"], sub["field"], 44818, "allow"), (host("SCADA-01"), host("IO-01"), 502, "allow")]
    # B: two forgotten "temporary" rules around the jump host
    extra = {"A_secure": [],
             "B_jumphost": [(sub["ent"], host("JUMP-01"), 3389, "allow"), (host("JUMP-01"), sub["ot"], "any", "allow")],
             "C_flat": [("any", "any", "any", "allow")]}[scenario]
    return [dict(rule_id=f"R{i:02}", order=i, source=s, destination=d, protocol="tcp" if p != "any" else "any",
                 port=p, action=a) for i, (s, d, p, a) in enumerate(extra + base, 1)]

def write(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, rows[0].keys()); w.writeheader(); w.writerows(rows)

def main():
    ip = ips()
    assets = [dict(device_id=i, hostname=h, ip=ip[i], zone=NET[n][0], subnet=NET[n][1] + ".0/24", device_type=t,
        os=o, services=s, installed_cves=c, is_crown_jewel=bool(j), criticality=k, user_role=u)
        for i, h, n, t, o, s, c, u, j, k in DEVICES]
    for name in ("A_secure", "B_jumphost", "C_flat"):
        out = pathlib.Path("data/scenarios") / name
        out.mkdir(parents=True, exist_ok=True)
        write(out / "assets.csv", assets)
        write(out / "firewall_rules.csv", rules(name))
        write(out / "credentials.csv", [dict(account=a, known_on_device=k, can_log_into=c, service=s) for a, k, c, s in CREDS])
        write(out / "required_flows.csv", [dict(flow_id=f"F{n:02}", source=s, destination=d, protocol="tcp", port=p, reason=r)
                                           for n, (s, d, p, r) in enumerate(REQUIRED, 1)])
    template = pathlib.Path("data/scenarios/expected_paths.json")
    if not template.exists():  # never overwrite the team's hand-written answers
        template.write_text(json.dumps({
            "_instructions": "Team fills this by hand BEFORE seeing program output. One list item per path: {\"hops\": [{\"from\": \"\", \"to\": \"\", \"service\": \"port/protocol\", \"via\": \"CVE id, credential account, or phishing\"}]}",
            "A_secure": [], "B_jumphost": [], "C_flat": []}, indent=2))
    print(len(assets), "devices per scenario")

if __name__ == "__main__":
    main()
