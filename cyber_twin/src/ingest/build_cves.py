"""Build cves.csv from the downloaded records. Scores are computed from the published
CVSS vector, never typed by hand. Preference: NVD, then vendor (CNA), CISA ADP, CISA advisory.
Run: python -m src.ingest.build_cves"""
import csv, glob, json, pathlib

RAW, OUT = pathlib.Path("data/raw"), pathlib.Path("data/processed")

# OUR modelling judgement (check by hand): privilege gained, port, why that port.
CURATION = {
 "CVE-2017-0144": ("admin", 445, "SMBv1 server flaw; SMB listens on TCP 445"),
 "CVE-2019-0708": ("admin", 3389, "Remote Desktop Services flaw; RDP uses TCP 3389"),
 "CVE-2021-34527": ("admin", 445, "Print Spooler reached over SMB named pipes (simplification: RPC also used)"),
 "CVE-2017-11882": ("user", None, "Malicious Office file opened by a user; no listening port"),
 "CVE-2023-38831": ("user", None, "Malicious archive opened by a user; no listening port"),
 "CVE-2021-44228": ("user", 8080, "ASSUMPTION: the synthetic web app using Log4j listens on 8080"),
 "CVE-2018-13379": ("credential_read", 443, "FortiOS SSL VPN web portal; we place it on 443"),
 "CVE-2021-22681": ("device_control", 44818, "Logix controllers speak EtherNet/IP on TCP 44818"),
 "CVE-2023-3595": ("device_control", 44818, "CIP messages to the 1756 communication module"),
 "CVE-2022-1161": ("device_control", 44818, "Program download over EtherNet/IP"),
 "CVE-2018-8840": ("admin", 1234, "VERIFY: InduSoft TCP/IP server port; check the advisory and vendor bulletin"),
}

def load(name):
    p = RAW / name
    return json.loads(p.read_text()) if p.exists() else None

def find_vector(cve):
    nvd = load(f"nvd-{cve}.json")
    if nvd and nvd.get("vulnerabilities"):
        for m in nvd["vulnerabilities"][0]["cve"].get("metrics", {}).get("cvssMetricV31", []):
            if m["type"] == "Primary":
                return m["cvssData"]["vectorString"], "NVD"
    c = load(f"{cve}.json")["containers"]
    for label, box in [("CNA (vendor)", c["cna"])] + [("CISA ADP", a) for a in c.get("adp", [])]:
        for m in box.get("metrics", []):
            for key, val in m.items():
                if key.startswith("cvssV3"):
                    return val["vectorString"], label
    for path in glob.glob(str(RAW / "icsa-*.json")):
        for v in json.loads(pathlib.Path(path).read_text())["vulnerabilities"]:
            if v.get("cve") == cve:
                for s in v.get("scores", []):
                    if "cvss_v3" in s:
                        return s["cvss_v3"]["vectorString"], "CISA advisory"
    raise ValueError(f"No CVSS v3 vector found for {cve}")

def exploitability(vector):
    """CVSS v3 exploitability sub-score: 8.22 x AV x AC x PR x UI (maximum about 3.89)."""
    m = dict(p.split(":") for p in vector.split("/")[1:])
    pr = {"N": .85, "L": .68 if m["S"] == "C" else .62, "H": .5 if m["S"] == "C" else .27}
    score = (8.22 * {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
             * {"L": .77, "H": .44}[m["AC"]] * pr[m["PR"]] * {"N": .85, "R": .62}[m["UI"]])
    return round(score, 2), m

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    kev = {v["cveID"] for v in load("kev.json")["vulnerabilities"]}
    cves, ports = [], []
    for cve, (gained, port, why) in CURATION.items():
        vector, source = find_vector(cve)
        score, m = exploitability(vector)
        text = load(f"{cve}.json")["containers"]["cna"]["descriptions"][0]["value"]
        cves.append(dict(cve_id=cve, description=" ".join(text.split())[:200],
            attack_vector={"N": "network", "A": "adjacent", "L": "local", "P": "physical"}[m["AV"]],
            privileges_required={"N": "none", "L": "user", "H": "admin"}[m["PR"]],
            user_interaction={"N": "none", "R": "required"}[m["UI"]],
            exploitability_score=score, privilege_gained=gained, in_kev=cve in kev,
            source_url=f"https://nvd.nist.gov/vuln/detail/{cve}", cvss_vector=vector, score_source=source))
        if port:
            ports.append(dict(cve_id=cve, port=port, protocol="tcp", justification=why))
    for name, rows in (("cves.csv", cves), ("cve_port_map.csv", ports)):
        with open(OUT / name, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, rows[0].keys()); w.writeheader(); w.writerows(rows)
    lines = ["# CVEs to check by hand", "", "| CVE | Score | Score source | Vector | KEV | Gains | Port and reason |", "|---|---|---|---|---|---|---|"]
    for r in cves:
        _, port, why = CURATION[r["cve_id"]]
        lines.append(f"| [{r['cve_id']}]({r['source_url']}) | {r['exploitability_score']} | {r['score_source']} | `{r['cvss_vector']}` | {'yes' if r['in_kev'] else 'no'} | {r['privilege_gained']} | {port or 'none'}: {why} |")
    pathlib.Path("docs/cve_review.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{len(cves)} CVEs written")

if __name__ == "__main__":
    main()
