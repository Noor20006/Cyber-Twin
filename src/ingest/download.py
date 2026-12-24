"""Download public sources once into data/raw, then work offline.
Run: python -m src.ingest.download   (add --force to refresh)"""
import datetime, json, pathlib, sys, time, urllib.request

RAW = pathlib.Path("data/raw")
GH = "https://raw.githubusercontent.com"
CVES = ["CVE-2017-0144", "CVE-2019-0708", "CVE-2021-34527", "CVE-2017-11882", "CVE-2023-38831",
        "CVE-2021-44228", "CVE-2018-13379", "CVE-2021-22681", "CVE-2023-3595", "CVE-2022-1161",
        "CVE-2018-8840"]
ADVISORIES = ["2021/icsa-21-056-03", "2023/icsa-23-193-01", "2022/icsa-22-090-05", "2018/icsa-18-107-01"]

def sources():
    yield "ics-attack.json", f"{GH}/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json"
    yield "kev.json", f"{GH}/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
    for a in ADVISORIES:
        yield a.split("/")[1] + ".json", f"{GH}/cisagov/CSAF/develop/csaf_files/OT/white/{a}.json"
    for c in CVES:
        _, year, num = c.split("-")
        yield f"{c}.json", f"{GH}/CVEProject/cvelistV5/main/cves/{year}/{num[:-3]}xxx/{c}.json"
        yield f"nvd-{c}.json", f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={c}"

def main(force=False):
    RAW.mkdir(parents=True, exist_ok=True)
    log = RAW / "manifest.json"
    manifest = json.loads(log.read_text()) if log.exists() else {}
    for name, url in sources():
        if (RAW / name).exists() and not force:
            manifest.setdefault(name, {"url": url, "downloaded": str(datetime.date.today())})
            continue
        try:
            data = urllib.request.urlopen(url, timeout=60).read()
            (RAW / name).write_bytes(data)
            manifest[name] = {"url": url, "downloaded": str(datetime.date.today())}
            print("ok  ", name)
        except Exception as err:  # keep going and report what is missing
            print("FAIL", name, url, err)
        if "nvd.nist" in url:
            time.sleep(7)  # NVD limit without an API key: 5 requests per 30 s
    log.write_text(json.dumps(manifest, indent=1))

if __name__ == "__main__":
    main("--force" in sys.argv)
