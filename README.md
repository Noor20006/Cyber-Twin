# Agent-Based Cyber Digital Twin (IT/OT attack paths)
Academic prototype on synthetic data. Simulation only.

## Setup
    python -m venv .venv
    .venv\Scripts\activate          (Windows)
    source .venv/bin/activate       (macOS/Linux)
    pip install -r requirements.txt

## Phase 1
    python -m src.ingest.download
    python -m src.ingest.build_cves
    python -m src.ingest.make_scenarios
    python -m pytest -q

## Check your laptop
    python --version   (need 3.12+, because Mesa 3.5 requires it)
    git --version

## Decisions to defend in the viva
- Scenarios share devices, CVEs and passwords; only firewall rules differ, so segmentation is the one variable.
- A has strict rules; B adds two forgotten jump-host rules; C has one "allow any" rule on top.
- Exploitability is computed from the published CVSS vector. It is NOT a real success probability.

## Simplifications
- C keeps separate subnets and opens the firewall, rather than merging into one subnet.
- Firewall object FW-01 is both the rule enforcer and an attackable VPN device.
- user_role is an extra assets.csv column, used to pick phishing targets.
- The IP network, hosts and passwords are invented.
