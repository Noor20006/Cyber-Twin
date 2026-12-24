# ODD Protocol — Agent-Based Cyber Digital Twin for IT/OT Attack-Path Simulation

This document follows the **ODD (Overview, Design concepts, Details)** protocol (Grimm et al., 2020) so the model can be understood, reproduced, and defended in a university viva.

---

## 1. Overview

### 1.1 Purpose and Research Questions
This academic prototype simulates how a cyber attacker moves across a **synthetic factory network** (Purdue model: Enterprise, DMZ, OT Control, Field) toward a crown-jewel PLC (`PLC-01`), how users and defenders change the outcome, and which smallest set of safe fixes cuts attack paths without breaking required plant traffic.

**Safety boundary:** Pure probabilistic simulation. No network scanning, no packet sending, no exploit code, and no real company data.

Research questions:
1. How likely is `PLC-01` to be compromised within 14 days (336 hours), and how fast?
2. How do segmentation, detection probability, response delay, phishing rate, attacker skill, and patching change this?
3. Which smallest set of firewall/patch fixes cuts attack paths without breaking required plant flows (`F01`–`F09`)?

### 1.2 Entities, State Variables, and Scales
**Spatial/network environment:** Directed reachability graph (`networkx.DiGraph`) built from `assets.csv` and `firewall_rules.csv` (27 synthetic devices across 4 Purdue zones and 6 subnets).

| Agent Class (Mesa 3.5) | Count | Key State Variables |
|---|---|---|
| `DeviceAgent` | 27 | `asset` (id, ip, zone, subnet, type, OS, services, CVEs, criticality, `is_crown_jewel`), `compromised` (bool), `isolated` (bool), `patched` (set of CVE IDs), derived `state` (`healthy`, `compromised`, `isolated`, `patched`) |
| `UserAgent` | 9 | `device_id` (office PCs `WS-01..WS-07`, `WS-IT`, `WS-OTE`); triggers phishing opening probability each hour |
| `AttackerAgent` | 1 | `skill` (0–1), `stealth` (0–1), `strategy` (`utility`/`greedy`/`random`), `footholds` (list), `accounts` (set of stolen credentials), `discovered` (set of device IDs) |
| `DefenderAgent` | 1 | `queue` (pending alerts with due hour), `used` (actions used today), `detections` (counter), zone detection map, `response_delay`, `actions_per_day`, OT maintenance window |

**Temporal scale:** Discrete steps; **1 step = 1 simulated hour**. Maximum horizon = **336 steps (14 days)**.

### 1.3 Process Overview and Scheduling
Each simulated hour executes in a fixed order (Mesa 3 API using `AgentSet.shuffle_do`, no deprecated schedulers):
1. **Users (`users.shuffle_do("step")`):** Healthy, non-isolated user devices with user-interaction CVEs may open a phishing lure with probability `phish_open_per_hour × (1 - training)`. On open, exploit success uses `p_exploit(cve)`.
2. **Attacker (`attacker.step()`):** Scans outgoing reachable neighbours from current `footholds`, records them in `discovered`, enumerates valid exploit or credential-login moves, selects **one** action by strategy score, and attempts it.
3. **Termination check (compromise):** If `PLC-01` is compromised, outcome becomes `plc_compromised`.
4. **Defender (`defender.step()`):** Resets daily action budget every 24 h. Processes alerts whose `due <= hour` if budget remains and (for OT patching) the weekly maintenance window is open. Unpatchable CVEs (`CVE-2021-22681`, `CVE-2022-1161`) are never patched. Successful compromises trigger host isolation and reset credentials exposed on that host.
5. **Termination check (removal/horizon):** If the attacker previously entered and now holds zero footholds, outcome is `attacker_removed`; if `hour >= 336`, outcome is `time_limit`.
6. **Data collection:** `mesa.DataCollector` records `compromised`, `isolated`, and `detections`.

---

## 2. Design Concepts

- **Basic principles:** Attackers obey strict graph/firewall/privilege preconditions (defense-in-depth). Same-subnet traffic bypasses the firewall; cross-subnet rules are evaluated first-match-wins with default deny.
- **Emergence:** Time-to-compromise distributions, detection rates, and the counter-intuitive similarity between Scenarios A and B (due to `CVE-2018-13379` on `FW-01` leaking `vpn_user`) emerge from agent interactions and network structure.
- **Adaptation / Decision-making:** Under `utility` strategy, the attacker scores each valid move as:
  `w_goal × zone_depth + w_success × p_success − w_risk × zone_detect_rate + noise × U(0,1)`.
  Two comparison baselines are included: `greedy` (max zone depth then success chance) and `random`.
- **Sensing / Bounded knowledge:** The attacker knows **only** its current footholds, neighbours reachable from them, and credentials discovered on compromised hosts. It does not see unvisited devices or defender alerts.
- **Stochasticity:** All random draws flow through Mesa's single seeded generator (`super().__init__(rng=seed)`), guaranteeing exact run reproducibility for a given seed.
- **Observation:** Event log (`t, actor, kind, src, dst, via, ok`), `DataCollector` time series, batch outcome metrics with Wilson 95% CIs, and deterministic minimal attack-path lists.

---

## 3. Details

### 3.1 Initialisation and Scenarios
All three scenarios share identical 27 devices, 11 real CVEs (verified against local NVD/CISA/KEV snapshots in `data/raw/`), 8 credentials, and 9 required plant flows (`F01`–`F09`). Only `firewall_rules.csv` differs so segmentation is the controlled variable:
- **`A_secure`:** Strict least-privilege rules (12 allow rules; default deny).
- **`B_jumphost`:** Adds two over-permissive jump-host rules (`R01: Enterprise -> JUMP-01:3389`, `R02: JUMP-01 -> OT Control any/any`).
- **`C_flat`:** Places `R01: any -> any allow` at rule order 1 above the segmented rules.

### 3.2 Key Parameters (`config.yaml`)
Every value below is an explicit **assumption** (not an empirical measurement) tested via sensitivity analysis:

| Parameter | Default | Meaning |
|---|---|---|
| `max_steps` | 336 | 14-day horizon (1 step = 1 h) |
| `attacker.skill` | 0.6 | Multiplier in `p_exploit = skill × exploitability_score / 3.9` |
| `attacker.stealth` | 0.5 | Scales detection probability by `(1 - stealth / 2)` |
| `attacker.login_success` | 0.9 | Valid-credential login probability = `skill × login_success` |
| `users.phish_open_per_hour` | 0.004 | Per-hour phishing lure open probability per user-interaction CVE |
| `defender.detect` | E: 0.05, DMZ: 0.10, OT: 0.15, Field: 0.15 | Per-malicious-action alert probability |
| `defender.response_delay` | 8 h | Delay between alert generation and defender action |
| `defender.actions_per_day` | 3 | Daily limit on isolate/patch actions |
| `defender.ot_window_every / hours` | 168 / 4 | Weekly 4-hour maintenance window for OT patches |
| `unpatchable` | `CVE-2021-22681`, `CVE-2022-1161` | CISA advisories list mitigations only; defender cannot patch |

### 3.3 Movement & Vulnerability Submodels
A move `X -> Y` requires **all** of:
1. Attacker holds `X`.
2. `Y` is not isolated.
3. Same subnet as `X`, **or** firewall first-match allows `(X, Y, protocol, port)`.
4. Either (a) `Y` runs that service with a matching unpatched CVE and attacker meets `privileges_required` / `user_interaction`, **or** (b) attacker holds a valid credential for that `(Y, service)`.

**CVEs & score sources:** All 11 CVEs come from downloaded snapshots in `data/raw/` (`manifest.json` records dates). Because NVD enriches only priority CVEs, missing NVD scores fall back transparently to CISA ADP, CNA (vendor), or CISA advisory CVSS vectors, with `score_source` recorded per row in `data/processed/cves.csv`.

### 3.4 Censored Runs and Statistical Reporting
- Runs where `PLC-01` is never reached within 336 hours are **right-censored**.
- Conditional `mean_h` and `median_h` include **only** runs ending in `plc_compromised`.
- `restricted_mean_h` (RMST) includes **all** runs, assigning `336 h` to censored runs.
- Proportions report **Wilson score 95% confidence intervals** (`z = 1.96`, `n = 500` runs).

### 3.5 Simplifications and Limitations
1. **Assumed success formula:** `skill × exploitability / 3.9` treats CVSS exploitability sub-score as a relative weight, NOT a calibrated real-world probability. EPSS is not used as a probability either.
2. **Coarse privilege model:** Any stolen credential satisfies the `user` privilege requirement (`privileges_required = user`) for network CVEs (e.g., EternalBlue).
3. **VPN credential shortcut:** Exploiting `CVE-2018-13379` on `FW-01` is modeled as granting a foothold on `FW-01` (representing an active SSL VPN session) and exposing `vpn_user`.
4. **PLC impact shortcut:** Reaching `PLC-01` over its industrial protocol (`44818/tcp`, EtherNet/IP) implies command capability; real safety instrumented systems (SIS) and physical interlocks are not modeled.
5. **Single attacker, stationary topology:** Dynamic host additions, insider threats, and adaptive attacker retreat are outside scope.
6. **Human ground truth pending:** `data/scenarios/expected_paths.json` is intentionally left empty so the team writes expected paths by hand before checking solver precision/recall.
7. **Deterministic UI demo vs Mesa runs:** The *Multi-Path & Detection Visualizer* tab uses deterministic analytical detection curves for side-by-side teaching clarity, while the *Recorded Replay* tab and *Experiments* charts show exact outputs from the Mesa 3.5 engine.
