# 15 Likely Viva Questions & Model-Grounded Answers

### 1. Why use Agent-Based Modeling (ABM) instead of just shortest-path graph search?
Shortest-path search tells you whether a route *exists*. It cannot model **timing, uncertainty, partial knowledge, user phishing behaviour, defender alert delays, daily action limits, or OT maintenance windows**. Our ABM captures the race between attacker discovery and defender response over 336 simulated hours.

### 2. Why did you keep Mesa 3.5's new API instead of `RandomActivation`?
Mesa 3 deprecated old schedulers like `RandomActivation`. We use `mesa.Model(rng=seed)` and `self.users.shuffle_do("step")`, keeping our code modern, clean, and reproducible through a single seeded random generator.

### 3. Why is Scenario A (`95.2%`) almost identical to Scenario B (`95.2%`)?
Because both scenarios share the same `FW-01` FortiOS appliance vulnerable to **`CVE-2018-13379`**. Exploiting it leaks the `vpn_user` credential, which has an allowed rule straight to `JUMP-01` (`R09` in A, `R11` in B). That single VPN flaw bypasses A's strict segmentation. When we patch `FW-01` alone, A drops from `95.2%` to `54.0%` and median time doubles (`70 h → 138.5 h`).

### 4. What actually separates Scenario B from Scenario A then?
Path count and blast surface: **B has 126 minimal attack paths vs 54 in A**, because `R02` gives `JUMP-01` `any/any` access to the entire OT Control subnet (`HIST-01`, `HMI-01`, `HMI-02`, not just `EWS-01` and `SCADA-01`). However, `EWS-01` and `SCADA-01` already give PLC access in A, so the extra routes don't raise overall 14-day compromise probability under default settings.

### 5. Why is the detection rate *lowest* in the flat network `C_flat` (`36.6%` vs `59.4%` in A)?
Because in `C_flat`, any phished Enterprise PC can connect **directly** to `PLC-01` on TCP 44818 (`18` direct paths). The attacker compromises fewer intermediate hosts (`2.59` devices on average vs `6.30` in A) and reaches the PLC faster (median `64 h`), giving defenders fewer malicious actions and less time to raise alerts.

### 6. Is `skill × exploitability_score / 3.9` a real-world exploit probability?
**No.** We state explicitly in `config.yaml`, `ODD.md`, and the dashboard that it is a modeling **assumption** used for *relative comparisons* between scenarios and fixes. CVSS exploitability scores measure vulnerability characteristics, not real attack success rates. That is why we ran sensitivity analysis varying `skill` from `0.3` to `0.9`.

### 7. Why did you exclude `CVE-2021-22681` and `CVE-2022-1161` from defender patching?
We checked the real CISA ICS CSAF advisories saved in `data/raw/`:
- `ICSA-21-056-03` explicitly states Rockwell determined `CVE-2021-22681` *cannot be mitigated with a patch*.
- `ICSA-22-090-05` lists mitigations only for `CVE-2022-1161`, no vendor patch.
Recommending a patch that does not exist in reality would be wrong.

### 8. Why wasn't weighted minimum cut enough by itself to choose fixes?
In `A_secure`, `nx.minimum_cut` suggests cutting `EWS-01->PLC-01` and `SCADA-01->PLC-01` — which would **break required plant flow `F05`** (engineering changes to `PLC-01`). So we use min-cut only as a first hint, reject any fix breaking `required_flows.csv`, and verify the exact cut-set (`FW-01 + WS-IT + WS-OTE`, cost 6) via full twin rebuild + 500 runs → **`0.0%` risk, `0` paths**.

### 9. How did you handle runs that never compromise the PLC within 336 hours?
Those are **right-censored**. We report them transparently in two ways:
- Conditional `mean_h` and `median_h` include **only** runs that compromised `PLC-01`.
- `restricted_mean_h` (RMST) includes **all 500 runs**, assigning `336 h` to censored runs.
For proportions like `P(PLC)`, we report **Wilson score 95% confidence intervals**.

### 10. How do you guarantee reproducibility?
Every stochastic draw (phishing, exploit success, utility noise, defender detection) goes through Mesa's single seeded generator (`super().__init__(rng=seed)`). Our unit test `test_seed_reproducible` verifies identical event logs across repeated runs with the same seed.

### 11. Which sensitivity parameter had the biggest effect?
**Phishing open rate** (`0.001` vs `0.012` per hour): in `A_secure`, lowering it cuts PLC compromise from `95.2%` down to `56.0%` (median jumps `70 h → 136.5 h`), while raising it pushes compromise to `100%` (median `32 h`). Attacker skill (`0.3` vs `0.9`) was second largest (`78.2%` vs `98.6%`).

### 12. Why didn't random patching lower risk in `C_flat`?
Look at the patch budget curve: patching `FS-01`, `PRN-01`, `FW-01`, and `WEB-01` leaves `C_flat` stuck at **`95.8%`** because none of those 4 servers lie on the direct `WS-xx -> PLC-01` paths opened by `R01: allow any any`. Prioritizing patches without modeling reachability wastes budget.

### 13. Why is `data/scenarios/expected_paths.json` still empty?
By design to prevent confirmation bias / data leakage. Our project rule states the team writes expected paths by hand **before** inspecting solver output. Once filled, `python -m experiments.run --merge` automatically computes precision, recall, and false positives.

### 14. How do you verify your ATT&CK tags and CVE scores aren't hallucinated?
Every CVE, CVSS vector, score source (`CISA ADP`, `CNA (vendor)`, or `CISA advisory`), and ATT&CK for ICS technique (`T0866`, `T0886`, `T0855`) is checked against local downloaded snapshots in `data/raw/`. Our optional LLM explainer (`src/llm/explainer.py`) only retrieves and formats already-verified facts — it can never invent devices, edges, or CVEs.

### 15. What are the biggest limitations you would improve in future work?
1. Replace assumed exploit probability with calibrated ranges or sensitivity distributions.
2. Model multi-level privileges (`user` vs `admin` vs `device_control`) instead of treating any stolen account as `user`.
3. Add real PLC safety interlocks (SIS) and physical process consequences beyond network reachability.
4. Enrich `B_jumphost` with a jump-host-specific weakness or shared password so A and B separate under default settings too.
