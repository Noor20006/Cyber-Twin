# 5-Minute Viva Demo Script

**Goal:** Show the examiners that this is a rigorous, honest, reproducible Agent-Based Model + Cyber Digital Twin — not a flashy mock-up.

---

### Minute 0:00 – 0:45 · Problem & Safety Framing
- State the title: *Agent-Based Cyber Digital Twin for IT/OT Attack-Path Simulation* (inspired by Frenos, academic prototype).
- Emphasize **synthetic data & simulation only** (no scanning, no packets, no exploit code).
- Point out the 3 research questions: (1) PLC compromise likelihood & speed, (2) effect of controls, (3) smallest safe fix set preserving required plant traffic (`F01`–`F09`).

### Minute 0:45 – 1:45 · Overview Tab (The Headline Surprise)
- Open `app/dashboard.html` on **Overview** (`A · Secure`).
- Read the exact headline numbers (500 seeded runs each):
  - **A_secure:** `95.2%` PLC compromise (CI `93.0–96.8%`), median `70 h`, `54` paths.
  - **B_jumphost:** `95.2%` (CI `93.0–96.8%`), median `71.5 h`, `126` paths.
  - **C_flat:** `95.8%` (CI `93.7–97.2%`), median `64 h`, avg only `2.6` devices hit, detection drops to `36.6%`!
- **Highlight the surprise finding:** Why didn't segmentation in A protect the PLC? Click **Network Map** and select `FW-01` → show **`CVE-2018-13379`** leaking `vpn_user` straight to `JUMP-01`.

### Minute 1:45 – 3:00 · Interactive Network Map & Multi-Path Detection Demo
- On **Network Map**: toggle *Blocked (sample)* to show dashed grey default-deny links, drag a node, click a link to show its exact rule ID (`R07`, `R11`, etc.), and show the **NO PATCH** badge on `PLC-01` (`CVE-2021-22681`, `CVE-2022-1161`).
- Switch to **Simulation & Detection → Multi-Path & Detection Visualizer**:
  - Click **Play Race** to show 3 competing paths advancing side-by-side with amber/blue radar detection rings firing at each Purdue zone.
  - Slide **Detection ×** up to `4.0` to show how zone sensors intercept longer paths earlier, then explain clearly: *"This view is a visual walkthrough using the model's exact per-zone detection formula; for actual stochastic runs, we switch to Recorded Mesa Run Replay."*
  - Switch briefly to **Recorded Mesa Run Replay** and step through 2–3 events of Seed #1 showing actual Python log lines and alert due hours.

### Minute 3:00 – 3:55 · Attack Paths & Verified Fixes
- Open **Attack Paths**, filter by `VPN bypass`, click a path to highlight its animated red flow and ATT&CK for ICS tags (`T0866`, `T0886`, `T0855` impact link).
- Open **Fixes & Min-Cut**:
  - Show why the raw **weighted min-cut** suggestion (`EWS-01->PLC-01`, `SCADA-01->PLC-01` in A) would break required flow `F05`.
  - Toggle **`Patch CVE-2018-13379 on FW-01`** → risk drops `95.2% → 54.0%`, median **doubles** `70 h → 138.5 h` (`54 → 12` paths).
  - Toggle **`Cut all routes (cost 6): FW-01 + WS-IT + WS-OTE`** → **0 paths, `0.0%` compromise** across 500 runs, keeping all plant flows alive!

### Minute 3:55 – 5:00 · Experiments, Tests & Honest Limitations
- Open **Experiments**: show the **Time-to-Compromise histogram** (mention censored runs excluded from median, counted as 336 h in RMST), **Sensitivity Tornado** (phishing rate is the biggest single lever!), and **Patch Budget Curve** (patching random servers in `C_flat` stays flat at `95.8%`).
- Point out `expected_paths.json` is intentionally empty pending manual team entry (no data leakage).
- Close by running `python -m pytest -q` (all 24 tests pass in seconds) to prove reproducibility and safety checks.
