# Agent-Based Cyber Digital Twin for IT/OT Attack-Path Simulation

Academic prototype inspired by Frenos (`frenos.io`) for university Agent-Based Modeling coursework.
**Safety limit:** Pure probabilistic simulation on synthetic factory data. No network scanning, no packet sending, no exploit code, no real company data.

The repository root contains this README and the `cyber_twin/` project folder. All application code, data, documentation, tests, and project configuration are inside `cyber_twin/`.

---

## Quick Start

### Requirements
- Python 3.12 or newer.
- Packages listed in `cyber_twin/requirements.txt` (installed in the setup below).
- Windows, macOS, or Linux. Ollama is optional and is not needed for the simulation or dashboard.

### Windows PowerShell
Open PowerShell at the repository root and run each command one at a time. The first command enters the project folder:

```powershell
Set-Location .\cyber_twin
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r .\requirements.txt
```

These commands call the virtual environment's Python directly, so PowerShell activation is not required.

### macOS or Linux
Run these commands from the repository root; `cd cyber_twin` enters the project folder:

```bash
cd cyber_twin
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

All remaining commands below are run from inside `cyber_twin/`.

### Run a simulation

From the project directory, run one seeded scenario and print its simulation log:

```bash
python -m src.model.model B_jumphost 7
```

On Windows, you can use the virtual environment directly:

```powershell
.\.venv\Scripts\python.exe -m src.model.model B_jumphost 7
```

The scenario can be `A_secure`, `B_jumphost`, or `C_flat`; the final number is the random seed.

### Run tests

```bash
python -m pytest -q
```

On Windows:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

### Run experiments and dashboards

The full batch experiment runs 500 seeds per scenario, plus sensitivity and remediation experiments, and may take a while:

```bash
python -m experiments.run
```

Run only one scenario with `python -m experiments.run A_secure`. Other options:

```bash
python -m src.twin.plot                 # Draw the Purdue-zone graphs
python -m src.model.export app/dashboard.html  # Rebuild the standalone HTML dashboard
streamlit run app/streamlit_app.py      # Launch the interactive Streamlit dashboard
```

The Streamlit dashboard is split into **Overview, Network Twin, Path Lab, Live Simulation, Fix Planner, and Experiments** pages. Its synthetic network graph and animated path walkthrough use the local model data. The dashboard reads checked-in batch results if present. On Windows, use the virtual environment's executables directly:

```powershell
.\.venv\Scripts\python.exe -m src.twin.plot
.\.venv\Scripts\python.exe -m src.model.export app/dashboard.html
.\.venv\Scripts\streamlit.exe run app/streamlit_app.py
```

### Deploy online with Streamlit Community Cloud

The **Deploy** button in a locally running dashboard does not publish the app by itself. Deploy it from [Streamlit Community Cloud](https://share.streamlit.io/):

1. Sign in with the GitHub account that can access this repository and select **Create app** → **Yup, I have an app**.
2. Set repository to `Noor20006/Cyber-Twin`, branch to `main`, and main file path to `cyber_twin/app/streamlit_app.py`.
3. In **Advanced settings**, choose Python 3.12, then select **Deploy**.

The dependency file is `cyber_twin/app/requirements.txt`, beside the app entry point. After code changes, push them to `main` for Cloud to rebuild. If a build fails, check the app's **Manage app** logs.

---

## Key Measured Results (500 Seeded Runs per Scenario)

| Scenario | Minimal Paths | P(PLC) [95% Wilson CI] | Median Hours (hits) | RMST (336h cap) | Avg Devices Hit | Detection Rate |
|---|---:|---:|---:|---:|---:|---:|
| **A_secure** | 54 | **95.2%** [93.0–96.8%] | 70.0 h | 103.2 h | 6.30 | 59.4% |
| **B_jumphost** | 126 | **95.2%** [93.0–96.8%] | 71.5 h | 102.8 h | 6.28 | 63.6% |
| **C_flat** | 18 | **95.8%** [93.7–97.2%] | 64.0 h | 96.6 h | 2.59 | **36.6%** |

### Headline Findings
1. **Why A ≈ B:** `CVE-2018-13379` on `FW-01` (FortiOS SSL VPN) exposes `vpn_user`, bypassing A's segmentation and reaching `JUMP-01`. Patching `FW-01` alone drops A from **95.2% → 54.0%** and doubles median time (**70 → 138.5 h**).
2. **Smallest verified safe cut-set in A (cost 6, preserves `F01`–`F09`):** Patch `FW-01` (`CVE-2018-13379`) + `WS-IT` (`CVE-2017-11882`) + `WS-OTE` (`CVE-2023-38831`) → **0 paths, 0.0% PLC compromise** [0.0–0.8%].
3. **Why raw min-cut needs verification:** `nx.minimum_cut` suggests cutting `EWS-01->PLC-01` and `SCADA-01->PLC-01` in A, which would break required engineering flow `F05`.
4. **Why random patching fails in `C_flat`:** Patching 4 IT servers (`FS-01`, `PRN-01`, `FW-01`, `WEB-01`) leaves `C_flat` stuck at **95.8%** because `R01: any -> any allow` exposes direct `WS -> PLC-01` paths.
5. **Unpatchable OT CVEs respected:** `CVE-2021-22681` and `CVE-2022-1161` list mitigations only in CISA CSAF advisories, so neither the defender nor the remediation ranker offers them as patches.

---

## Project Layout

```text
README.md                    # Project overview and setup (repository root)
cyber_twin/
  .gitignore                 # Ignores local environments, caches, and secrets
  AGENTS.md                  # Project requirements and safety boundaries
  config.yaml                # Model assumptions and experiment settings
  requirements.txt           # Python dependencies
  app/
    .streamlit/config.toml   # Dashboard theme, next to its entry point
    dashboard_template.html  # Standalone dashboard template
    dashboard.html           # Exported standalone dashboard
    requirements.txt         # Dependencies for Streamlit Community Cloud
    streamlit_app.py         # Multi-page Streamlit entry point
    pages/                   # Overview, Network Twin, Path Lab, Simulation, Fixes, Experiments
    ui/                      # Shared theme and visualization helpers
  data/
    raw/                     # Bundled public reference snapshots
    processed/               # Processed CVE and port-map tables
    scenarios/               # Synthetic A, B, C network inputs
  docs/                      # ODD, CVE review, demo script, viva Q&A
  experiments/
    run.py                   # Seeded batch experiment runner
    results/                 # Saved JSON, CSV, and chart outputs
  src/
    agents/                  # Mesa agent classes
    analysis/                # Statistics and path metrics
    ingest/                  # Data loading, schemas, and scenario creation
    llm/                     # Optional grounded local Ollama explainer
    model/                   # ABM and standalone HTML exporter
    remediate/               # Candidate fixes and verification logic
    twin/                    # Firewall, graph, and path logic
  tests/                     # Unit and integration tests
```

---

## Optional LLM Layer (Grounded, Offline-Safe)
The Path Lab keeps its deterministic, data-backed explanation as the source of truth. To request an additional plain-English draft, open **Optional local AI summary**, enter an Ollama model installed on this computer (default `qwen2.5:3b`), and select **Generate plain-English summary**.

On Windows, install Ollama from [the official download page](https://ollama.com/download/windows), then run `ollama pull qwen2.5:3b` in PowerShell. Keep Ollama running locally at `http://127.0.0.1:11434`, then open Path Lab → Optional local AI summary. The app makes no cloud-model calls; if the local service or model is unavailable, it displays the deterministic explanation instead. AI text is labeled as a draft and must be checked against the route ledger. The prompt forbids adding route facts or giving operational attack instructions. The project still works fully without Ollama.
