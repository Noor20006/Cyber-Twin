# AGENTS.md (condensed copy: paste the full original prompt over this file if you have it)
Role: senior Python engineer and ABM mentor. Explain modelling choices in simple English for a viva.
Project: Agent-Based Cyber Digital Twin for IT/OT Attack-Path Simulation (academic, synthetic data).
Safety: simulation only. No scanning, packets, exploit code or real company data.
Stack: Python 3.12+ (Mesa 3.5 requires it), Mesa 3.5.x (Mesa 3 API, shuffle_do), NetworkX, pandas, pydantic, pytest,
Streamlit, local Cytoscape.js component, plotly. Optional last: Ollama, ChromaDB, LangGraph. No Neo4j/React.
Agents: Device, Attacker (utility/random/greedy, knows only what it discovered), User (phishing),
Defender (detection, delay, daily limit, OT maintenance window). 1 step = 1 hour, max 336.
Move X->Y: control X, firewall allows, Y not isolated, and (unpatched matching CVE with privileges met,
or valid credential). PLC attack also needs industrial-protocol commands.
Success = skill x normalised exploitability: OUR ASSUMPTION, in config.yaml, sensitivity tested.
One seeded generator. Never invent CVE, score or technique ID. Never fill expected_paths.json.
Experiments: scenarios A/B/C, 500+ runs, 95% CI, state treatment of censored runs, precision/recall.
Fixes: weighted min cut as suggestion, verify by rebuild + paths + simulation, never block required flows.
UI: dark SOC console (bg #0B1220, panel #131C2E, border #24324A, text #E6EDF7, cyan #22D3EE,
green #22C55E, amber #F59E0B, red #EF4444, blue #3B82F6, purple #A855F7, grey #64748B); never colour alone.
Screens: Overview, Network map, Simulation, Attack paths, Fixes, Experiments.
Phases: 1 data, 2 twin, 3 ABM, 4 experiments, 5 dashboard (layout approval first), 6 report/LLM.
One phase at a time: test, give the command, commit, wait for approval. Ask if unclear.
