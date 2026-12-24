"""Streamlit SOC Console for Agent-Based Cyber Digital Twin (IT/OT Attack Paths).

Run:
    streamlit run app/streamlit_app.py
"""
import json
import pathlib
import sys

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.ingest.schemas import load_scenario
from src.llm.explainer import explain_path_deterministic, load_advisory_snippets, load_attack_techniques
from src.model.model import CONFIG, CyberTwin
from src.remediate.fixes import apply, candidates, keeps_required_flows, min_cut
from src.twin.graph import ZONES, attack_paths, build_graph

st.set_page_config(
    page_title="Cyber Digital Twin · IT/OT SOC Console",
    page_icon="🛡",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Dark SOC console styling
st.markdown("""
<style>
  .stApp { background-color: #0B1220; color: #E6EDF7; }
  section[data-testid="stSidebar"] { background-color: #0E1626; border-right: 1px solid #24324A; }
  div[data-testid="stMetric"] {
    background-color: #131C2E; border: 1px solid #24324A;
    border-radius: 10px; padding: 12px 16px;
  }
  .stTabs [data-baseweb="tab-list"] { gap: 6px; }
  .stTabs [data-baseweb="tab"] {
    background-color: #131C2E; border: 1px solid #24324A;
    border-radius: 8px 8px 0 0; color: #94A3B8; padding: 8px 16px;
  }
  .stTabs [aria-selected="true"] {
    color: #22D3EE !important; border-bottom: 2px solid #22D3EE !important;
  }
</style>
""", unsafe_allow_html=True)

SCENARIOS = {
    "A_secure": "A · Secure Segmentation",
    "B_jumphost": "B · Jump-Host Mistake",
    "C_flat": "C · Flat Network",
}


@st.cache_data
def load_results():
    p = ROOT / "experiments" / "results" / "results.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


@st.cache_data
def load_site_cached(name):
    return load_scenario(name, root=str(ROOT / "data"))


@st.cache_data
def load_kb():
    return load_attack_techniques(ROOT / "data" / "raw"), load_advisory_snippets(ROOT / "data" / "raw")


with st.sidebar:
    st.markdown("## 🛡 Cyber Digital Twin")
    st.caption("Synthetic IT/OT Network · Mesa 3.5 ABM · Simulation Only")
    sc_name = st.selectbox("Scenario", list(SCENARIOS.keys()), format_func=lambda k: SCENARIOS[k])
    st.divider()
    st.markdown("**Quick Run Parameters**")
    seed = st.number_input("Seed", min_value=1, max_value=9999, value=7)
    strategy = st.selectbox("Attacker Strategy", ["utility", "greedy", "random"])
    skill = st.slider("Attacker Skill", 0.0, 1.0, float(CONFIG["attacker"]["skill"]), 0.05)
    delay = st.slider("Defender Response Delay (h)", 1, 24, int(CONFIG["defender"]["response_delay"]))
    st.caption("Note: Parameters affect the live single-run Simulation tab. Batch charts show 500-run defaults.")

site = load_site_cached(sc_name)
graph = build_graph(site)
results = load_results()
sc_res = results.get(sc_name, {})
base = sc_res.get("base", {})
techs, advs = load_kb()

st.title(f"IT/OT SOC Console — {SCENARIOS[sc_name]}")

tabs = st.tabs([
    "Overview",
    "Network Map (Interactive)",
    "Live Single Run",
    "Attack Paths",
    "Fixes & Min-Cut",
    "Experiments",
])

# 1. OVERVIEW
with tabs[0]:
    if base:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("PLC Compromise Prob.", f"{base['p_plc']*100:.1f}%",
                  f"95% CI {base['p_lo']*100:.1f}–{base['p_hi']*100:.1f}%")
        c2.metric("Median Time to PLC", f"{base['median_h']:.0f} h" if base["median_h"] is not None else "—",
                  f"RMST {base['restricted_mean_h']} h (336h cap)")
        c3.metric("Avg Devices Hit", f"{base['devices']:.1f} / {len(site['assets'])}")
        c4.metric("Detection Rate", f"{base['detection_rate']*100:.1f}%",
                  f"Removed: {base['removed']*100:.1f}%")

        st.info(
            "**Key Finding:** Scenarios A and B have nearly identical risk because **CVE-2018-13379** on `FW-01` "
            "(FortiOS SSL VPN) exposes `vpn_user`, granting RDP access straight to `JUMP-01` and bypassing A's firewall separation."
        )

        comp_df = pd.DataFrame([
            {
                "Scenario": SCENARIOS[k],
                "P(PLC) %": v["base"]["p_plc"] * 100,
                "Low %": v["base"]["p_lo"] * 100,
                "High %": v["base"]["p_hi"] * 100,
                "Median (h)": v["base"]["median_h"],
            }
            for k, v in results.items()
        ])
        fig = px.bar(comp_df, x="Scenario", y="P(PLC) %", color="Scenario",
                     color_discrete_sequence=["#22C55E", "#F59E0B", "#EF4444"],
                     title="PLC Compromise Probability by Scenario (500 Seeded Runs Each)")
        fig.update_layout(template="plotly_dark", paper_bgcolor="#131C2E", plot_bgcolor="#0B1220", showlegend=False)
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.warning("Run `python -m experiments.run` first to populate batch metrics.")

# 2. INTERACTIVE NETWORK MAP (embeds our full offline SOC console HTML)
with tabs[1]:
    html_path = ROOT / "app" / "dashboard.html"
    if html_path.exists():
        st.caption("Full interactive offline console (drag nodes, zoom/pan, animated multi-path detection race, click links/CVEs).")
        components.html(html_path.read_text(encoding="utf-8"), height=780, scrolling=True)
    else:
        img = ROOT / "experiments" / "results" / f"graph_{sc_name}.png"
        if img.exists():
            st.image(str(img), caption=f"Purdue Zone Graph — {sc_name}")

# 3. LIVE SINGLE RUN
with tabs[2]:
    if st.button("▶ Run Live Mesa Simulation", type="primary"):
        import copy
        cfg = copy.deepcopy(CONFIG)
        cfg["attacker"]["strategy"] = strategy
        cfg["attacker"]["skill"] = skill
        cfg["defender"]["response_delay"] = delay
        model = CyberTwin(site, int(seed), cfg, graph).run()
        st.success(f"Outcome: **{model.outcome}** after **{model.hour} h** · Detections: **{model.defender.detections}**")
        df_ts = model.datacollector.get_model_vars_dataframe().reset_index().rename(columns={"index": "hour"})
        fig_ts = px.line(df_ts, x="hour", y=["compromised", "isolated", "detections"],
                         color_discrete_map={"compromised": "#EF4444", "isolated": "#A855F7", "detections": "#F59E0B"},
                         title="Agent-Based Simulation Trajectory")
        fig_ts.update_layout(template="plotly_dark", paper_bgcolor="#131C2E", plot_bgcolor="#0B1220")
        st.plotly_chart(fig_ts, use_container_width=True)
        st.dataframe(pd.DataFrame(model.events), use_container_width=True, height=340)

# 4. ATTACK PATHS
with tabs[3]:
    paths = attack_paths(site, graph)
    st.markdown(f"Found **{len(paths)}** deterministic minimal valid attack paths from phishable PCs to `PLC-01`.")
    if paths:
        idx = st.slider("Inspect path #", 1, min(len(paths), 50), 1) - 1
        p = paths[idx]
        st.code(explain_path_deterministic(p, site["cves"], techs, advs), language="text")
        st.dataframe(pd.DataFrame(p), use_container_width=True)

# 5. FIXES & MIN-CUT
with tabs[4]:
    rk = sc_res.get("ranking")
    if rk:
        st.markdown(f"**Weighted Min-Cut Heuristic Suggestion:** `{', '.join(rk['min_cut'])}`")
        st.caption(f"Tested {rk['tested']} safe candidates (all verified to keep required plant flows F01–F09 intact). Unpatchable CVEs (`CVE-2021-22681`, `CVE-2022-1161`) are excluded.")
        fix_df = pd.DataFrame([
            {
                "Fix": f["label"], "Cost": f["cost"], "Paths Left": f["paths"],
                "P(PLC) After %": round(f["p"] * 100, 1),
                "95% CI": f"{f['lo']*100:.1f}–{f['hi']*100:.1f}%",
                "Median (h)": f["median"],
            }
            for f in rk["fixes"]
        ])
        st.dataframe(fix_df, use_container_width=True)
    else:
        st.info("Run experiments first to view verified remediation rankings.")

# 6. EXPERIMENTS
with tabs[5]:
    if sc_res:
        c1, c2 = st.columns(2)
        with c1:
            fig_h = go.Figure(data=[go.Histogram(x=sc_res.get("times", []), nbinsx=28, marker_color="#EF4444")])
            fig_h.update_layout(title=f"Time-to-Compromise ({sc_name}, censored excluded)",
                                xaxis_title="Hours", yaxis_title="Runs",
                                template="plotly_dark", paper_bgcolor="#131C2E", plot_bgcolor="#0B1220")
            st.plotly_chart(fig_h, use_container_width=True)
        with c2:
            sens = sc_res.get("sensitivity", [])
            fig_s = go.Figure()
            bp = base["p_plc"] * 100
            fig_s.add_trace(go.Bar(y=[x["label"] for x in sens], x=[x["low"]*100 - bp for x in sens],
                                   base=bp, orientation="h", name="First setting", marker_color="#3B82F6"))
            fig_s.add_trace(go.Bar(y=[x["label"] for x in sens], x=[x["high"]*100 - bp for x in sens],
                                   base=bp, orientation="h", name="Second setting", marker_color="#F59E0B"))
            fig_s.add_vline(x=bp, line_dash="dash", line_color="#22D3EE")
            fig_s.update_layout(title=f"Sensitivity Tornado ({sc_name})", xaxis_title="P(PLC) %",
                                barmode="overlay", template="plotly_dark", paper_bgcolor="#131C2E", plot_bgcolor="#0B1220")
            st.plotly_chart(fig_s, use_container_width=True)

        csv_path = ROOT / "experiments" / "results" / "metrics.csv"
        if csv_path.exists():
            st.download_button("⬇ Download metrics.csv", csv_path.read_bytes(), file_name="metrics.csv", mime="text/csv")
