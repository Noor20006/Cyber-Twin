"""Multi-page Streamlit console for the synthetic IT/OT cyber digital twin.

Launch from the project root with:
    streamlit run app/streamlit_app.py
"""
import pathlib
import sys

import streamlit as st

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.ui.shared import ROOT as PROJECT_ROOT, SCENARIOS, apply_theme

st.set_page_config(
    page_title="Cyber Twin · Plant Security Console",
    page_icon="🟢",
    layout="wide",
    initial_sidebar_state="expanded",
)
apply_theme()

with st.sidebar:
    st.markdown("<div class='eyebrow'>LOCAL SIMULATION // OFFLINE</div>", unsafe_allow_html=True)
    st.markdown("## CYBER TWIN")
    st.caption("Synthetic IT/OT network · Agent-based simulation")
    st.divider()
    st.selectbox(
        "SCENARIO",
        list(SCENARIOS),
        format_func=lambda key: SCENARIOS[key],
        key="scenario_name",
    )
    st.markdown("### RUN PARAMETERS")
    st.number_input("Random seed", min_value=1, max_value=9999, value=7, key="run_seed")
    st.selectbox("Attacker strategy", ["utility", "greedy", "random"], key="run_strategy")
    st.slider("Attacker skill", 0.0, 1.0, 0.6, 0.05, key="run_skill")
    st.slider("Defender response delay (hours)", 1, 24, 8, key="run_delay")
    st.caption("Parameters apply to the live single-run simulator. Batch charts use the saved experiment settings.")
    st.divider()
    st.markdown("<span class='status-pill'>● SYNTHETIC DATA ONLY</span>", unsafe_allow_html=True)

pages = {
    "COMMAND": [
        st.Page(str(PROJECT_ROOT / "app" / "pages" / "overview.py"), title="Overview", icon="🛰️", default=True),
        st.Page(str(PROJECT_ROOT / "app" / "pages" / "network.py"), title="Network Twin", icon="🕸️"),
    ],
    "ANALYSIS": [
        st.Page(str(PROJECT_ROOT / "app" / "pages" / "path_lab.py"), title="Path Lab", icon="🧭"),
        st.Page(str(PROJECT_ROOT / "app" / "pages" / "live_run.py"), title="Live Simulation", icon="⏱️"),
    ],
    "DEFENSE & RESEARCH": [
        st.Page(str(PROJECT_ROOT / "app" / "pages" / "fixes.py"), title="Fix Planner", icon="🛠️"),
        st.Page(str(PROJECT_ROOT / "app" / "pages" / "experiments.py"), title="Experiments", icon="📊"),
    ],
}

st.navigation(pages).run()
