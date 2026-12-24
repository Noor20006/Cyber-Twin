"""Overview page for scenario risk and the network-at-a-glance."""
import plotly.express as px
import streamlit as st

from app.ui.shared import PALETTE, get_context, make_network_figure, page_header

name, site, graph, results, scenario_results = get_context()
base = scenario_results.get("base", {})
page_header("Mission control / 01", "Plant security overview", "A readable command view of the synthetic plant twin, modeled exposure, and saved experiment results.")

if base:
    columns = st.columns(4)
    columns[0].metric("PLC COMPROMISE · MODEL", f"{base['p_plc'] * 100:.1f}%", f"95% CI {base['p_lo'] * 100:.1f}–{base['p_hi'] * 100:.1f}%")
    median = base.get("median_h")
    columns[1].metric("MEDIAN TIME · HITS", f"{median:.0f} h" if median is not None else "—", f"RMST {base.get('restricted_mean_h', '—')} h")
    columns[2].metric("AVERAGE DEVICES HIT", f"{base.get('devices', 0):.1f} / {len(site['assets'])}", f"{len(site['assets'])} modeled devices")
    columns[3].metric("RUNS WITH DETECTION", f"{base.get('detection_rate', 0) * 100:.1f}%", f"{base.get('removed', 0) * 100:.1f}% removed")
else:
    st.warning("No saved batch results found. Single-run simulation and path exploration are still available.")

st.markdown("<div class='section-kicker'>SCENARIO SNAPSHOT // REACHABILITY TWIN</div>", unsafe_allow_html=True)
left, right = st.columns([1.7, 1], gap="large")
with left:
    st.markdown(f"### {len(site['assets'])} devices · {graph.number_of_edges()} permitted links")
    st.plotly_chart(make_network_figure(site, graph), width="stretch", config={"displaylogo": False})
    st.caption("Synthetic reachability only. Hover a node to inspect its zone, services, listed CVEs, and model-assigned criticality.")
with right:
    st.markdown("### Scenario intelligence")
    st.markdown(f"<div class='panel'><span class='eyebrow'>ACTIVE SCENARIO</span><h3>{name.replace('_', ' ')}</h3><p>Network rules and device records are loaded from the local scenario files. No outside network activity is used.</p></div>", unsafe_allow_html=True)
    st.write("")
    st.markdown("### Scenario risk comparison")
    compare = [{"Scenario": key.replace("_", " "), "Modeled probability (%)": value.get("base", {}).get("p_plc", 0) * 100} for key, value in results.items() if value.get("base")]
    if compare:
        fig = px.bar(compare, x="Scenario", y="Modeled probability (%)", color="Scenario", text_auto=".1f",
                     color_discrete_sequence=[PALETTE["green"], PALETTE["lime"], PALETTE["burgundy"]])
        fig.update_layout(height=300, template="plotly_dark", paper_bgcolor=PALETTE["panel"], plot_bgcolor=PALETTE["panel"],
                          font_color=PALETTE["text"], showlegend=False, margin={"l": 8, "r": 8, "t": 16, "b": 10})
        fig.update_yaxes(title=None, gridcolor="#27362A", ticksuffix="%")
        st.plotly_chart(fig, width="stretch", config={"displaylogo": False})
    else:
        st.info("Saved experiment summaries are not available yet.")

st.info("**Model interpretation:** percentages are outcomes from seeded simulations under the assumptions in config.yaml; they are not measured real-world probabilities or predictions.")
