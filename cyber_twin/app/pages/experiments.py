"""Seeded experiment results and downloadable aggregate metrics."""
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from app.ui.shared import PALETTE, ROOT, get_context, page_header

name, site, graph, all_results, scenario_results = get_context()
page_header("Research workbench / 06", "Experiments & evidence", "Explore saved seeded outcomes, time-to-event behavior, and sensitivity runs. Values summarize this project's synthetic assumptions.")
if not scenario_results:
    st.info("No saved results for this scenario. Run the batch command from the project root to generate them.")
else:
    base = scenario_results.get("base", {})
    summary = st.columns(4)
    summary[0].metric("SEEDED RUNS", str(base.get("runs", 500)))
    summary[1].metric("PLC OUTCOME", f"{base.get('p_plc', 0) * 100:.1f}%")
    summary[2].metric("RESTRICTED MEAN", f"{base.get('restricted_mean_h', '—')} h")
    summary[3].metric("DETECTION RATE", f"{base.get('detection_rate', 0) * 100:.1f}%")
    left, right = st.columns(2, gap="large")
    with left:
        hours = scenario_results.get("times", [])
        fig = go.Figure(go.Histogram(x=hours, nbinsx=28, marker_color=PALETTE["green"], opacity=.88))
        fig.update_layout(title="Time to modeled PLC outcome (hits only)", xaxis_title="Simulated hours", yaxis_title="Seeded runs",
                          height=380, template="plotly_dark", paper_bgcolor=PALETTE["panel"], plot_bgcolor=PALETTE["panel"], font_color=PALETTE["text"])
        fig.update_xaxes(gridcolor=PALETTE["line"])
        fig.update_yaxes(gridcolor=PALETTE["line"])
        st.plotly_chart(fig, width="stretch", config={"displaylogo": False})
    with right:
        sensitivity = scenario_results.get("sensitivity", [])
        fig = go.Figure()
        labels = [entry["label"] for entry in sensitivity]
        baseline = base.get("p_plc", 0) * 100
        lows = [entry["low"] * 100 for entry in sensitivity]
        highs = [entry["high"] * 100 for entry in sensitivity]
        fig.add_trace(go.Bar(y=labels, x=[value - baseline for value in lows], base=baseline, orientation="h", name="First setting", marker_color=PALETTE["green"], offsetgroup="low"))
        fig.add_trace(go.Bar(y=labels, x=[value - baseline for value in highs], base=baseline, orientation="h", name="Second setting", marker_color=PALETTE["burgundy"], offsetgroup="high"))
        fig.add_vline(x=baseline, line_dash="dash", line_color=PALETTE["lime"])
        fig.update_layout(title="Sensitivity compared with baseline", xaxis_title="Modeled PLC outcome (%)", barmode="group",
                          height=380, template="plotly_dark", paper_bgcolor=PALETTE["panel"], plot_bgcolor=PALETTE["panel"], font_color=PALETTE["text"],
                          margin={"l": 15, "r": 15, "t": 55, "b": 20})
        fig.update_xaxes(gridcolor=PALETTE["line"], ticksuffix="%")
        st.plotly_chart(fig, width="stretch", config={"displaylogo": False})

    comparison = [{"Scenario": key.replace("_", " "), "Outcome (%)": value.get("base", {}).get("p_plc", 0) * 100,
                   "Lower 95%": value.get("base", {}).get("p_lo", 0) * 100, "Upper 95%": value.get("base", {}).get("p_hi", 0) * 100}
                  for key, value in all_results.items() if value.get("base")]
    if comparison:
        st.markdown("### Across-scenario comparison")
        st.dataframe(pd.DataFrame(comparison), width="stretch", hide_index=True)
    csv_path = ROOT / "experiments" / "results" / "metrics.csv"
    if csv_path.exists():
        st.download_button("⬇ Download aggregate metrics CSV", csv_path.read_bytes(), file_name="metrics.csv", mime="text/csv")
    st.caption("Censored runs and confidence intervals are summarized using the project's analysis functions. See docs/ODD.md for definitions and assumptions.")
