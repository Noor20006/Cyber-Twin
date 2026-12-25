"""Data-backed remediation suggestions and safety notes."""
import pandas as pd
import plotly.express as px
import streamlit as st

from app.ui.shared import PALETTE, get_context, page_header

name, site, graph, _, scenario_results = get_context()
page_header("Defensive planning / 05", "Fix planner", "Review model-tested remediation candidates. Suggestions are for the synthetic twin and require human verification before any real-world decision.")
ranking = scenario_results.get("ranking")
if not ranking:
    st.info("No saved remediation ranking exists for this scenario. The base scenario graph remains available in Network Twin.")
else:
    cards = st.columns(3)
    cards[0].metric("CANDIDATES SCREENED", str(ranking.get("tested", 0)))
    cards[1].metric("MIN-CUT HINTS", str(len(ranking.get("min_cut", []))), "heuristic only")
    cards[2].metric("VERIFIED FIX SETS", str(len(ranking.get("fixes", []))), "tested in saved simulations")
    st.markdown("### Weighted min-cut suggestion")
    st.write(", ".join(ranking.get("min_cut", [])) or "No cut suggested")
    st.caption("A graph cut is only a candidate, not an instruction to disable a service. The project verifies required plant flows and evaluates candidate fixes in the simulation.")
    st.markdown("### Candidate comparison")
    fixes = ranking.get("fixes", [])
    if fixes:
        frame = pd.DataFrame([{
            "Candidate": item["label"],
            "Kind": item.get("kind", "fix"),
            "Cost assumption": item["cost"],
            "Remaining modeled paths": item["paths"],
            "PLC outcome (%)": item["p"] * 100,
            "95% interval": f"{item['lo'] * 100:.1f}–{item['hi'] * 100:.1f}%",
            "Median hours": str(item["median"]) if item["median"] is not None else "—",
        } for item in fixes])
        st.dataframe(frame, width="stretch", hide_index=True)
        plot = px.bar(frame.head(8), x="PLC outcome (%)", y="Candidate", color="Kind", orientation="h",
                      color_discrete_sequence=[PALETTE["green"], PALETTE["burgundy"], PALETTE["lime"]],
                      title="Modeled PLC outcome after candidate fixes")
        plot.update_layout(height=390, template="plotly_dark", paper_bgcolor=PALETTE["panel"], plot_bgcolor=PALETTE["panel"],
                           font_color=PALETTE["text"], margin={"l": 10, "r": 15, "t": 55, "b": 15}, yaxis={"autorange": "reversed"})
        plot.update_xaxes(gridcolor=PALETTE["line"], ticksuffix="%")
        st.plotly_chart(plot, width="stretch", config={"displaylogo": False})
        with st.expander("Inspect the recorded change set"):
            for item in fixes:
                st.markdown(f"**{item['label']}** · cost assumption {item['cost']} · {item['paths']} modeled paths remain")
                for fix in item.get("fixes", []):
                    st.write(fix)
    else:
        st.info("No ranked candidate fixes were recorded.")
    st.warning("CVE exploitability, patch feasibility, fix costs, and attacker/defender behavior are project inputs or assumptions. These results are academic simulation outputs, not operational recommendations.")
