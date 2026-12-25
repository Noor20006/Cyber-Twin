"""Seeded single-run agent-based simulation and event timeline."""
import copy

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from app.ui.shared import PALETTE, get_context, page_header
from src.model.model import CONFIG, CyberTwin

name, site, graph, _, _ = get_context()
page_header("Agent simulation / 04", "Live single run", "Run the Mesa model locally with the sidebar parameters. Review its seeded event log and hourly state trajectory.")
st.caption("This is a probabilistic synthetic simulation. Running it only changes the local model state; it sends no packets and contacts no target.")

if st.button("▶ RUN SEEDED SIMULATION", type="primary", key="run_live"):
    cfg = copy.deepcopy(CONFIG)
    cfg["attacker"]["strategy"] = st.session_state.get("run_strategy", "utility")
    cfg["attacker"]["skill"] = st.session_state.get("run_skill", 0.6)
    cfg["defender"]["response_delay"] = st.session_state.get("run_delay", 8)
    model = CyberTwin(site, int(st.session_state.get("run_seed", 7)), cfg, graph).run()
    model_df = model.datacollector.get_model_vars_dataframe().reset_index()
    if "index" in model_df:
        model_df = model_df.rename(columns={"index": "Hour"})
    st.session_state["last_run"] = {
        "scenario": name,
        "outcome": model.outcome,
        "hour": model.hour,
        "detections": model.defender.detections,
        "devices": sum(device.compromised for device in model.devices.values()),
        "events": model.events,
        "series": model_df.to_dict("records"),
        "seed": int(st.session_state.get("run_seed", 7)),
    }

run = st.session_state.get("last_run")
if run:
    if run["scenario"] != name:
        st.info("The saved run belongs to a different scenario. Run again to simulate the currently selected scenario.")
    outcome_label = run["outcome"].replace("_", " ").upper()
    cards = st.columns(4)
    cards[0].metric("MODEL OUTCOME", outcome_label)
    cards[1].metric("SIMULATED DURATION", f"{run['hour']} h")
    cards[2].metric("DEFENDER ALERTS", str(run["detections"]))
    cards[3].metric("DEVICES COMPROMISED", str(run["devices"]))

    series = pd.DataFrame(run["series"])
    if "Hour" not in series.columns:
        series = series.rename(columns={series.columns[0]: "Hour"})
    fig = go.Figure()
    for column, color in [("compromised", PALETTE["green"]), ("isolated", PALETTE["burgundy"]), ("detections", PALETTE["lime"])]:
        if column in series:
            fig.add_trace(go.Scatter(x=series["Hour"], y=series[column], mode="lines+markers", name=column.title(),
                                     line={"color": color, "width": 3}, marker={"size": 5}))
    fig.update_layout(title="Hourly model state", xaxis_title="Simulated hour", yaxis_title="Device / event count",
                      height=380, template="plotly_dark", paper_bgcolor=PALETTE["panel"], plot_bgcolor=PALETTE["panel"],
                      font_color=PALETTE["text"], legend={"orientation": "h", "y": 1.12}, margin={"l": 16, "r": 16, "t": 70, "b": 18})
    fig.update_xaxes(gridcolor=PALETTE["line"])
    fig.update_yaxes(gridcolor=PALETTE["line"], rangemode="tozero")
    st.plotly_chart(fig, width="stretch", config={"displaylogo": False})

    st.markdown("### Simulation event ledger")
    event_rows = [{"Hour": event["t"], "Actor": event["actor"], "Event": event["kind"], "From": event["src"] or "—",
                   "To": event["dst"], "Basis": event["via"], "Result": "success" if event["ok"] else "failed"}
                  for event in run["events"]]
    if event_rows:
        st.dataframe(pd.DataFrame(event_rows), width="stretch", hide_index=True)
        st.download_button("Download this run as CSV", pd.DataFrame(event_rows).to_csv(index=False),
                           file_name=f"{run['scenario']}_seed_{run['seed']}_events.csv", mime="text/csv")
    else:
        st.info("The run did not produce any logged events.")
else:
    st.info("Set the seed and model parameters in the sidebar, then press **Run seeded simulation** to start.")
