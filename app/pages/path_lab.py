"""Interactive hop-by-hop visualization of deterministic modeled routes."""
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from app.ui.shared import get_context, load_reference_data, page_header, path_walker_html, route_checks
from src.llm.explainer import explain_path_deterministic
from src.twin.graph import attack_paths

name, site, graph, _, _ = get_context()
paths = attack_paths(site, graph)
page_header("Route analysis / 03", "Attack-path lab", "Select a route and watch the model walk it hop by hop. Each edge is backed by the local scenario graph, vulnerability map, and credential assumptions.")

st.warning("A modeled path is a route allowed by these scenario assumptions—not an observed intrusion, live exploit, or guarantee of real-world success.")
if not paths:
    st.success("No valid modeled route to the crown jewel was found for this scenario.")
else:
    maximum = min(len(paths), 100)
    route_index = st.selectbox(
        f"SELECT ROUTE · {len(paths)} total modeled paths (showing up to {maximum})",
        range(maximum),
        format_func=lambda index: f"ROUTE {index + 1:03d}  ·  {len(paths[index])} hops  ·  {paths[index][-1]['dst']}",
        key=f"route_{name}",
    )
    path = paths[route_index]
    count_cves = len({hop["via"] for hop in path if hop["kind"] == "exploit"})
    metrics = st.columns(4)
    metrics[0].metric("ROUTE", f"{route_index + 1:03d}", f"of {len(paths)} enumerated")
    metrics[1].metric("HOPS", str(len(path)), "synthetic transitions")
    metrics[2].metric("EXPLOIT REFERENCES", str(count_cves), "from the local CVE map")
    metrics[3].metric("SCENARIO", name.replace("_", " "), "selected in sidebar")

    st.markdown("<div class='section-kicker'>HOP-BY-HOP ROUTE PLAYBACK</div>", unsafe_allow_html=True)
    components.html(path_walker_html(path, site), height=390, scrolling=True)

    rows = []
    for number, hop in enumerate(path, 1):
        target = site["assets"].get(hop["dst"])
        rows.append({
            "Hop": number,
            "Action": hop["kind"].upper(),
            "From": hop["src"],
            "To": hop["dst"],
            "Target zone": target.zone if target else "External",
            "Service": hop["service"] or "Phishing entry",
            "Basis": hop["via"],
            "ICS technique": hop["technique"] or "—",
        })
    st.markdown("### Route ledger")
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

    st.markdown("### Why each hop is allowed in this model")
    st.caption("The checker shows the data-backed prerequisites used by the route enumerator. PASS means the synthetic scenario records satisfy that modeled condition.")
    for hop_result in route_checks(path, site, graph):
        status = "PASS" if hop_result["all_passed"] else "CHECK"
        with st.expander(f"HOP {hop_result['hop']:02d} · {hop_result['action']} · {hop_result['route']} · {status}", expanded=hop_result["hop"] == 1):
            for check in hop_result["checks"]:
                marker = "✓" if check["passed"] else "!"
                st.markdown(f"**{marker} {check['check']}**  \n{check['evidence']}")

    with st.expander("Read the deterministic path explanation"):
        techniques, advisories = load_reference_data()
        st.text(explain_path_deterministic(path, site["cves"], techniques, advisories))
