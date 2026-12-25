"""Network twin page with filterable synthetic device detail."""
import streamlit as st

from app.ui.shared import get_context, make_network_figure, page_header

name, site, graph, _, _ = get_context()
page_header("Digital twin / 02", "Network topology", "Explore the model's permitted service reachability by Purdue-style zone. Select a device to inspect its synthetic asset record.")

asset_ids = list(site["assets"])
selected = st.selectbox("INSPECT DEVICE", asset_ids, format_func=lambda key: f"{key} · {site['assets'][key].hostname}", key=f"inspect_{name}")
st.plotly_chart(make_network_figure(site, graph, selected), width="stretch", config={"displaylogo": False, "scrollZoom": True})
st.caption("Shape encodes device class: circle workstation · square server · diamond firewall · triangle HMI · hexagon PLC. Burgundy with a pink outline marks the modeled crown jewel. Hover links/nodes; all links are generated from local synthetic firewall and service data.")

asset = site["assets"][selected]
left, right, extra = st.columns([1, 1, 1.4])
left.metric("ZONE", asset.zone)
right.metric("DEVICE CLASS", asset.device_type.upper())
extra.metric("MODEL CRITICALITY", f"{asset.criticality} / 5", "Scenario input value")
details, links = st.columns(2, gap="large")
with details:
    st.markdown("### Asset record")
    st.write({"Hostname": asset.hostname, "Synthetic IP": asset.ip, "OS label": asset.os, "User role": asset.user_role or "None", "Crown jewel": asset.is_crown_jewel})
    st.markdown("### Exposed services")
    st.write(asset.services or ["No listed services"])
with links:
    st.markdown("### Listed vulnerability references")
    if asset.installed_cves:
        for cve_id in asset.installed_cves:
            cve = site["cves"].get(cve_id)
            if cve:
                st.markdown(f"**{cve_id}** · {cve.attack_vector} · exploitability {cve.exploitability_score:g}/3.9")
                st.caption(cve.description)
    else:
        st.write("No CVEs listed for this asset in the scenario data.")
    if asset.is_crown_jewel:
        st.warning("Crown jewel: this modeled device is a protected simulation goal; this label does not represent a real asset.")
