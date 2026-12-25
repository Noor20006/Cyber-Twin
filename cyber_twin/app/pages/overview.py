"""Overview landing page with a large, text-free animated cyber grid."""
import plotly.express as px
import streamlit as st
import streamlit.components.v1 as components

from app.ui.shared import PALETTE, SCENARIOS, get_context, path_walker_html
from src.twin.graph import attack_paths

name, site, graph, results, scenario_results = get_context()
paths = attack_paths(site, graph)
unique_cves = {cve for asset in site["assets"].values() for cve in asset.installed_cves}
path_count = scenario_results.get("paths_count", len(paths))

st.title("Cyber Digital Twin")
st.subheader("Agent-Based IT/OT Attack-Path Simulation & Defensive Response")
st.caption(f"Academic research model · Synthetic plant scenarios · Offline simulation only · Active scenario: {SCENARIOS[name]}")

st.markdown(
    """
    <style>
    .visual-banner { height:300px; margin:.2rem 0 1.5rem; overflow:hidden; border:1px solid #681D36;
      border-radius:14px; background:#050806; box-shadow:0 16px 42px rgba(0,0,0,.4), inset 0 0 26px rgba(104,29,54,.22); }
    .visual-banner svg { display:block; width:100%; height:100%; }
    .grid-line { stroke:#39FF14; stroke-opacity:.14; stroke-width:1; }
    .network-link { fill:none; stroke:#39FF14; stroke-opacity:.34; stroke-width:2; }
    .network-node { fill:#050806; stroke:#39FF14; stroke-width:2; }
    .scan-beam { stroke:#39FF14; stroke-opacity:.58; stroke-width:3; filter:drop-shadow(0 0 8px #39FF14); animation:scanDown 5s ease-in-out infinite; }
    .pulse-node { animation:nodePulse 2.8s ease-in-out infinite alternate; transform-box:fill-box; transform-origin:center; }
    .burgundy-core { fill:#681D36; stroke:#39FF14; stroke-width:2; }
    @keyframes scanDown { 0%,100% { transform:translateY(0); opacity:.2; } 50% { transform:translateY(270px); opacity:.85; } }
    @keyframes nodePulse { from { opacity:.45; transform:scale(.8); } to { opacity:1; transform:scale(1.22); } }
    .landing-copy { margin:0 0 1.2rem; padding:.3rem 0 .4rem; }
    .landing-kicker { color:#39FF14; font:700 .78rem Consolas,monospace; letter-spacing:.18em; text-transform:uppercase; }
    .landing-title { margin:.48rem 0 .5rem; color:#E2FFD6; font-size:clamp(2rem,4vw,3.2rem); line-height:1.08; font-weight:850; letter-spacing:-.04em; }
    .landing-description { max-width:860px; color:#B6EF80; font-size:1.08rem; line-height:1.65; }
    .landing-scenario { display:inline-block; margin-top:.4rem; padding:.45rem .7rem; border:1px solid #681D36; border-radius:6px; background:#171015; color:#E2FFD6; font:700 .78rem Consolas,monospace; }
    .overview-section { margin:1.7rem 0 .6rem; color:#39FF14; font:700 .78rem Consolas,monospace; letter-spacing:.14em; text-transform:uppercase; }
    .overview-help { margin:0 0 1rem; color:#B6EF80; line-height:1.6; font-size:1rem; }
    @media(max-width:720px) { .visual-banner { height:220px; } .landing-title { font-size:2rem; } .landing-description { font-size:.98rem; } }
    @media(prefers-reduced-motion:reduce) { .scan-beam,.pulse-node { animation:none; } }
    </style>
    <div class="visual-banner" role="img" aria-label="Abstract animated network grid with pulsing nodes and a scanning beam">
      <svg viewBox="0 0 1400 300" preserveAspectRatio="xMidYMid slice" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <linearGradient id="screen" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#050806"/><stop offset=".68" stop-color="#0B100C"/><stop offset="1" stop-color="#171015"/></linearGradient>
          <radialGradient id="wine"><stop offset="0" stop-color="#681D36" stop-opacity=".72"/><stop offset="1" stop-color="#681D36" stop-opacity="0"/></radialGradient>
          <pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M40 0H0V40" fill="none" class="grid-line"/></pattern>
          <filter id="soft-glow"><feGaussianBlur stdDeviation="4" result="blur"/><feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
        </defs>
        <rect width="1400" height="300" fill="url(#screen)"/><ellipse cx="1060" cy="150" rx="380" ry="220" fill="url(#wine)"/>
        <rect width="1400" height="300" fill="url(#grid)"/>
        <g class="network-link">
          <path d="M70 215L210 105L370 188L510 70L680 150L835 62L1000 185L1180 92L1330 190"/>
          <path d="M210 105L270 260L510 70L555 262L835 62L865 270L1180 92L1210 270"/>
          <path d="M370 188L555 262L680 150L865 270L1000 185L1210 270L1330 190"/>
          <path d="M70 215L270 260L555 262L865 270L1210 270L1330 190" stroke-opacity=".18"/>
        </g>
        <g filter="url(#soft-glow)">
          <circle class="network-node pulse-node" cx="210" cy="105" r="7"/>
          <circle class="network-node" cx="370" cy="188" r="6"/>
          <circle class="network-node pulse-node" cx="510" cy="70" r="8"/>
          <circle class="network-node" cx="680" cy="150" r="7"/>
          <circle class="network-node pulse-node" cx="835" cy="62" r="6"/>
          <circle class="burgundy-core" cx="1000" cy="185" r="12"/>
          <circle class="network-node pulse-node" cx="1180" cy="92" r="8"/>
          <circle class="network-node" cx="1210" cy="270" r="6"/>
        </g>
        <path class="scan-beam" d="M0 22H1400"/>
        <circle r="5" fill="#39FF14" filter="url(#soft-glow)"><animateMotion dur="8s" repeatCount="indefinite" path="M70 215L210 105L370 188L510 70L680 150L835 62L1000 185L1180 92L1330 190"/></circle>
      </svg>
    </div>
    """,
    unsafe_allow_html=True,
)

cards = st.columns(4, gap="large")
cards[0].metric("DEVICES IN TWIN", str(len(site["assets"])), "Synthetic scenario assets")
cards[1].metric("PERMITTED LINKS", str(graph.number_of_edges()), "Modeled service reachability")
cards[2].metric("LISTED CVE REFERENCES", str(len(unique_cves)), "From bundled project data")
cards[3].metric("VALID MODELED PATHS", str(path_count), "To the selected scenario goal")

st.markdown("<div class='overview-section'>Route playback // modeled example</div>", unsafe_allow_html=True)
st.markdown(
    "<p class='overview-help'>Use <b>Play route</b> to watch a synthetic route progress hop by hop. For the complete device topology, open <b>Network Twin</b> in the left navigation.</p>",
    unsafe_allow_html=True,
)
if paths:
    components.html(path_walker_html(paths[0], site), height=480, scrolling=True)
else:
    st.success("No valid modeled route to the crown jewel was found for this scenario.")

with st.expander("Compare scenarios and review model assumptions"):
    compare = [
        {"Scenario": key.replace("_", " "), "PLC outcome (%)": value.get("base", {}).get("p_plc", 0) * 100,
         "95% lower": value.get("base", {}).get("p_lo", 0) * 100, "95% upper": value.get("base", {}).get("p_hi", 0) * 100}
        for key, value in results.items() if value.get("base")
    ]
    if compare:
        fig = px.bar(compare, x="Scenario", y="PLC outcome (%)", color="Scenario", text_auto=".1f",
                     color_discrete_sequence=[PALETTE["green"], PALETTE["lime"], PALETTE["burgundy"]])
        fig.update_layout(height=360, template="plotly_dark", paper_bgcolor=PALETTE["panel"], plot_bgcolor=PALETTE["panel"],
                          font_color=PALETTE["text"], showlegend=False, margin={"l": 20, "r": 20, "t": 38, "b": 20})
        fig.update_yaxes(title=None, gridcolor=PALETTE["line"], ticksuffix="%")
        st.plotly_chart(fig, width="stretch", config={"displaylogo": False})
        st.dataframe(compare, width="stretch", hide_index=True)
    else:
        st.info("Saved batch results are not present; route and topology exploration remain available.")
    st.caption("These percentages are seeded simulation outcomes under project assumptions—not measured real-world probabilities or predictions. See config.yaml and docs/ODD.md.")
