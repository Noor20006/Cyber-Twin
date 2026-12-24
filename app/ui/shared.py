"""Shared data access, theme, and visualization helpers for the Streamlit console."""
from __future__ import annotations

import html
import json
from pathlib import Path

import networkx as nx
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).resolve().parents[2]
SCENARIOS = {
    "A_secure": "A · Secure Segmentation",
    "B_jumphost": "B · Jump-Host Mistake",
    "C_flat": "C · Flat Network",
}
PALETTE = {
    "bg": "#050806",
    "panel": "#0D130E",
    "panel_alt": "#151015",
    "line": "#27362A",
    "text": "#E7F1E7",
    "muted": "#A8B5A7",
    "green": "#39FF14",
    "lime": "#D6FF00",
    "burgundy": "#681D36",
    "red": "#FF5964",
    "cyan": "#37E6D1",
}


def apply_theme() -> None:
    """Apply the approved high-contrast neon-green, black, and burgundy console theme."""
    st.markdown(
        """
        <style>
        :root { color-scheme: dark; }
        [data-testid="stAppViewContainer"] {
          background:
            radial-gradient(ellipse at 75% 4%, rgba(104,29,54,.24), transparent 34%),
            linear-gradient(180deg, #080D09 0%, #050806 68%, #080B08 100%);
          color: #E7F1E7;
        }
        [data-testid="stHeader"] { background: rgba(5,8,6,.94); }
        [data-testid="stMainBlockContainer"] { max-width: 1540px; padding-top: 1.6rem; padding-bottom: 3rem; }
        [data-testid="stSidebar"] { background: #080D09; border-right: 1px solid #27362A; }
        [data-testid="stSidebar"] [data-testid="stMarkdownContainer"],
        [data-testid="stAppViewContainer"] [data-testid="stMarkdownContainer"],
        [data-testid="stAppViewContainer"] label,
        [data-testid="stAppViewContainer"] p,
        [data-testid="stAppViewContainer"] li,
        [data-testid="stAppViewContainer"] small { color: #E7F1E7 !important; }
        h1, h2, h3 { color: #E7F1E7 !important; letter-spacing: -.025em; }
        a { color: #D6FF00 !important; }
        [data-testid="stMetric"] {
          background: linear-gradient(145deg, #101710, #171015);
          border: 1px solid #354735; border-top: 2px solid #39FF14;
          border-radius: 10px; padding: 14px 16px; min-height: 108px;
          box-shadow: 0 8px 26px rgba(0,0,0,.22);
        }
        [data-testid="stMetricLabel"] { color: #BAC8B8 !important; }
        [data-testid="stMetricValue"] { color: #D6FF00 !important; text-shadow: 0 0 16px rgba(214,255,0,.20); }
        [data-testid="stMetricDelta"] { color: #39FF14 !important; }
        div[data-baseweb="select"] > div, input, textarea {
          background-color: #111811 !important; color: #F1F7EE !important;
          border-color: #465544 !important;
        }
        div[data-baseweb="select"] * { color: #F1F7EE !important; }
        [data-testid="stSlider"] [role="slider"] { background: #D6FF00; border-color: #D6FF00; }
        [data-testid="stButton"] button, [data-testid="stDownloadButton"] button {
          background: #111811; color: #D6FF00 !important; border: 1px solid #55703C;
          border-radius: 6px; font-weight: 700; transition: .18s ease;
        }
        [data-testid="stButton"] button:hover, [data-testid="stDownloadButton"] button:hover {
          background: #D6FF00; color: #080B08 !important; border-color: #D6FF00;
          box-shadow: 0 0 18px rgba(214,255,0,.28);
        }
        [data-testid="stBaseButton-primary"] { background: #D6FF00 !important; color: #080B08 !important; }
        [data-testid="stBaseButton-primary"] * { color: #080B08 !important; }
        [data-testid="stDataFrame"], [data-testid="stTable"] { border: 1px solid #27362A; border-radius: 8px; }
        [data-testid="stAlert"] { background: #111811; color: #F1F7EE; border: 1px solid #465544; }
        [data-testid="stCaptionContainer"] p { color: #B2C0B0 !important; }
        hr { border-color: #27362A !important; }
        .hero {
          position: relative; overflow: hidden; padding: 1.3rem 1.5rem 1.2rem;
          margin: 0 0 1.25rem; border: 1px solid #314431; border-left: 4px solid #39FF14;
          border-radius: 10px; background: linear-gradient(105deg, rgba(17,29,18,.97), rgba(31,13,22,.95));
          box-shadow: inset 0 0 36px rgba(57,255,20,.035), 0 12px 32px rgba(0,0,0,.25);
        }
        .hero:after { content: ""; position: absolute; inset: 0; pointer-events: none; opacity: .14;
          background: repeating-linear-gradient(0deg, transparent 0 3px, rgba(57,255,20,.12) 4px, transparent 5px); }
        .eyebrow { color: #D6FF00; font: 700 .72rem/1.3 ui-monospace, Consolas, monospace; letter-spacing: .18em; text-transform: uppercase; }
        .hero-title { margin: .35rem 0 .28rem; color: #F0F6ED; font-size: clamp(1.5rem, 3vw, 2.45rem); font-weight: 800; letter-spacing: -.04em; }
        .hero-copy { margin: 0; max-width: 920px; color: #C0CFBE; font-size: .96rem; }
        .section-kicker { color: #D6FF00; font: 700 .72rem ui-monospace, Consolas, monospace; letter-spacing: .14em; text-transform: uppercase; }
        .panel { height: 100%; padding: 1rem 1.1rem; border: 1px solid #27362A; border-radius: 9px; background: #0D130E; }
        .status-pill { display:inline-block; padding:.32rem .62rem; border:1px solid #52713C; border-radius:999px; background:#101A11; color:#D6FF00; font:700 .70rem ui-monospace,Consolas,monospace; letter-spacing:.08em; }
        @media (max-width: 760px) { [data-testid="stMainBlockContainer"] { padding-left: 1rem; padding-right: 1rem; } .hero { padding: 1rem; } }
        @media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation-duration: .01ms !important; transition-duration: .01ms !important; } }
        </style>
        """,
        unsafe_allow_html=True,
    )


@st.cache_data

def load_results() -> dict:
    path = ROOT / "experiments" / "results" / "results.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


@st.cache_data

def load_site(name: str) -> dict:
    from src.ingest.schemas import load_scenario

    return load_scenario(name, root=str(ROOT / "data"))


@st.cache_data

def load_reference_data() -> tuple[dict, dict]:
    from src.llm.explainer import load_advisory_snippets, load_attack_techniques

    raw = ROOT / "data" / "raw"
    return load_attack_techniques(raw), load_advisory_snippets(raw)


def page_header(eyebrow: str, title: str, description: str) -> None:
    st.markdown(
        f"<section class='hero'><div class='eyebrow'>{html.escape(eyebrow)}</div>"
        f"<h1 class='hero-title'>{html.escape(title)}</h1>"
        f"<p class='hero-copy'>{html.escape(description)}</p></section>",
        unsafe_allow_html=True,
    )


def get_context() -> tuple[str, dict, nx.DiGraph, dict, dict]:
    from src.twin.graph import build_graph

    name = st.session_state.get("scenario_name", "A_secure")
    site = load_site(name)
    graph = build_graph(site)
    results = load_results()
    return name, site, graph, results, results.get(name, {})


def make_network_figure(site: dict, graph: nx.DiGraph, selected: str | None = None) -> go.Figure:
    """Draw the scenario's permitted synthetic reachability graph, grouped by Purdue zone."""
    zones = ["Enterprise", "DMZ", "OT Control", "Field"]
    x_by_zone = {zone: float(index) for index, zone in enumerate(zones)}
    zone_colors = ["rgba(20,39,23,.46)", "rgba(54,18,35,.38)", "rgba(20,39,23,.46)", "rgba(54,18,35,.38)"]
    grouped = {zone: sorted((key for key, asset in site["assets"].items() if asset.zone == zone)) for zone in zones}
    positions: dict[str, tuple[float, float]] = {}
    for zone, ids in grouped.items():
        for index, device_id in enumerate(ids):
            y = 1.0 - (index + 1) / (len(ids) + 1) * 2.0
            positions[device_id] = (x_by_zone[zone], y)

    edge_x: list[float | None] = []
    edge_y: list[float | None] = []
    for src, dst in graph.edges:
        x0, y0 = positions[src]
        x1, y1 = positions[dst]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=edge_x, y=edge_y, mode="lines", hoverinfo="skip", showlegend=False,
        line={"color": "rgba(57,255,20,.27)", "width": 1.05},
    ))
    symbols = {"workstation": "circle", "server": "square", "firewall": "diamond", "hmi": "triangle-up", "plc": "hexagon"}
    ids = list(site["assets"])
    assets = [site["assets"][device_id] for device_id in ids]
    figure_customdata = [
        [a.hostname, a.zone, a.device_type, a.ip, ", ".join(a.services) or "None", ", ".join(a.installed_cves) or "None", a.criticality]
        for a in assets
    ]
    marker_colors = [PALETTE["burgundy"] if a.is_crown_jewel else PALETTE["green"] for a in assets]
    marker_lines = ["#FF849E" if a.is_crown_jewel else PALETTE["lime"] for a in assets]
    marker_sizes = [25 if a.is_crown_jewel else (23 if device_id == selected else 17) for device_id, a in zip(ids, assets)]
    fig.add_trace(go.Scatter(
        x=[positions[i][0] for i in ids], y=[positions[i][1] for i in ids], mode="markers+text",
        text=ids, textposition="middle right", textfont={"color": "#EAF5E8", "size": 11},
        customdata=figure_customdata, hovertemplate=(
            "<b>%{text} · %{customdata[0]}</b><br>Zone: %{customdata[1]}<br>Type: %{customdata[2]}<br>"
            "IP: %{customdata[3]}<br>Services: %{customdata[4]}<br>Listed CVEs: %{customdata[5]}<br>Criticality: %{customdata[6]}<extra></extra>"
        ),
        marker={"size": marker_sizes, "color": marker_colors, "symbol": [symbols[a.device_type] for a in assets],
                "line": {"color": marker_lines, "width": 2}, "opacity": .98},
        showlegend=False,
    ))
    shapes = []
    annotations = []
    for index, zone in enumerate(zones):
        shapes.append({"type": "rect", "xref": "x", "yref": "y", "x0": index - .43, "x1": index + .43,
                       "y0": -1.14, "y1": 1.14, "fillcolor": zone_colors[index], "line": {"color": "#314331", "width": 1}, "layer": "below"})
        annotations.append({"x": index, "y": 1.05, "text": zone.upper(), "showarrow": False,
                            "font": {"color": PALETTE["lime"], "size": 10, "family": "Consolas, monospace"}})
    fig.update_layout(
        height=660, margin={"l": 16, "r": 20, "t": 38, "b": 20},
        paper_bgcolor=PALETTE["bg"], plot_bgcolor=PALETTE["bg"],
        font={"color": PALETTE["text"], "family": "Arial, sans-serif"},
        xaxis={"range": [-.55, 3.55], "tickmode": "array", "tickvals": [], "showgrid": False, "zeroline": False, "showline": False},
        yaxis={"range": [-1.22, 1.22], "visible": False, "showgrid": False, "zeroline": False},
        shapes=shapes, annotations=annotations,
        hoverlabel={"bgcolor": "#101810", "bordercolor": PALETTE["green"], "font": {"color": PALETTE["text"]}},
    )
    return fig


def path_walker_html(path: list[dict], site: dict) -> str:
    """Return an offline SVG hop-by-hop path animation from deterministic model output."""
    stages = [{"id": "INTERNET", "zone": "External entry", "kind": "internet"}]
    for hop in path:
        asset = site["assets"].get(hop["dst"])
        stages.append({
            "id": hop["dst"],
            "zone": asset.zone if asset else "Unknown zone",
            "kind": asset.device_type if asset else "device",
        })
    width = max(760, 150 * (len(stages) - 1) + 180)
    start_x, spacing, center_y = 82, (width - 164) / max(1, len(stages) - 1), 142
    node_markup = []
    edge_markup = []
    for index, stage in enumerate(stages):
        x = start_x + index * spacing
        label = html.escape(stage["id"])
        zone = html.escape(stage["zone"])
        node_markup.append(
            f'<g class="node" id="node{index}" transform="translate({x:.1f} {center_y})">'
            f'<circle r="24"/><text class="node-index" y="5">{index if index else "IN"}</text>'
            f'<text class="node-label" y="48">{label}</text><text class="zone-label" y="66">{zone}</text></g>'
        )
        if index:
            hop = path[index - 1]
            source_x, target_x = x - spacing + 27, x - 27
            mid_x = (source_x + target_x) / 2
            kind = html.escape(hop.get("kind", "move").upper())
            via = html.escape(hop.get("via", ""))
            service = html.escape(hop.get("service", ""))
            edge_markup.append(
                f'<g class="hop" id="hop{index - 1}"><line x1="{source_x:.1f}" y1="{center_y}" x2="{target_x:.1f}" y2="{center_y}" marker-end="url(#arrow)"/>'
                f'<text class="hop-label" x="{mid_x:.1f}" y="{center_y - 20}">{kind}</text>'
                f'<text class="hop-sub" x="{mid_x:.1f}" y="{center_y + 36}">{via}</text>'
                f'<text class="hop-service" x="{mid_x:.1f}" y="{center_y + 51}">{service}</text></g>'
            )
    total = len(path)
    js_labels = json.dumps([f"Hop {i + 1}/{total} · {hop.get('kind', 'move')} · {hop.get('src', '?')} → {hop.get('dst', '?')}" for i, hop in enumerate(path)]).replace("</", "<\\/")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><style>
      *{{box-sizing:border-box}} body{{margin:0;background:#050806;color:#E7F1E7;font:14px Arial,sans-serif}} .wrap{{border:1px solid #314431;border-radius:10px;background:radial-gradient(ellipse at 65% 0%,rgba(104,29,54,.22),transparent 55%),#080D09;padding:14px 16px;overflow:hidden}}
      .top{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}} .kicker{{color:#D6FF00;font:700 11px Consolas,monospace;letter-spacing:.15em}} .readout{{color:#F1F7EE;font-weight:700;margin-top:5px}}
      .controls{{display:flex;gap:7px}} button{{background:#111811;color:#D6FF00;border:1px solid #55703C;border-radius:5px;padding:8px 11px;font-weight:700;cursor:pointer}} button:hover,button:focus{{background:#D6FF00;color:#080B08;outline:2px solid #E7F1E7;outline-offset:2px}}
      .scroll{{overflow-x:auto;margin-top:4px}} svg{{display:block;max-width:none}} .zone-band{{fill:rgba(20,39,23,.34);stroke:#314431}} .hop line{{stroke:#4B5A4A;stroke-width:3;transition:stroke .3s,filter .3s}} .hop.active line{{stroke:#D6FF00;stroke-width:5;filter:drop-shadow(0 0 7px #39FF14);animation:pulse 1.1s ease-in-out infinite alternate}} .hop.done line{{stroke:#39FF14;stroke-width:3}}
      .hop-label{{fill:#D6FF00;font:700 10px Consolas,monospace;text-anchor:middle}} .hop-sub{{fill:#E7F1E7;font:10px Consolas,monospace;text-anchor:middle}} .hop-service{{fill:#A8B5A7;font:9px Consolas,monospace;text-anchor:middle}}
      .node circle{{fill:#101810;stroke:#50624D;stroke-width:2;transition:all .3s}} .node.active circle{{fill:#26320D;stroke:#D6FF00;stroke-width:4;filter:drop-shadow(0 0 8px #39FF14);animation:pulse 1.1s ease-in-out infinite alternate}} .node.done circle{{fill:#12351B;stroke:#39FF14}} .node.goal circle{{fill:#35131F;stroke:#FF849E}}
      .node-index{{fill:#F1F7EE;text-anchor:middle;font:700 11px Consolas,monospace}} .node-label{{fill:#F1F7EE;text-anchor:middle;font:700 11px Consolas,monospace}} .zone-label{{fill:#A8B5A7;text-anchor:middle;font:9px Arial,sans-serif}} .bar{{height:4px;background:#1D281E;border-radius:4px;margin-top:8px}} .progress{{height:100%;width:0;background:linear-gradient(90deg,#39FF14,#D6FF00);transition:width .25s}}
      .note{{color:#A8B5A7;font-size:11px;margin:9px 0 0}} @keyframes pulse{{from{{opacity:.65}}to{{opacity:1}}}} @media(prefers-reduced-motion:reduce){{*,*::before,*::after{{animation:none!important;transition:none!important}}}}
      </style></head><body><main class="wrap"><div class="top"><div><div class="kicker">MODELED ROUTE // LOCAL SYNTHETIC DATA</div><div class="readout" id="readout">Ready · {total} hops</div></div><div class="controls"><button onclick="prev()" aria-label="Previous hop">◀ Back</button><button onclick="play()" id="playBtn">▶ Play route</button><button onclick="pause()">Ⅱ Pause</button><button onclick="next()">Next ▶</button><button onclick="reset()">↺ Reset</button></div></div>
      <div class="scroll"><svg viewBox="0 0 {width} 250" width="{width}" height="250" role="img" aria-label="Animated hop-by-hop diagram of a modeled synthetic route"><defs><marker id="arrow" markerWidth="10" markerHeight="8" refX="8" refY="4" orient="auto"><path d="M0,0 L9,4 L0,8 z" fill="#39FF14"/></marker></defs>
      <rect x="12" y="20" width="{width - 24}" height="220" rx="8" class="zone-band"/>{''.join(edge_markup)}{''.join(node_markup)}</svg></div><div class="bar"><div id="progress" class="progress"></div></div><p class="note">A deterministic route that satisfies this model’s assumptions—not a live attack, packet trace, or guarantee of real-world success. Use reduced-motion settings to disable the pulse animation.</p></main>
      <script>const labels={js_labels};let step=0,timer=null;function draw(){{document.querySelectorAll('.hop').forEach((e,i)=>{{e.classList.toggle('active',i===step&&step<labels.length);e.classList.toggle('done',i<step)}});document.querySelectorAll('.node').forEach((n,i)=>{{n.classList.toggle('active',i===step+1&&step<labels.length);n.classList.toggle('done',i<=step);n.classList.toggle('goal',i===document.querySelectorAll('.node').length-1)}});document.getElementById('readout').textContent=step===0?'Ready · {total} hops':(step>=labels.length?'Route complete · {total} hops':labels[step-1]);document.getElementById('progress').style.width=(labels.length?100*step/labels.length:0)+'%';}}function next(){{pause();step=Math.min(step+1,labels.length);draw()}}function prev(){{pause();step=Math.max(step-1,0);draw()}}function reset(){{pause();step=0;draw()}}function pause(){{if(timer)clearInterval(timer);timer=null;document.getElementById('playBtn').textContent='▶ Play route'}}function play(){{if(timer){{pause();return}}if(step>=labels.length)step=0;document.getElementById('playBtn').textContent='Ⅱ Playing';draw();timer=setInterval(()=>{{if(step>=labels.length){{pause();return}}step++;draw();if(step>=labels.length)pause()}},1000)}}draw();</script></body></html>"""


def route_checks(path: list[dict], site: dict, graph: nx.DiGraph) -> list[dict]:
    """Explain the deterministic prerequisites satisfied by every hop in a route."""
    from src.twin.graph import accounts_on, phish_cves

    held: set[str] = set()
    result = []
    for number, hop in enumerate(path, 1):
        src, dst = hop["src"], hop["dst"]
        target = site["assets"].get(dst)
        checks: list[dict] = []
        if src == "internet":
            cve = site["cves"].get(hop["via"])
            checks.extend([
                {"check": "User role can be phished", "passed": bool(target and target.user_role),
                 "evidence": f"Synthetic role: {target.user_role}" if target and target.user_role else "No user role is assigned"},
                {"check": "Installed CVE requires user interaction", "passed": hop["via"] in phish_cves(site, dst),
                 "evidence": f"{hop['via']} is listed on {dst}" if cve else "CVE reference missing from local data"},
            ])
        else:
            held.add(src)
            edge = graph.get_edge_data(src, dst, {})
            reachable = hop["service"] in edge.get("services", {})
            rule = edge.get("services", {}).get(hop["service"], "No permitting rule in graph")
            checks.append({"check": "Firewall/service reachability", "passed": reachable,
                           "evidence": f"{src} → {dst} · {hop['service']} · rule {rule}" if reachable else str(rule)})
            if hop["kind"] == "exploit":
                cve = site["cves"].get(hop["via"])
                installed = bool(target and hop["via"] in target.installed_cves)
                matched_port = any(mapping.cve_id == hop["via"] and f"{mapping.port}/{mapping.protocol}" == hop["service"] for mapping in site["ports"])
                accounts = accounts_on(site, held)
                privilege_ok = bool(cve and (cve.privileges_required == "none" or (cve.privileges_required == "user" and accounts)))
                interaction_ok = bool(cve and cve.user_interaction == "none")
                checks.extend([
                    {"check": "Vulnerability installed on target", "passed": installed,
                     "evidence": f"{hop['via']} appears in {dst}'s installed CVEs" if installed else f"{hop['via']} is not listed on {dst}"},
                    {"check": "Service matches the local CVE port map", "passed": matched_port,
                     "evidence": f"{hop['service']} matches {hop['via']}" if matched_port else f"No port-map match for {hop['via']} on {hop['service']}"},
                    {"check": "Privilege prerequisite is met", "passed": privilege_ok,
                     "evidence": f"Required: {cve.privileges_required}; available modeled accounts: {', '.join(sorted(accounts)) or 'none'}" if cve else "CVE reference missing"},
                    {"check": "No additional user interaction required", "passed": interaction_ok,
                     "evidence": f"Model value: {cve.user_interaction}" if cve else "CVE reference missing"},
                ])
                if target and target.device_type == "plc":
                    checks.append({"check": "Industrial controller service is mapped", "passed": matched_port and hop["service"] in target.services,
                                   "evidence": f"{hop['service']} is the modeled service used for this controller move"})
            elif hop["kind"] == "login":
                accounts = accounts_on(site, held)
                valid_credential = any(credential.account == hop["via"] and credential.known_on_device in held
                                       and credential.can_log_into == dst and credential.service == hop["service"]
                                       for credential in site["credentials"])
                checks.append({"check": "Credential is known on a reached device", "passed": hop["via"] in accounts,
                               "evidence": f"Accounts available from reached devices: {', '.join(sorted(accounts)) or 'none'}"})
                checks.append({"check": "Credential matches target and service", "passed": valid_credential,
                               "evidence": f"{hop['via']} → {dst} over {hop['service']}" if valid_credential else "No matching credential record"})
        result.append({"hop": number, "action": hop["kind"].upper(), "route": f"{src} → {dst}", "checks": checks,
                       "all_passed": all(check["passed"] for check in checks)})
        held.add(dst)
    return result
