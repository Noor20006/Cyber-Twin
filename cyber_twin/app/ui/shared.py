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
    "panel": "#0B100C",
    "panel_alt": "#171015",
    "line": "#234029",
    "text": "#E2FFD6",
    "muted": "#A2C99A",
    "green": "#39FF14",
    "lime": "#B6EF80",
    "burgundy": "#681D36",
}


def apply_theme() -> None:
    """Apply the approved high-contrast neon-green, black, and burgundy console theme."""
    st.markdown(
        """
        <style>
        :root { color-scheme: dark; }
        [data-testid="stAppViewContainer"] {
                    background:
                        radial-gradient(ellipse at 78% 3%, rgba(104,29,54,.18), transparent 36%),
                        linear-gradient(180deg, #0A100B 0%, #050806 70%, #050806 100%);
                    color: #E2FFD6;
        }
                [data-testid="stHeader"] { background: rgba(5,8,6,.96); }
        [data-testid="stMainBlockContainer"] { max-width: 1540px; padding-top: 1.6rem; padding-bottom: 3rem; }
                [data-testid="stSidebar"] { background: #080D09; border-right: 1px solid #234029; }
        [data-testid="stSidebar"] [data-testid="stMarkdownContainer"],
        [data-testid="stAppViewContainer"] [data-testid="stMarkdownContainer"],
        [data-testid="stAppViewContainer"] label,
        [data-testid="stAppViewContainer"] p,
        [data-testid="stAppViewContainer"] li,
                [data-testid="stAppViewContainer"] small { color: #E2FFD6 !important; }
                h1, h2, h3 { color: #E2FFD6 !important; letter-spacing: -.025em; }
                a { color: #B6EF80 !important; }
        [data-testid="stMetric"] {
                    background: linear-gradient(145deg, #0B100C, #171015);
                    border: 1px solid #29412B; border-top: 2px solid #39FF14;
          border-radius: 10px; padding: 14px 16px; min-height: 108px;
          box-shadow: 0 8px 26px rgba(0,0,0,.22);
        }
                                [data-testid="stMetricLabel"] { color: #B6CFAD !important; }
                                [data-testid="stMetricLabel"], [data-testid="stMetricLabel"] * {
                    white-space: normal !important; overflow: visible !important;
                    text-overflow: clip !important; max-width: 100% !important;
                }
                [data-testid="stMetricLabel"] p {
                    display: block !important; overflow-wrap: anywhere !important;
                    word-break: normal !important; line-height: 1.25 !important;
                }
                [data-testid="stMetric"] { min-width: 0 !important; }
                [data-testid="stMetricValue"] { color: #CFFFAD !important; text-shadow: 0 0 10px rgba(57,255,20,.12); }
                [data-testid="stMetricDelta"] { color: #B6EF80 !important; }
        div[data-baseweb="select"] > div, input, textarea {
                    background-color: #0B100C !important; color: #E2FFD6 !important;
                    border-color: #426346 !important;
        }
                div[data-baseweb="select"] * { color: #E2FFD6 !important; }
                [data-testid="stSlider"] [role="slider"] { background: #39FF14; border-color: #39FF14; }
        [data-testid="stButton"] button, [data-testid="stDownloadButton"] button {
                    background: #0B100C; color: #B6EF80 !important; border: 1px solid #426346;
          border-radius: 6px; font-weight: 700; transition: .18s ease;
        }
        [data-testid="stButton"] button:hover, [data-testid="stDownloadButton"] button:hover {
                    background: #39FF14; color: #050806 !important; border-color: #39FF14;
                    box-shadow: 0 0 14px rgba(57,255,20,.20);
        }
                [data-testid="stBaseButton-primary"] { background: #39FF14 !important; color: #050806 !important; }
                [data-testid="stBaseButton-primary"] * { color: #050806 !important; }
                [data-testid="stDataFrame"], [data-testid="stTable"] { border: 1px solid #234029; border-radius: 8px; }
                [data-testid="stAlert"] { background: #171015; color: #E2FFD6; border: 1px solid #681D36; }
                [data-testid="stCaptionContainer"] p { color: #A2C99A !important; }
                hr { border-color: #234029 !important; }
        .hero {
          position: relative; overflow: hidden; padding: 1.3rem 1.5rem 1.2rem;
                    margin: 0 0 1.25rem; border: 1px solid #29412B; border-left: 4px solid #39FF14;
                    border-radius: 10px; background: linear-gradient(105deg, rgba(11,16,12,.98), rgba(35,16,24,.96));
                    box-shadow: inset 0 0 28px rgba(57,255,20,.025), 0 12px 32px rgba(0,0,0,.25);
        }
        .hero:after { content: ""; position: absolute; inset: 0; pointer-events: none; opacity: .14;
                    background: repeating-linear-gradient(0deg, transparent 0 3px, rgba(57,255,20,.06) 4px, transparent 5px); }
                .eyebrow { color: #B6EF80; font: 700 .72rem/1.3 ui-monospace, Consolas, monospace; letter-spacing: .18em; text-transform: uppercase; }
                .hero-title { margin: .35rem 0 .28rem; color: #E2FFD6; font-size: clamp(1.5rem, 3vw, 2.45rem); font-weight: 800; letter-spacing: -.04em; }
                .hero-copy { margin: 0; max-width: 920px; color: #C7E4B8; font-size: .96rem; }
                .section-kicker { color: #B6EF80; font: 700 .72rem ui-monospace, Consolas, monospace; letter-spacing: .14em; text-transform: uppercase; }
                .panel { height: 100%; padding: 1rem 1.1rem; border: 1px solid #234029; border-radius: 9px; background: #0B100C; }
                .status-pill { display:inline-block; padding:.32rem .62rem; border:1px solid #426346; border-radius:999px; background:#0B100C; color:#B6EF80; font:700 .70rem ui-monospace,Consolas,monospace; letter-spacing:.08em; }
                @media (max-width: 1380px) {
                    div[data-testid="stHorizontalBlock"]:has([data-testid="stMetric"]) { flex-wrap: wrap !important; }
                    div[data-testid="stHorizontalBlock"]:has([data-testid="stMetric"]) > [data-testid="column"] {
                        flex: 1 1 calc(50% - .75rem) !important; min-width: 240px !important;
                    }
                }
                @media (max-width: 760px) {
                    [data-testid="stMainBlockContainer"] { padding-left: 1rem; padding-right: 1rem; }
                    .hero { padding: 1rem; }
                    div[data-testid="stHorizontalBlock"]:has([data-testid="stMetric"]) > [data-testid="column"] {
                        flex: 1 1 100% !important; min-width: 0 !important;
                    }
                }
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
    zone_colors = ["rgba(48,65,49,.20)", "rgba(79,50,62,.18)", "rgba(48,65,49,.20)", "rgba(79,50,62,.18)"]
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
        line={"color": "rgba(57,255,20,.28)", "width": 1.15},
    ))
    symbols = {"workstation": "circle", "server": "square", "firewall": "diamond", "hmi": "triangle-up", "plc": "hexagon"}
    ids = list(site["assets"])
    assets = [site["assets"][device_id] for device_id in ids]
    figure_customdata = [
        [a.hostname, a.zone, a.device_type, a.ip, ", ".join(a.services) or "None", ", ".join(a.installed_cves) or "None", a.criticality]
        for a in assets
    ]
    marker_colors = [PALETTE["burgundy"] if a.is_crown_jewel else PALETTE["green"] for a in assets]
    marker_lines = ["#A64D67" if a.is_crown_jewel else PALETTE["lime"] for a in assets]
    marker_sizes = [25 if a.is_crown_jewel else (23 if device_id == selected else 17) for device_id, a in zip(ids, assets)]
    fig.add_trace(go.Scatter(
        x=[positions[i][0] for i in ids], y=[positions[i][1] for i in ids], mode="markers+text",
        text=ids, textposition="middle right", textfont={"color": PALETTE["text"], "size": 11},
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
                       "y0": -1.14, "y1": 1.14, "fillcolor": zone_colors[index], "line": {"color": "#234029", "width": 1}, "layer": "below"})
        annotations.append({"x": index, "y": 1.05, "text": zone.upper(), "showarrow": False,
                            "font": {"color": PALETTE["lime"], "size": 10, "family": "Consolas, monospace"}})
    fig.update_layout(
        height=660, margin={"l": 16, "r": 20, "t": 38, "b": 20},
        paper_bgcolor=PALETTE["bg"], plot_bgcolor=PALETTE["bg"],
        font={"color": PALETTE["text"], "family": "Arial, sans-serif"},
        xaxis={"range": [-.55, 3.55], "tickmode": "array", "tickvals": [], "showgrid": False, "zeroline": False, "showline": False},
        yaxis={"range": [-1.22, 1.22], "visible": False, "showgrid": False, "zeroline": False},
        shapes=shapes, annotations=annotations,
        hoverlabel={"bgcolor": PALETTE["panel"], "bordercolor": PALETTE["green"], "font": {"color": PALETTE["text"]}},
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
    width = max(880, 178 * (len(stages) - 1) + 180)
    start_x, spacing, center_y = 88, (width - 176) / max(1, len(stages) - 1), 204
    node_markup = []
    edge_markup = []
    for index, stage in enumerate(stages):
        x = start_x + index * spacing
        label = html.escape(stage["id"])
        zone = html.escape(stage["zone"])
        node_markup.append(
            f'<g class="node" id="node{index}" transform="translate({x:.1f} {center_y})">'
            f'<circle r="27"/><text class="node-index" y="5">{index if index else "IN"}</text>'
            f'<text class="node-label" y="49">{label}</text><text class="zone-label" y="69">{zone}</text></g>'
        )
        if index:
            hop = path[index - 1]
            source_x, target_x = x - spacing + 31, x - 31
            mid_x = (source_x + target_x) / 2
            kind = html.escape(hop.get("kind", "move").upper())
            via = html.escape(hop.get("via", ""))
            service = html.escape(hop.get("service", "") or "phishing entry")
            edge_markup.append(
                f'<g class="hop" id="hop{index - 1}"><line x1="{source_x:.1f}" y1="{center_y}" x2="{target_x:.1f}" y2="{center_y}" marker-end="url(#arrow)"/>'
                f'<rect class="hop-card" x="{mid_x - 70:.1f}" y="54" width="140" height="84" rx="8"/>'
                f'<text class="hop-label" x="{mid_x:.1f}" y="78">{kind}</text>'
                f'<text class="hop-sub" x="{mid_x:.1f}" y="103">{via}</text>'
                f'<text class="hop-service" x="{mid_x:.1f}" y="125">{service}</text></g>'
            )
    total = len(path)
    js_labels = json.dumps([f"Hop {i + 1}/{total} · {hop.get('kind', 'move')} · {hop.get('src', '?')} → {hop.get('dst', '?')}" for i, hop in enumerate(path)]).replace("</", "<\\/")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><style>
            *{{box-sizing:border-box}} body{{margin:0;background:#050806;color:#E2FFD6;font:15px Arial,sans-serif}} .wrap{{border:1px solid #234029;border-radius:10px;background:radial-gradient(ellipse at 65% 0%,rgba(104,29,54,.18),transparent 55%),#050806;padding:16px 18px;overflow:hidden}}
            .top{{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap}} .kicker{{color:#39FF14;font:700 12px Consolas,monospace;letter-spacing:.14em}} .readout{{color:#E2FFD6;font-size:15px;font-weight:700;margin-top:6px}}
            .controls{{display:flex;gap:8px;flex-wrap:wrap}} button{{background:#0B100C;color:#B6EF80;border:1px solid #426346;border-radius:6px;padding:9px 12px;font-size:13px;font-weight:700;cursor:pointer}} button:hover,button:focus{{background:#39FF14;color:#050806;outline:2px solid #E2FFD6;outline-offset:2px}}
            .scroll{{overflow-x:auto;margin-top:8px}} svg{{display:block;max-width:none}} .zone-band{{fill:rgba(57,255,20,.045);stroke:#234029}} .hop line{{stroke:#426346;stroke-width:4;transition:stroke .3s,filter .3s}} .hop.active line{{stroke:#39FF14;stroke-width:6;filter:drop-shadow(0 0 5px rgba(57,255,20,.32));animation:pulse 1.2s ease-in-out infinite alternate}} .hop.done line{{stroke:#39FF14;stroke-width:4}}
            .hop-card{{fill:#0B100C;stroke:#426346;stroke-width:1.2;transition:fill .25s,stroke .25s}} .hop.active .hop-card{{fill:#171015;stroke:#39FF14;stroke-width:2}} .hop.done .hop-card{{stroke:#39FF14}}
            .hop-label{{fill:#B6EF80;font:700 13px Consolas,monospace;text-anchor:middle}} .hop-sub{{fill:#E2FFD6;font:12px Consolas,monospace;text-anchor:middle}} .hop-service{{fill:#A2C99A;font:11px Consolas,monospace;text-anchor:middle}}
            .node circle{{fill:#0B100C;stroke:#426346;stroke-width:2.5;transition:all .3s}} .node.active circle{{fill:#171015;stroke:#39FF14;stroke-width:4;filter:drop-shadow(0 0 6px rgba(57,255,20,.28));animation:pulse 1.2s ease-in-out infinite alternate}} .node.done circle{{fill:#102010;stroke:#39FF14}} .node.goal circle{{fill:#681D36;stroke:#39FF14}}
            .node-index{{fill:#E2FFD6;text-anchor:middle;font:700 13px Consolas,monospace}} .node-label{{fill:#E2FFD6;text-anchor:middle;font:700 14px Consolas,monospace}} .zone-label{{fill:#A2C99A;text-anchor:middle;font:12px Arial,sans-serif}} .bar{{height:5px;background:#234029;border-radius:4px;margin-top:9px}} .progress{{height:100%;width:0;background:linear-gradient(90deg,#39FF14,#B6EF80);transition:width .25s}}
            .note{{color:#A2C99A;font-size:12px;line-height:1.5;margin:10px 0 0}} @keyframes pulse{{from{{opacity:.80}}to{{opacity:1}}}} @media(prefers-reduced-motion:reduce){{*,*::before,*::after{{animation:none!important;transition:none!important}}}}
            </style></head><body><main class="wrap"><div class="top"><div><div class="kicker">MODELED ROUTE // LOCAL SYNTHETIC DATA</div><div class="readout" id="readout">Ready · {total} hops</div></div><div class="controls"><button onclick="prev()" aria-label="Previous hop">◀ Back</button><button onclick="play()" id="playBtn">▶ Play route</button><button onclick="pause()">Ⅱ Pause</button><button onclick="next()">Next ▶</button><button onclick="reset()">↺ Reset</button></div></div>
            <div class="scroll"><svg viewBox="0 0 {width} 310" width="{width}" height="310" role="img" aria-label="Animated hop-by-hop diagram of a modeled synthetic route"><defs><marker id="arrow" markerWidth="10" markerHeight="8" refX="8" refY="4" orient="auto"><path d="M0,0 L9,4 L0,8 z" fill="#39FF14"/></marker></defs>
            <rect x="12" y="38" width="{width - 24}" height="248" rx="8" class="zone-band"/>{''.join(edge_markup)}{''.join(node_markup)}</svg></div><div class="bar"><div id="progress" class="progress"></div></div><p class="note">A deterministic route that satisfies this model’s assumptions—not a live attack, packet trace, or guarantee of real-world success. Use reduced-motion settings to disable the pulse animation.</p></main>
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
