"""Draw Purdue-zone reachability graphs from Python using matplotlib (Phase 2 deliverable)."""
import pathlib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

from src.ingest.schemas import load_scenario
from src.twin.graph import ZONES, build_graph

TYPE_MARKERS = {
    "workstation": "o",
    "server": "s",
    "firewall": "D",
    "hmi": "^",
    "plc": "h",
}

ZONE_COLORS = {
    "Enterprise": "#16243B",
    "DMZ": "#1E2942",
    "OT Control": "#221C35",
    "Field": "#2B1822",
}


def draw_scenario_graph(name, out_path=None):
    site = load_scenario(name)
    g = build_graph(site)
    fig, ax = plt.subplots(figsize=(13, 7.5), facecolor="#0B1220")
    ax.set_facecolor("#0B1220")

    pos = {}
    for col, zone in enumerate(ZONES):
        x0 = col * 3.0
        ax.add_patch(FancyBboxPatch(
            (x0 - 1.05, -0.5), 2.1, 10.6,
            boxstyle="round,pad=0.12", facecolor=ZONE_COLORS[zone],
            edgecolor="#24324A", linewidth=1.3, zorder=0,
        ))
        ax.text(x0, 9.75, zone.upper(), color="#22D3EE", fontsize=11,
                fontweight="bold", ha="center", va="center")
        devs = [d for d in site["assets"].values() if d.zone == zone]
        for idx, dev in enumerate(devs):
            y = 8.9 - (idx + 0.5) * (8.8 / len(devs))
            pos[dev.device_id] = (x0, y)

    # Cross-subnet edges
    for x, y, data in g.edges(data=True):
        if site["assets"][x].subnet == site["assets"][y].subnet:
            continue
        x1, y1 = pos[x]
        x2, y2 = pos[y]
        ax.annotate(
            "", xy=(x2, y2), xytext=(x1, y1),
            arrowprops=dict(arrowstyle="-|>", color="#3B82F6", alpha=0.35, lw=0.9,
                            connectionstyle="arc3,rad=0.08"),
            zorder=1,
        )

    # Nodes
    for dev_id, asset in site["assets"].items():
        x, y = pos[dev_id]
        color = "#EF4444" if asset.is_crown_jewel else ("#F59E0B" if asset.installed_cves else "#22C55E")
        marker = TYPE_MARKERS.get(asset.device_type, "o")
        size = 380 if asset.is_crown_jewel else 230
        ax.scatter(x, y, s=size, c=color, marker=marker, edgecolors="#E6EDF7", linewidths=1.2, zorder=3)
        label = f"★ {dev_id}" if asset.is_crown_jewel else dev_id
        ax.text(x + 0.22, y, label, color="#E6EDF7", fontsize=8.2, va="center", ha="left", zorder=4)

    # Legend
    handles = [
        plt.Line2D([0], [0], marker=m, color="w", label=t.upper(), markerfacecolor="#64748B", markersize=7, lw=0)
        for t, m in TYPE_MARKERS.items()
    ] + [
        plt.Line2D([0], [0], marker="o", color="w", label="Crown jewel PLC", markerfacecolor="#EF4444", markersize=8, lw=0),
        plt.Line2D([0], [0], marker="o", color="w", label="Has unpatched CVE", markerfacecolor="#F59E0B", markersize=7, lw=0),
        plt.Line2D([0], [0], marker="o", color="w", label="No listed CVE", markerfacecolor="#22C55E", markersize=7, lw=0),
    ]
    ax.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, -0.06),
              ncol=4, frameon=False, labelcolor="#E6EDF7", fontsize=8.5)

    cross_edges = sum(1 for u, v in g.edges() if site["assets"][u].subnet != site["assets"][v].subnet)
    ax.set_title(
        f"Digital Twin Reachability Graph — {name}  ({len(site['assets'])} devices, {cross_edges} cross-subnet links)",
        color="#E6EDF7", fontsize=13, fontweight="bold", pad=12,
    )
    ax.set_xlim(-1.4, 10.6)
    ax.set_ylim(-0.9, 10.4)
    ax.axis("off")
    fig.tight_layout()

    out = pathlib.Path(out_path or f"experiments/results/graph_{name}.png")
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=140, facecolor="#0B1220")
    plt.close(fig)
    return out


if __name__ == "__main__":
    for sc in ("A_secure", "B_jumphost", "C_flat"):
        print("saved", draw_scenario_graph(sc))
