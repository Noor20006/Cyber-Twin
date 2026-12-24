"""Batch experiments and verified remediation ranking.

Run all scenarios:   python -m experiments.run
Run one scenario:    python -m experiments.run A_secure
Rebuild plots/csv:   python -m experiments.run --merge
"""
import copy
import csv
import json
import pathlib
import sys
import time
from multiprocessing import Pool

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from src.analysis.metrics import score_paths, summarise
from src.ingest.schemas import load_scenario
from src.model.model import CONFIG, CyberTwin
from src.remediate.fixes import apply, best_combo, candidates, cut_set, min_cut
from src.twin.graph import attack_paths, build_graph
from src.twin.plot import draw_scenario_graph

NAMES = ["A_secure", "B_jumphost", "C_flat"]
OUT = pathlib.Path("experiments/results")


def one(args):
    site, graph, cfg, seed = args
    m = CyberTwin(site, seed, cfg, graph).run()
    return dict(
        seed=seed,
        outcome=m.outcome,
        hours=m.hour,
        detected=m.defender.detections > 0,
        detections=m.defender.detections,
        devices=sum(d.compromised for d in m.devices.values()),
    )


def batch(pool, site, cfg=CONFIG, n=None, graph=None):
    g = graph if graph is not None else build_graph(site)
    n_runs = n or CONFIG["experiments"]["runs"]
    t = time.time()
    rows = pool.map(one, [(site, g, cfg, s) for s in range(n_runs)], chunksize=10)
    return rows, dict(summarise(rows, cfg["max_steps"]), seconds=round(time.time() - t, 2))


def variants():
    def change(section, k, v):
        c = copy.deepcopy(CONFIG)
        if k == "detect":
            c[section][k] = {z: min(1.0, round(p * v, 4)) for z, p in c[section][k].items()}
        else:
            c[section][k] = v
        return c

    specs = [
        ("Detection x0.5 / x4", "defender", "detect", 0.5, 4.0),
        ("Response delay 24 h / 1 h", "defender", "response_delay", 24, 1),
        ("Phishing 0.001 / 0.012 per h", "users", "phish_open_per_hour", 0.001, 0.012),
        ("Attacker skill 0.3 / 0.9", "attacker", "skill", 0.3, 0.9),
    ]
    for label, sec, k, low, high in specs:
        yield label, change(sec, k, low), change(sec, k, high)


def strategy_compare(pool, site, graph):
    out = {}
    for strat in ("utility", "greedy", "random"):
        c = copy.deepcopy(CONFIG)
        c["attacker"]["strategy"] = strat
        _, stats = batch(pool, site, c, graph=graph)
        out[strat] = stats
    return out


def rank(pool, site):
    """Screen every safe fix with fewer runs, then verify top 5 + smallest full cut-set."""
    cands = candidates(site, CONFIG)
    n_scr = CONFIG["experiments"]["screen_runs"]
    screened = sorted(
        cands,
        key=lambda f: (batch(pool, apply(site, [f]), n=n_scr)[1]["p_plc"], f["cost"]),
    )[:5]

    def verified(fixes, label, cost, kind="single"):
        s = apply(site, fixes)
        r = batch(pool, s)[1]
        return dict(
            label=label,
            kind=kind,
            cost=cost,
            paths=len(attack_paths(s)),
            p=r["p_plc"],
            lo=r["p_lo"],
            hi=r["p_hi"],
            median=r["median_h"],
            mean=r["mean_h"],
            devices=r["devices"],
            detection_rate=r["detection_rate"],
            fixes=fixes,
        )

    out = [verified([f], f["label"], f["cost"], kind=f["type"]) for f in screened]
    cut = cut_set(site, cands)
    if cut:
        out.append(verified(
            cut,
            "Cut all routes: " + " + ".join(f["label"] for f in cut),
            sum(f["cost"] for f in cut),
            kind="cut_set",
        ))
    else:
        combo = best_combo(site, cands, max_k=2)
        if combo:
            out.append(verified(
                combo,
                "Best 2-fix combo: " + " + ".join(f["label"] for f in combo),
                sum(f["cost"] for f in combo),
                kind="combo",
            ))
    out.sort(key=lambda r: (r["p"], r["cost"]))
    return dict(
        before=verified([], "No change", 0, kind="baseline"),
        fixes=out,
        min_cut=min_cut(site, CONFIG),
        tested=len(cands),
    )


def run_scenario(name, expected):
    OUT.mkdir(parents=True, exist_ok=True)
    site = load_scenario(name)
    g = build_graph(site)
    rows_table = []
    with Pool() as pool:
        rows, base = batch(pool, site, graph=g)
        paths_found = attack_paths(site, g)
        result = dict(
            scenario=name,
            base=base,
            times=[r["hours"] for r in rows if r["outcome"] == "plc_compromised"],
            sensitivity=[],
            strategies=strategy_compare(pool, site, g),
            paths_count=len(paths_found),
            paths_score=score_paths(paths_found, expected.get(name, [])),
        )
        rows_table.append(dict(scenario=name, setting="default", **base))

        for label, lo_cfg, hi_cfg in variants():
            _, a = batch(pool, site, lo_cfg, graph=g)
            _, b = batch(pool, site, hi_cfg, graph=g)
            result["sensitivity"].append(dict(
                label=label,
                low=a["p_plc"], low_lo=a["p_lo"], low_hi=a["p_hi"], low_med=a["median_h"],
                high=b["p_plc"], high_lo=b["p_lo"], high_hi=b["p_hi"], high_med=b["median_h"],
            ))
            rows_table.append(dict(scenario=name, setting=f"{label} (first)", **a))
            rows_table.append(dict(scenario=name, setting=f"{label} (second)", **b))

        result["ranking"] = rank(pool, site)

        patches = [f for f in candidates(site, CONFIG) if f["type"] == "patch"]
        patches.sort(key=lambda f: batch(pool, apply(site, [f]), n=100)[1]["p_plc"])
        budget = []
        for k in range(min(5, len(patches) + 1)):
            _, r = batch(pool, apply(site, patches[:k]))
            budget.append(dict(
                k=k, p=r["p_plc"], lo=r["p_lo"], hi=r["p_hi"],
                median=r["median_h"],
                patches=[f["label"] for f in patches[:k]],
            ))
            rows_table.append(dict(scenario=name, setting=f"patch budget {k}", **r))
        result["budget"] = budget

    draw_scenario_graph(name, OUT / f"graph_{name}.png")
    (OUT / f"{name}.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    with open(OUT / f"metrics_{name}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rows_table[0].keys())
        w.writeheader()
        w.writerows(rows_table)
    print(f"saved {name}: p={base['p_plc']:.3f} [{base['p_lo']:.3f},{base['p_hi']:.3f}] med={base['median_h']} det={base['detection_rate']:.2f} paths={len(paths_found)} tested={result['ranking']['tested']}", flush=True)
    return result, rows_table


def merge_and_plot():
    res = {}
    table = []
    for name in NAMES:
        p = OUT / f"{name}.json"
        if not p.exists():
            continue
        res[name] = json.loads(p.read_text(encoding="utf-8"))
        with open(OUT / f"metrics_{name}.csv", encoding="utf-8") as f:
            table.extend(list(csv.DictReader(f)))
    if not res:
        raise RuntimeError("No scenario results found to merge.")

    with open(OUT / "metrics.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=table[0].keys())
        w.writeheader()
        w.writerows(table)

    # Dark SOC theme plots
    plt.rcParams.update({
        "figure.facecolor": "#0B1220", "axes.facecolor": "#131C2E",
        "axes.edgecolor": "#24324A", "axes.labelcolor": "#E6EDF7",
        "text.color": "#E6EDF7", "xtick.color": "#94A3B8", "ytick.color": "#94A3B8",
        "grid.color": "#24324A",
    })

    # 1. Time to compromise distribution
    present = [n for n in NAMES if n in res]
    fig, ax = plt.subplots(1, len(present), figsize=(4.5 * len(present), 3.8), sharey=True)
    if len(present) == 1:
        ax = [ax]
    for a, n in zip(ax, present):
        a.hist(res[n]["times"], bins=28, color="#EF4444", alpha=0.85, edgecolor="#0B1220")
        med = res[n]["base"]["median_h"]
        if med is not None:
            a.axvline(med, color="#22D3EE", ls="--", lw=1.6, label=f"Median {med:.0f} h")
            a.legend(frameon=False, fontsize=8)
        a.set_title(f"{n} (n={len(res[n]['times'])} hits)")
        a.set_xlabel("Hours to PLC compromise")
        a.grid(axis="y", alpha=0.35)
    ax[0].set_ylabel("Runs")
    fig.suptitle("Time-to-Compromise Distribution (Censored Runs Excluded)", color="#E6EDF7", fontweight="bold")
    fig.tight_layout()
    fig.savefig(OUT / "time_distribution.png", dpi=140, facecolor="#0B1220")
    plt.close(fig)

    # 2. Sensitivity tornado chart
    fig, ax = plt.subplots(1, len(present), figsize=(5.4 * len(present), 4.0), sharey=True)
    if len(present) == 1:
        ax = [ax]
    for a, n in zip(ax, present):
        s, b = res[n]["sensitivity"], res[n]["base"]["p_plc"]
        for i, r in enumerate(s):
            a.barh(i - 0.18, r["low"] - b, 0.34, left=b, color="#3B82F6", label="First setting" if i == 0 else "")
            a.barh(i + 0.18, r["high"] - b, 0.34, left=b, color="#F59E0B", label="Second setting" if i == 0 else "")
        a.axvline(b, color="#22D3EE", lw=1.5)
        a.set_xlim(0, 1.0)
        a.set_title(f"{n} (base {b*100:.1f}%)")
        a.set_yticks(range(len(s)), [r["label"] for r in s])
        a.set_xlabel("P(PLC compromise within 336 h)")
        a.grid(axis="x", alpha=0.35)
    ax[0].legend(frameon=False, loc="lower left", fontsize=8)
    fig.suptitle("Parameter Sensitivity Tornado Chart", color="#E6EDF7", fontweight="bold")
    fig.tight_layout()
    fig.savefig(OUT / "sensitivity.png", dpi=140, facecolor="#0B1220")
    plt.close(fig)

    # 3. Patch budget curve
    fig, ax = plt.subplots(figsize=(7.5, 4.0))
    colors = {"A_secure": "#22C55E", "B_jumphost": "#F59E0B", "C_flat": "#EF4444"}
    for n in present:
        b = res[n]["budget"]
        ax.plot([x["k"] for x in b], [x["p"] * 100 for x in b], marker="o", lw=2.2,
                color=colors.get(n, "#22D3EE"), label=n)
    ax.set_xlabel("Patch Budget (Top k Single Patches Applied)")
    ax.set_ylabel("P(PLC compromise) %")
    ax.set_ylim(0, 105)
    ax.grid(alpha=0.35)
    ax.legend(frameon=False)
    ax.set_title("Effect of Pre-Run Patch Budget on PLC Compromise Risk")
    fig.tight_layout()
    fig.savefig(OUT / "budget.png", dpi=140, facecolor="#0B1220")
    plt.close(fig)

    (OUT / "results.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    print(f"merged {present} -> {OUT / 'results.json'}")


def main():
    args = sys.argv[1:]
    expected = json.load(open("data/scenarios/expected_paths.json", encoding="utf-8"))
    if args == ["--merge"]:
        merge_and_plot()
        return
    targets = args if args else NAMES
    for name in targets:
        run_scenario(name, expected)
    merge_and_plot()


if __name__ == "__main__":
    main()
