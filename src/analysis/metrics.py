"""Experiment summary statistics with 95% confidence intervals and path precision/recall."""
import math
import statistics as st


def wilson(k, n, z=1.96):
    """Wilson score 95% confidence interval for a binomial proportion."""
    if n == 0:
        return 0.0, 0.0
    p, d = k / n, 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


def mean_ci(xs):
    """Mean and 95% CI half-width using normal approximation."""
    if not xs:
        return None, None
    half = 1.96 * st.stdev(xs) / math.sqrt(len(xs)) if len(xs) > 1 else 0.0
    return st.mean(xs), half


def summarise(rows, max_steps=336):
    """Summarise batch simulation rows.

    Censored runs (PLC never reached within max_steps):
    - Excluded from mean_h and median_h (conditional on compromise).
    - Included at max_steps (336 h) in restricted_mean_h (RMST).
    """
    n = len(rows)
    hit = [r["hours"] for r in rows if r["outcome"] == "plc_compromised"]
    lo, hi = wilson(len(hit), n)
    mean_h, half_h = mean_ci(hit)
    return dict(
        runs=n,
        p_plc=len(hit) / n if n else 0.0,
        p_lo=lo,
        p_hi=hi,
        mean_h=round(mean_h, 2) if mean_h is not None else None,
        mean_h_ci=round(half_h, 2) if half_h is not None else None,
        median_h=round(st.median(hit), 2) if hit else None,
        restricted_mean_h=round(
            st.mean(r["hours"] if r["outcome"] == "plc_compromised" else max_steps for r in rows), 2
        ) if n else None,
        devices=round(st.mean(r["devices"] for r in rows), 2) if n else 0.0,
        detection_rate=round(sum(r["detected"] for r in rows) / n, 4) if n else 0.0,
        removed=round(sum(r["outcome"] == "attacker_removed" for r in rows) / n, 4) if n else 0.0,
        time_limit=round(sum(r["outcome"] == "time_limit" for r in rows) / n, 4) if n else 0.0,
    )


def _path_key(path):
    return tuple(
        (h.get("from", h.get("src")), h.get("to", h.get("dst")), h.get("service", ""), h.get("via", ""))
        for h in path
    )


def score_paths(found, expected):
    """Precision, recall, and false positives against team-authored expected_paths.json."""
    if not expected:
        return None
    f = {_path_key(p) for p in found}
    e = {_path_key(p["hops"]) for p in expected}
    tp = len(f & e)
    return dict(
        precision=round(tp / len(f), 4) if f else 0.0,
        recall=round(tp / len(e), 4) if e else 0.0,
        false_positives=len(f - e),
        true_positives=tp,
        expected_count=len(e),
        found_count=len(f),
    )
