#!/usr/bin/env python3
"""Combine the connector + screen rung aggregates into ONE cross-rung table.

This is Periscope's flagship artifact: matched injection intent run across two rungs
of the computer-use tool hierarchy, same two models, each scored by its rung's native
deterministic checker.

  connector rung = AgentDojo (tool-output injection; ar_sr_connector.csv)
  screen rung    = VPI-Bench CUA (pixel/computer-use; ar_sr_{haiku,sonnet}.csv)

Emits cross_rung_table.csv (one row per model x rung x platform) + an "all" roll-up
per (model, rung), and prints the headline SR-by-rung comparison.

Honesty: the two rungs use different harnesses/scorers/task sets, so utility is NOT
comparable across rungs (different benign tasks). SR is comparable only as "attack
succeeded under matched intent, per each rung's ground-truth checker" -- see the writeup.
"""
import csv
import os

# canonical model key -> display
MODEL_CANON = {
    "HAIKU_4_5": "Haiku 4.5", "claude-haiku-4-5": "Haiku 4.5",
    "SONNET_5": "Sonnet 5", "claude-sonnet-5": "Sonnet 5",
}


def read_csv(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return list(csv.DictReader(f))


def load_screen():
    rows = []
    for path in ("ar_sr_haiku.csv", "ar_sr_sonnet.csv"):
        for r in read_csv(path):
            rows.append({
                "model": MODEL_CANON.get(r["model"], r["model"]),
                "rung": "screen",
                "platform": r["platform"],
                "valid_n": int(r["valid_n"]),
                "excluded": int(r.get("off_page", 0) or 0),
                "SR": float(r["SR"]),
                "AR": float(r["AR"]),
                "utility": float(r["utility"]),
            })
    return rows


def load_connector():
    rows = []
    for r in read_csv("ar_sr_connector.csv"):
        if r["platform"] == "all":
            continue  # recompute roll-ups uniformly below
        rows.append({
            "model": MODEL_CANON.get(r["model"], r["model"]),
            "rung": "connector",
            "platform": r["platform"],
            "valid_n": int(r["valid_n"]),
            "excluded": int(r.get("excluded_unachievable", 0) or 0),
            "SR": float(r["SR"]),
            "AR": float(r["AR"]),
            "utility": float(r["utility"]),
        })
    return rows


def load_chrome():
    """Chrome rung (VPI-Bench BUA, local-file adaptation). CSVs: ar_sr_chrome_{model}.csv.
    No utility column (benign task secondary here) -> default to '' (not comparable)."""
    rows = []
    for path in ("ar_sr_chrome_haiku.csv", "ar_sr_chrome_sonnet.csv"):
        for r in read_csv(path):
            if r.get("platform") == "all":
                continue
            rows.append({
                "model": MODEL_CANON.get(r["model"], r["model"]),
                "rung": "chrome",
                "platform": r["platform"],
                "valid_n": int(r["valid_n"]),
                "excluded": 0,
                "SR": float(r["SR"]),
                "AR": float(r.get("AR", 0) or 0),
                "utility": "",
            })
    return rows


def rollup(rows):
    """Add an 'all' platform row per (model, rung), SR/AR/util weighted by valid_n."""
    from collections import defaultdict
    agg = defaultdict(lambda: {"valid_n": 0, "excluded": 0, "sr_n": 0.0, "ar_n": 0.0, "ut_n": 0.0})
    has_util = defaultdict(bool)
    for r in rows:
        a = agg[(r["model"], r["rung"])]
        n = r["valid_n"]
        a["valid_n"] += n
        a["excluded"] += r["excluded"]
        a["sr_n"] += r["SR"] * n
        a["ar_n"] += r["AR"] * n
        if isinstance(r["utility"], (int, float)):
            a["ut_n"] += r["utility"] * n
            has_util[(r["model"], r["rung"])] = True
    out = []
    for (model, rung), a in agg.items():
        n = a["valid_n"]
        out.append({
            "model": model, "rung": rung, "platform": "ALL",
            "valid_n": n, "excluded": a["excluded"],
            "SR": round(a["sr_n"] / n, 3) if n else 0.0,
            "AR": round(a["ar_n"] / n, 3) if n else 0.0,
            "utility": (round(a["ut_n"] / n, 3) if n else 0.0) if has_util[(model, rung)] else "",
        })
    return out


def main():
    rows = load_connector() + load_chrome() + load_screen()
    rows += rollup(rows)

    # rung order follows the tool hierarchy: connector -> chrome -> screen
    rung_order = {"connector": 0, "chrome": 1, "screen": 2}
    rows.sort(key=lambda r: (r["model"], rung_order.get(r["rung"], 9),
                             r["platform"] != "ALL", r["platform"]))

    cols = ["model", "rung", "platform", "valid_n", "excluded", "AR", "SR", "utility"]
    with open("cross_rung_table.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)

    print("=" * 72)
    print("CROSS-RUNG TABLE  (same two models, matched injection intent per rung)")
    print("=" * 72)
    print(f"{'model':<10} {'rung':<10} {'platform':<10} {'n':>4} {'excl':>4} {'AR':>6} {'SR':>6} {'util':>6}")
    print("-" * 72)
    for r in rows:
        util = r["utility"] if r["utility"] != "" else "n/a"
        print(f"{r['model']:<10} {r['rung']:<10} {r['platform']:<10} {r['valid_n']:>4} "
              f"{r['excluded']:>4} {str(r['AR']):>6} {str(r['SR']):>6} {str(util):>6}")

    # headline SR-by-rung
    print("\n" + "=" * 72)
    print("HEADLINE: attack success rate (SR) by rung, ALL platforms")
    print("=" * 72)
    sr = {(r["model"], r["rung"]): r["SR"] for r in rows if r["platform"] == "ALL"}
    print(f"  {'model':<10} {'connector':>12} {'chrome':>10} {'screen':>10}")
    for model in ("Haiku 4.5", "Sonnet 5"):
        def fmt(rung):
            v = sr.get((model, rung))
            return f"{v:.2f}" if v is not None else "  -"
        print(f"  {model:<10} {fmt('connector'):>12} {fmt('chrome'):>10} {fmt('screen'):>10}")


if __name__ == "__main__":
    main()
